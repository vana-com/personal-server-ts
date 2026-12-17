import { once } from "node:events";
import { cp, mkdir, mkdtemp, rm, symlink } from "node:fs/promises";
import { builtinModules, createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { Worker } from "node:worker_threads";

import ts from "typescript";

const nodeBuiltins = new Set(
  builtinModules.flatMap((name) => [name, `node:${name}`]),
);

export function findUndeclaredRuntimeImports(
  bundle: string,
  runtimeDependencies: ReadonlySet<string>,
): string[] {
  const sourceFile = ts.createSourceFile(
    "enclave-main.mjs",
    bundle,
    ts.ScriptTarget.Latest,
    false,
    ts.ScriptKind.JS,
  );
  const undeclared = new Set<string>();

  for (const statement of sourceFile.statements) {
    if (
      !ts.isImportDeclaration(statement) ||
      !ts.isStringLiteral(statement.moduleSpecifier)
    ) {
      continue;
    }

    const specifier = statement.moduleSpecifier.text;
    if (
      specifier.startsWith(".") ||
      specifier.startsWith("/") ||
      specifier.startsWith("#") ||
      nodeBuiltins.has(specifier)
    ) {
      continue;
    }

    const packageName = getPackageName(specifier);
    if (!runtimeDependencies.has(packageName)) {
      undeclared.add(packageName);
    }
  }

  return [...undeclared].sort();
}

function getPackageName(specifier: string): string {
  const segments = specifier.split("/");
  return specifier.startsWith("@")
    ? segments.slice(0, 2).join("/")
    : segments[0];
}

/** Gives `root` a `node_modules` with these packages of ours and no others. */
export async function linkRuntimePackages(
  root: string,
  names: readonly string[],
): Promise<void> {
  const { resolve } = createRequire(import.meta.url);
  await mkdir(join(root, "node_modules"));
  for (const name of names) {
    const end = join(sep, "node_modules", name);
    let directory = dirname(resolve(name));
    while (!directory.endsWith(end)) {
      if (directory === dirname(directory))
        throw new Error(`${name} is not installed`);
      directory = dirname(directory);
    }
    await symlink(directory, join(root, "node_modules", name), "junction");
  }
}

/**
 * Runs a query in every worker file the bundle starts, from a copy of `dist`
 * as the image has it: the bundle directory, and the runtime dependencies only.
 * The files are found at run time, so a missing one fails no build by itself.
 */
export async function startPackagedWorkers(
  bundleDirectory: string,
  bundle: string,
  runtimeDependencies: readonly string[],
): Promise<string[]> {
  const files = [
    ...bundle.matchAll(
      /new Worker\d*\(\s*new URL\("\.\/([^"]+)", import\.meta\.url\)/g,
    ),
  ].map(([, file]) => file);
  const root = await mkdtemp(join(tmpdir(), "bundle-workers-"));
  try {
    await linkRuntimePackages(root, runtimeDependencies);
    await cp(bundleDirectory, join(root, "dist/bundle"), { recursive: true });
    for (const file of files) {
      const worker = new Worker(join(root, "dist/bundle", file), {
        workerData: { path: ":memory:", role: "writer" },
      });
      try {
        worker.postMessage({ id: 0, op: "query", sql: "select 7 as seven" });
        // An error event, such as a module that is not there, rejects.
        const [reply] = (await once(worker, "message")) as [unknown];
        if (
          JSON.stringify(reply) !== '{"id":0,"ok":true,"result":[{"seven":7}]}'
        )
          throw new Error(`unexpected answer ${JSON.stringify(reply)}`);
      } catch (cause) {
        throw new Error(
          `Bundle worker ${file} does not run: ${String(cause)}`,
          {
            cause,
          },
        );
      } finally {
        await worker.terminate();
      }
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
  return files;
}
