/**
 * Bundle the sandbox and its SQLite worker into a single minified file.
 * Record the contributing modules and native dependencies in `modules.txt`.
 *
 *   node dist/scripts/bundle-person.js
 */
import { mkdir, rm, writeFile } from "node:fs/promises";
import { builtinModules } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build, type Plugin } from "esbuild";
import {
  assertOnlyReads,
  moduleName,
  RUNTIME_PACKAGES,
} from "./person-modules.js";

const PACKAGE = fileURLToPath(new URL("../../", import.meta.url));
const ROOT = join(PACKAGE, "../..");
/** For the packages inside that are CommonJS. */
const BANNER = `import { createRequire as __createRequire } from "node:module";
const require = __createRequire(import.meta.url);
const __filename = import.meta.filename;
const __dirname = import.meta.dirname;`;

/**
 * Our modules do nothing when they load, so one whose exports nobody uses can
 * stay out. Their packages do not say so, as other users of them may differ.
 */
const onlyWhatIsUsed: Plugin = {
  name: "only-what-is-used",
  setup({ onResolve, resolve }) {
    onResolve({ filter: /^[.@]/ }, async (args) => {
      if (args.pluginData === onlyWhatIsUsed || args.kind === "entry-point")
        return undefined;
      const { path, errors } = await resolve(args.path, {
        kind: args.kind,
        importer: args.importer,
        resolveDir: args.resolveDir,
        pluginData: onlyWhatIsUsed,
      });
      if (errors.length > 0) return undefined;
      return /^(core|server|stream-sync)\//.test(moduleName(path))
        ? { path, sideEffects: false }
        : undefined;
    });
  },
};

/** Writes the bundle to `outDir`. Throws when it holds more than reads. */
export async function bundlePerson(options: {
  readonly entry: string;
  readonly outDir: string;
}): Promise<{ modules: readonly string[] }> {
  const { entry, outDir } = options;
  // A worker has its own module scope. Resolve the native driver beside the
  // parent program, even when the keeper starts Node in a different directory.
  const worker = await build({
    absWorkingDir: ROOT,
    entryPoints: ["packages/server/src/localdb/better-sqlite3-worker.cjs"],
    platform: "node",
    format: "esm",
    target: "node22",
    bundle: true,
    minify: true,
    write: false,
    metafile: true,
    external: ["better-sqlite3"],
    banner: {
      js: `import {createRequire} from "node:module";
      import {workerData} from "node:worker_threads";
      const require=createRequire(workerData.moduleUrl);`,
    },
  });
  const workerUrl =
    "data:text/javascript;base64," +
    Buffer.from(worker.outputFiles[0]!.contents).toString("base64");
  const { metafile, outputFiles } = await build({
    absWorkingDir: ROOT,
    define: { __SQLITE_WORKER_URL__: JSON.stringify(workerUrl) },
    entryPoints: [entry],
    outfile: join(outDir, "person.mjs"),
    bundle: true,
    minify: true,
    write: false,
    metafile: true,
    platform: "node",
    format: "esm",
    target: "node22",
    external: RUNTIME_PACKAGES,
    banner: { js: BANNER },
    plugins: [onlyWhatIsUsed],
    logLevel: "warning",
  });
  const [output] = Object.values(metafile.outputs);
  const [file] = outputFiles;
  if (!output || !file) throw new Error("The bundle is empty");
  const modules = Object.entries(output.inputs)
    .filter(([, { bytesInOutput }]) => bytesInOutput > 0)
    .map(([path]) => path);
  modules.push(...Object.keys(worker.metafile.inputs));
  assertOnlyReads({
    modules,
    code: file.text + worker.outputFiles[0]!.text,
    imports: [
      ...output.imports,
      ...Object.values(worker.metafile.outputs).flatMap((o) => o.imports),
    ]
      .map(({ path }) => path)
      .filter((path) => !builtinModules.includes(path)),
  });
  const names = [...modules, ...RUNTIME_PACKAGES].sort();
  await rm(outDir, { recursive: true, force: true });
  await mkdir(outDir, { recursive: true });
  await writeFile(join(outDir, "person.mjs"), file.contents);
  await writeFile(join(outDir, "modules.txt"), `${names.join("\n")}\n`);
  return { modules: names };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { modules } = await bundlePerson({
    entry: join(PACKAGE, "dist/person/main.js"),
    outDir: join(PACKAGE, "dist/person-bundle"),
  });
  await build({
    entryPoints: [join(PACKAGE, "dist/front/main.js")],
    outfile: join(PACKAGE, "dist/front.mjs"),
    platform: "node",
    format: "esm",
    target: "node22",
    bundle: true,
    minify: true,
    banner: { js: BANNER },
    external: RUNTIME_PACKAGES,
    plugins: [onlyWhatIsUsed],
  });
  console.log(`person bundle: ${modules.length} inputs and runtime files`);
}
