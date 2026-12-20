// The hosted reader must not load or call code that publishes, deletes,
// compacts, erases, signs or opens a connection of its own.
//
// Three checks. The first follows every import a running process follows, with
// nothing dropped as unused, and looks at the files. The second reads each of
// those files for the write methods of the ports and for the network; a file
// that mentions one for a device is listed by name. The third bundles the
// reader and keeps only what it can reach, to show the listed code is not.
//
// What they cannot see: a method name built at run time (`port["po" + "st"]`),
// a write made by a function the host passes in, and what an external package
// does once loaded. The narrowed types (`hosted-reader.type-check.ts`) and the
// tests whose ports refuse every write are the other guards.
import { existsSync, readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build, type Plugin } from "esbuild";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const SRC = fileURLToPath(new URL("..", import.meta.url));
const STREAM_SYNC = fileURLToPath(
  new URL("../../../stream-sync/src/index.ts", import.meta.url),
);
const ENTRY = resolve(SRC, "localdb/hosted-reader.ts");
/** The reader, and the module that chooses what a server asks it. */
const ENTRIES = [ENTRY, resolve(SRC, "localdb/hosted-reads.ts")];

/** Files whose use is a write. None may load. */
const WRITES = [
  /^localdb\/(publish|log-publish|batch-|log-recommit|log-rebase|log-seed)/,
  /^localdb\/(log-compact|log-fold|log-changed-keys|log-erase|log-publication-clock)/,
  /^localdb\/(delete|delete-batch|delete-lifetime|delete-status|owner-delete)\.ts$/,
  /^localdb\/(legacy-|import-readback|import-snapshot|seed|replace|device-)/,
  /^localdb\/(run-intake|run-end|run-receipts|admit|unwrite|cycle|sync|fence)\.ts$/,
  /^localdb\/(delta-apply|blobs|system-streams|log-tombstone-recovery)\.ts$/,
  /^localdb\/(sync-before-begin|part-layout|index)\.ts$/,
  /^stream-sync\/(publish-plan|intake|run-finish-plan|seed-staging)\.ts$/,
  /^stream-sync\/(registry|blobs|delete-metadata|memory-registry)\.ts$/,
  // `scope-load.ts` holds the names and messages of load outcomes.
  /^(signing|gateway|sync(?!\/scope-load\.ts$))\//,
];
/**
 * `personal-server-ts-stream-sync` has one entry, so its planning code loads
 * too. That package holds pure functions and has no port to write through.
 */
const PACKAGES =
  /^(@noble\/(hashes|ciphers)\/[a-z0-9]+|zod|viem|@opendatalabs\/vana-sdk\/browser|@opendatalabs\/personal-server-ts-stream-sync)$/;

const parse = (path: string, text: string) =>
  ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);

/** Every module `file` loads, in any form. `null`: named at run time. */
function loads(file: ts.SourceFile): (string | null)[] {
  const found: (string | null)[] = [];
  const named = (node?: ts.Node) =>
    found.push(node && ts.isStringLiteralLike(node) ? node.text : null);
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      const clause = node.importClause;
      const names =
        clause?.namedBindings && ts.isNamedImports(clause.namedBindings)
          ? clause.namedBindings.elements
          : undefined;
      const erased =
        clause?.isTypeOnly ||
        (clause && !clause.name && names?.every((name) => name.isTypeOnly));
      if (!erased) named(node.moduleSpecifier);
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier) {
      const names =
        node.exportClause && ts.isNamedExports(node.exportClause)
          ? node.exportClause.elements
          : undefined;
      if (!node.isTypeOnly && !names?.every((name) => name.isTypeOnly))
        named(node.moduleSpecifier);
    } else if (
      ts.isImportEqualsDeclaration(node) &&
      ts.isExternalModuleReference(node.moduleReference)
    )
      named(node.moduleReference.expression);
    else if (
      ts.isCallExpression(node) &&
      (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(node.expression) &&
          node.expression.text === "require"))
    )
      named(node.arguments[0]);
    ts.forEachChild(node, visit);
  };
  visit(file);
  return found;
}

/** The whole static graph from the reader, with `extra` added to its source. */
function graph(extra = "") {
  const files = new Set<string>();
  const packages = new Set<string>();
  const unnamed: string[] = [];
  const queue = [...ENTRIES];
  for (let path = queue.pop(); path; path = queue.pop()) {
    if (files.has(path)) continue;
    files.add(path);
    const text = readFileSync(path, "utf8") + (path === ENTRY ? extra : "");
    for (const name of loads(parse(path, text))) {
      if (name === null) unnamed.push(relative(SRC, path));
      else if (!name.startsWith(".")) packages.add(name);
      else {
        const target = resolve(dirname(path), name.replace(/\.js$/, ".ts"));
        if (!existsSync(target)) throw new Error(`cannot follow ${name}`);
        queue.push(target);
      }
    }
  }
  const modules = [...files].map((path) => relative(SRC, path));
  return {
    modules,
    writes: modules.filter((path) => WRITES.some((rule) => rule.test(path))),
    packages: [...packages].filter((name) => !PACKAGES.test(name)),
    unnamed,
  };
}

describe("what the hosted reader loads", () => {
  it("holds no module that writes, and no unexpected package", () => {
    const { modules, writes, packages, unnamed } = graph();
    expect(modules).toContain("localdb/log-apply.ts");
    expect(modules).toContain("localdb/hosted-reads.ts");
    expect(writes).toEqual([]);
    expect(packages).toEqual([]);
    expect(unnamed).toEqual([]);
  });

  it.each([
    ["an unused import", `import { publishLog } from "./log-publish.js";`],
    ["an import for its effect alone", `import "./log-publish.js";`],
    ["a re-export", `export * from "./log-publish.js";`],
    ["an import at run time", `const x = () => import("./log-publish.js");`],
    ["a device's apply", `import "./device-apply.js";`],
    ["a device's resolver", `import "./device-resolve.js";`],
    ["the package's own index", `import "./index.js";`],
  ])("sees %s", (_name, line) => {
    expect(graph(`\n${line}`).writes).not.toEqual([]);
  });

  it("sees a package that opens connections, and an unnamed import", () => {
    expect(graph(`\nimport "node:https";`).packages).toEqual(["node:https"]);
    expect(graph(`\nconst x = (y: string) => import(y);`).unnamed).toEqual([
      "localdb/hosted-reader.ts",
    ]);
  });
});

/** Names no reader file may mention, however it reaches them. */
const WRITE_NAMES = new Set([
  ...["post", "postConditional", "postBatch", "batchPolicy"],
  ...["put", "putObject", "exists", "encrypt", "encryptPart"],
  ...["signAddData", "signTypedData", "signMessage"],
]);
/** Ports where `delete` is a write; on a `Map` or a `Set` it is not. */
const PORTS = /^(registry|blobs|signer|files|aliasSpool)$/;
const NETWORK = new Set([
  ...["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon"],
  ...["Request", "globalThis", "process", "eval", "Function"],
]);

/**
 * Property names, however written: `a.put`, `a?.put`, `a["put"]`,
 * `const { put: save } = a`. A port read into a variable keeps the name of
 * the method, so renaming the port does not hide the call.
 */
function forbidden(text: string): string[] {
  const found: string[] = [];
  const check = (name: string, node: ts.Node) => {
    if (WRITE_NAMES.has(name)) found.push(node.getText());
  };
  const visit = (node: ts.Node): void => {
    if (ts.isTypeNode(node) || ts.isInterfaceDeclaration(node)) return;
    if (ts.isPropertyAccessExpression(node)) {
      check(node.name.text, node);
      if (node.name.text === "delete") {
        const owner = node.expression;
        const last = ts.isPropertyAccessExpression(owner)
          ? owner.name.text
          : owner.getText();
        if (PORTS.test(last)) found.push(node.getText());
      }
    } else if (ts.isElementAccessExpression(node)) {
      const key = node.argumentExpression;
      if (ts.isStringLiteralLike(key)) {
        check(key.text, node);
        if (key.text === "delete") found.push(node.getText());
      }
    } else if (ts.isBindingElement(node)) {
      const key = node.propertyName ?? node.name;
      const name =
        ts.isComputedPropertyName(key) && ts.isStringLiteralLike(key.expression)
          ? key.expression.text
          : ts.isIdentifier(key) || ts.isStringLiteralLike(key)
            ? key.text
            : "";
      check(name, node);
      if (ts.isObjectBindingPattern(node.parent) && name === "delete")
        found.push(node.getText());
    } else if (
      ts.isIdentifier(node) &&
      NETWORK.has(node.text) &&
      !node.parent.getText().startsWith("globalThis.crypto") &&
      !(ts.isPropertyAssignment(node.parent) && node.parent.name === node) &&
      !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)
    )
      found.push(node.getText());
    ts.forEachChild(node, visit);
  };
  visit(parse("reader.ts", text));
  return found;
}

/** A parameter of that name, and a cipher that only returns bytes. */
const REACHED = [
  "localdb/part-readahead.ts: fetch",
  "stream-sync/crypto-port.ts: chacha20poly1305(key, nonce).encrypt",
];
/** What loaded files mention. All but `REACHED` the reader does not reach. */
const MENTIONS = [
  ...REACHED,
  // The device's half of a file the reader uses the other half of.
  "localdb/log-bodies.ts: deps.keys.encryptPart",
  "stream-sync/registry-observation.ts: registry.batchPolicy",
  "stream-sync/registry-observation.ts: registry.post",
  "stream-sync/registry-observation.ts: registry.postBatch",
  "stream-sync/registry-observation.ts: registry.postConditional",
  "keys/owner-master-key.ts: signer.signMessage",
  "storage/adapters/rate-limit-policy.ts: fetch",
  "storage/adapters/rate-limit-policy.ts: globalThis",
];

describe("what the files the hosted reader loads call", () => {
  it("is no write of a port and nothing of the network", () => {
    const found = graph().modules.flatMap((path) =>
      forbidden(readFileSync(resolve(SRC, path), "utf8")).map(
        (text) => `${path}: ${text}`,
      ),
    );
    expect([...new Set(found)].sort()).toEqual([...MENTIONS].sort());
  });

  it.each([
    ["a plain call", `deps.blobs.put(key, bytes)`],
    ["an optional call", `deps.registry?.postBatch?.([])`],
    ["a bracketed name", `deps.registry["post"](row)`],
    ["a template name", "deps.registry[`post`](row)"],
    ["a destructured method", `const { put } = deps.blobs`],
    ["a destructured and renamed method", `const { put: save } = deps.blobs`],
    ["a method kept in a variable", `const save = deps.blobs.put`],
    ["a port under another name", `const b = deps.blobs; b.put(key, bytes)`],
    ["a method taken in parameters", `const f = ({ encrypt }: any) => 1`],
    ["a delete of an object", `deps.blobs.delete(key)`],
    ["a destructured delete", `const { delete: drop } = deps.blobs`],
    ["a fetch", `await fetch(url)`],
    ["a fetch under another name", `const get = fetch`],
    ["a fetch from the global", `globalThis.fetch(url)`],
    ["a fetch from a bracketed global", `globalThis["fetch"](url)`],
    ["a socket", `new WebSocket(url)`],
  ])("sees %s", (_name, line) => {
    expect(forbidden(line)).not.toEqual([]);
  });

  it("leaves a map's own methods alone", () => {
    expect(forbidden(`reads.delete(read); names.get("post")`)).toEqual([]);
  });
});

// The sources have no import with a side effect the reader needs, so a module
// none of whose exports is used is dropped whole.
const unusedModulesDrop: Plugin = {
  name: "unused-modules-drop",
  setup(b) {
    b.onResolve({ filter: /.*/ }, async (args) => {
      if (args.pluginData === "inner") return undefined;
      if (args.path === "@opendatalabs/personal-server-ts-stream-sync")
        return { path: STREAM_SYNC, sideEffects: false };
      if (args.kind !== "entry-point" && !args.path.startsWith("."))
        return { path: args.path, external: true, sideEffects: false };
      const { path } = await b.resolve(args.path, {
        resolveDir: args.resolveDir || SRC,
        kind: args.kind,
        pluginData: "inner",
      });
      return { path, sideEffects: false };
    });
  },
};

/** The calls in what `contents` can reach. */
async function reachableCalls(contents: string): Promise<string[]> {
  const result = await build({
    stdin: { contents, resolveDir: SRC, loader: "ts" },
    absWorkingDir: SRC,
    bundle: true,
    format: "esm",
    treeShaking: true,
    write: false,
    logLevel: "silent",
    plugins: [unusedModulesDrop],
  });
  return [...new Set(forbidden(result.outputFiles[0]!.text))];
}

describe("what the hosted reader can reach", () => {
  const READER = `export * from "./localdb/hosted-reader.ts";
export * from "./localdb/hosted-reads.ts";`;

  it("makes no write", async () => {
    expect((await reachableCalls(READER)).sort()).toEqual(
      REACHED.map((line) => line.split(": ")[1]).sort(),
    );
  }, 60_000);

  it("would show a device's apply", async () => {
    const calls = await reachableCalls(
      `${READER}\nexport { applyConnection } from "./localdb/device-apply.ts";`,
    );
    expect(calls.length).toBeGreaterThan(REACHED.length);
  }, 60_000);
});
