// The hosted reader must not be able to reach code that publishes, deletes,
// compacts, erases or signs. Files of the engine hold both reads and writes
// (`apply.ts` reads for the reader and publishes for a device), so a list of
// imported files cannot say it. This bundles the reader's entry and keeps only
// what a function of it can reach, dynamic imports included, and looks at that.
import { fileURLToPath } from "node:url";
import { build, type Plugin } from "esbuild";
import { expect, it } from "vitest";

const SRC = fileURLToPath(new URL("..", import.meta.url));
const STREAM_SYNC = fileURLToPath(
  new URL("../../../stream-sync/src/index.ts", import.meta.url),
);

/** Modules whose only use is a write. No byte of one may be reachable. */
const WRITES = [
  /^localdb\/(publish|log-publish|batch-|log-recommit|log-rebase|log-seed)/,
  /^localdb\/(log-compact|log-fold|log-changed-keys|log-erase|log-publication-clock)/,
  /^localdb\/(delete|delete-batch|delete-lifetime|delete-status|owner-delete)\.ts$/,
  /^localdb\/(legacy-|import-readback|import-snapshot|seed|replace)/,
  /^localdb\/(run-intake|run-end|run-receipts|admit|unwrite|cycle|sync)\.ts$/,
  /^localdb\/(delta-apply|blobs|system-streams|log-tombstone-recovery)\.ts$/,
  /^stream-sync\/(publish-plan|intake|run-finish-plan|seed-staging)\.ts$/,
  /^stream-sync\/(registry|blobs|delete-metadata|memory-registry)\.ts$/,
  // `scope-load.ts` holds the names and messages of load outcomes.
  /^(signing|gateway|sync(?!\/scope-load\.ts$)|storage\/adapters)\//,
];
/** Calls of the ports' writes, wherever the code that makes them lives. */
const WRITE_CALLS =
  /\.(post|postConditional|postBatch|signAddData|signTypedData|signMessage|encryptPart)\b|\bkeys\.encrypt\b|\bblobs\.(put|exists|delete)\b/g;
const EXTERNAL = /^(@noble\/(hashes|ciphers)\/[a-z0-9]+|zod)$/;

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

async function reachable(contents: string) {
  const result = await build({
    stdin: { contents, resolveDir: SRC, loader: "ts" },
    absWorkingDir: SRC,
    bundle: true,
    format: "esm",
    treeShaking: true,
    metafile: true,
    write: false,
    logLevel: "silent",
    plugins: [unusedModulesDrop],
  });
  const output = Object.values(result.metafile.outputs)[0]!;
  const modules = Object.entries(output.inputs)
    .filter(([, { bytesInOutput }]) => bytesInOutput > 0)
    .map(([path]) => path);
  return {
    modules,
    writes: modules.filter((path) => WRITES.some((rule) => rule.test(path))),
    calls: [...new Set(result.outputFiles[0]!.text.match(WRITE_CALLS) ?? [])],
    externals: [...new Set(output.imports.map(({ path }) => path))],
  };
}

const READER = `export * from "./localdb/hosted-reader.ts";
export * from "./localdb/hosted-reads.ts";`;

it("the hosted reader reaches no code that writes or signs", async () => {
  const { modules, writes, calls, externals } = await reachable(READER);
  expect(modules).toContain("localdb/log-apply.ts");
  expect(modules).toContain("localdb/hosted-reads.ts");
  expect(writes).toEqual([]);
  expect(calls).toEqual([]);
  expect(externals.filter((path) => !EXTERNAL.test(path))).toEqual([]);
}, 60_000);

// What the check above would say if the reader could write.
it.each([
  ["a device's apply", `export { applyConnection } from "./localdb/apply.ts";`],
  [
    "a device's resolver",
    `export { createLocalResolver } from "./localdb/resolve.ts";`,
  ],
  [
    "a publisher imported at run time",
    `export const later = () => import("./localdb/log-publish.ts");`,
  ],
  [
    "a device's delete",
    `export { createConnectionDeleter } from "./localdb/delete.ts";`,
  ],
])(
  "the check sees %s",
  async (_name, line) => {
    const { writes, calls } = await reachable(`${READER}\n${line}`);
    expect(writes).not.toEqual([]);
    expect(calls).not.toEqual([]);
  },
  60_000,
);
