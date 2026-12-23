import { build, type BuildFailure } from "esbuild";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";

// The debug page runs the lite server in a browser, so nothing it imports may
// load a Node built-in. This bundles it the way the `bundle-ui` script does and
// fails on any `node:` import, without needing the lite build's generated
// files (those are the full build's job).
it("the browser debug page bundle imports no Node built-in", async () => {
  const unresolvedNodeImports = await build({
    entryPoints: [
      fileURLToPath(new URL("./ps-lite-debug.ts", import.meta.url)),
    ],
    bundle: true,
    format: "esm",
    platform: "browser",
    target: "es2022",
    write: false,
    logLevel: "silent",
  }).then(
    () => [],
    (error: BuildFailure) =>
      error.errors
        .map((message) => message.text)
        .filter((text) => /Could not resolve "node:/.test(text)),
  );
  expect(unresolvedNodeImports).toEqual([]);
}, 30_000);
