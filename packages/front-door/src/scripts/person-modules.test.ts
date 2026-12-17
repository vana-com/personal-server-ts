import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { bundlePerson } from "./bundle-person.js";
import { assertOnlyReads } from "./person-modules.js";

const bundle = new URL("../../dist/person-bundle/", import.meta.url);
it("rejects a bundle containing the MCP write client", async () => {
  const outDir = await mkdtemp(join(tmpdir(), "person-write-"));
  try {
    await expect(
      bundlePerson({
        entry: "packages/core/dist/mcp/write-client.js",
        outDir,
      }),
    ).rejects.toThrow("core/mcp/write-client.js");
  } finally {
    await rm(outDir, { recursive: true, force: true });
  }
});

it("recognizes the same read modules with Windows path separators", () => {
  assertOnlyReads({
    modules: ["C:\\repo\\packages\\core\\dist\\mcp\\read-client.js"],
    imports: [],
  });
});

it("requires review of new dependencies, including innocently named ones", () => {
  expect(() =>
    assertOnlyReads({
      modules: ["node_modules/viem/node_modules/unreviewed/index.js"],
      imports: [],
    }),
  ).toThrow();
  for (const path of [
    "core/mcp/memory-tools",
    "core/mcp/write-client",
    "core/sync/workers/delete",
    "core/publication/publish",
    "core/mcp/new-helper",
    "server/routes/mcp",
    "front-door/person/unknown",
  ]) {
    const [pkg, ...rest] = path.split("/");
    expect(() =>
      assertOnlyReads({
        modules: [`packages/${pkg}/dist/${rest.join("/")}.js`],
        imports: [],
      }),
    ).toThrow();
  }
});

it("ships its SQLite worker inside the single program", async () => {
  expect((await readdir(bundle)).sort()).toEqual(["modules.txt", "person.mjs"]);
});
