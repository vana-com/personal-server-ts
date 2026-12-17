import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { assertOnlyReads } from "./person-modules.js";

const bundle = new URL("../../dist/person-bundle/", import.meta.url);
it("ships no remote mutation implementation, even from a shared SDK module", () => {
  const code = readFileSync(new URL("person.mjs", bundle), "utf8");
  // The only POST constructed here is the in-process MCP request.
  expect(code.match(/method:"(?:POST|PUT|PATCH|DELETE)"/g)).toEqual([
    'method:"POST"',
  ]);
  expect(
    code.match(/registerDataPoint\(|revokeGrant\(|postBatch\(|\.upload\(/g),
  ).toBeNull();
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
  const { readdir } = await import("node:fs/promises");
  expect((await readdir(bundle)).sort()).toEqual(["modules.txt", "person.mjs"]);
});
