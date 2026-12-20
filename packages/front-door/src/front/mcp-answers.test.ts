import { expect, it } from "vitest";
import { callsIn, failure, revokedScopes } from "./mcp-answers.js";

const call = (args: unknown, name = "read_scope") => ({
  jsonrpc: "2.0",
  id: 7,
  method: "tools/call",
  params: { name, arguments: args },
});
const grant = (...scopes: string[]) => ({ grantId: "0x1", scopes });

it("tells a tool call why as its result, and anything else as an error", async () => {
  const answer = failure(call({}), "Busy");
  expect(answer.status).toBe(200);
  expect(await answer.json()).toEqual({
    jsonrpc: "2.0",
    id: 7,
    result: { content: [{ type: "text", text: "Busy" }], isError: true },
  });
  const read = { jsonrpc: "2.0", id: "r", method: "resources/read" };
  expect(await failure(read, "Busy").json()).toEqual({
    jsonrpc: "2.0",
    id: "r",
    error: { code: -32000, message: "Busy" },
  });
  const note = { jsonrpc: "2.0", method: "notifications/x" };
  expect(await failure([read, note, call({})], "Busy").json()).toHaveLength(2);
  expect(callsIn([note, null, 1])).toEqual([]);
});

it("finds the scopes that were shared and are not any more", () => {
  const live = [grant("github.*")];
  const dead = [grant("spotify.profile", "github.profile"), grant("notion.*")];
  const revoked = (args: unknown, name?: string) =>
    revokedScopes(call(args, name), live, dead);
  expect(revoked({ scope: "spotify.profile" })).toEqual(["spotify.profile"]);
  expect(revoked({ scope: "notion.pages" })).toEqual(["notion.pages"]);
  expect(
    revoked({ query: "x", scopes: ["github.profile", "notion.*"] }),
  ).toEqual(["notion.*"]);
  expect(revoked({ scope: "github.profile" })).toEqual([]);
  expect(revoked({ scope: "never.shared" })).toEqual([]);
  expect(revoked({ scopes: 5 })).toEqual([]);
  expect(revoked(undefined)).toEqual([]);
  expect(
    revoked({ scopes: ["spotify.profile"] }, "request_scope_access"),
  ).toEqual([]);
  expect(revokedScopes(call({ scope: "spotify.profile" }), live, [])).toEqual(
    [],
  );
});
