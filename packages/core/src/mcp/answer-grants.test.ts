import { describe, expect, it, vi } from "vitest";
import type { ScopeLoad } from "../sync/scope-load.js";
import type { LiveGrant } from "./connection-api.js";
import type { McpDataReadClient } from "./read-client.js";
import { withScopeLoads } from "./scope-loads.js";
import { handleMcpStreamableHttpRequest } from "./server.js";
import type { McpConnectionRecord } from "./types.js";

const CHATS = "pdpp.chatgpt.messages";
const TRACKS = "pdpp.spotify.saved_tracks";
const CHAT_GRANT = { grantId: `0x${"8f".repeat(32)}`, scopes: [CHATS] };
const TRACK_GRANT = { grantId: `0x${"c3".repeat(32)}`, scopes: [TRACKS] };
const BOTH = [CHAT_GRANT, TRACK_GRANT];
const LOADS: ScopeLoad[] = [
  { scope: TRACKS, state: "loaded", collectedAt: "2026-01-21" },
  { scope: CHATS, state: "failed", reason: "too_large", retryable: false },
];

/** A tool call; `live` are the grants the Gateway shows at each check. */
async function call(
  name: string,
  args: object,
  live: readonly LiveGrant[][],
  onDemand = true,
  reads: Partial<McpDataReadClient> = {},
) {
  const client = {
    getScopeMetadata: async (scope: string) => ({ scope }),
    listScopes: vi.fn(),
    ...reads,
  } as unknown as McpDataReadClient;
  const left = [...live];
  const verifyGrantsLive = vi.fn(async () => left.shift()!);
  const response = await handleMcpStreamableHttpRequest(
    new Request("https://fixture.example/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name, arguments: args },
      }),
    }),
    {
      connection: {
        id: "c",
        granteeAddress: "0x1111111111111111111111111111111111111111",
        status: "approved",
        grants: BOTH,
      } as unknown as McpConnectionRecord,
      readClient: client,
      verifyGrantsLive,
      hosted: onDemand
        ? {
            openAnswer: () => ({
              readClient: withScopeLoads(client, LOADS),
              assertCurrent() {},
              takeRecords: () => ({ write: async () => {}, report() {} }),
            }),
          }
        : undefined,
    },
  );
  const { result } = (await response.json()) as {
    result: { isError?: boolean; content: { text: string }[] };
  };
  expect(left).toEqual([]);
  return { isError: result.isError === true, text: result.content[0]!.text };
}

describe("an answer made for grants that changed before it was released", () => {
  it("lists only what is still granted", async () => {
    const { text } = await call("list_granted_scopes", {}, [
      BOTH,
      [TRACK_GRANT],
      [TRACK_GRANT],
    ]);
    expect(text).toContain(TRACKS);
    expect(text).not.toContain(CHATS);
  });

  it("does not say why a scope failed once it is not granted", async () => {
    const read = (live: LiveGrant[][]) =>
      call("read_scope", { scope: CHATS }, live);
    expect((await read([BOTH, BOTH])).text).toContain("too large");
    const { isError, text } = await read([BOTH, [TRACK_GRANT], [TRACK_GRANT]]);
    expect(isError).toBe(true);
    expect(text).toContain("scope_not_granted");
    expect(text).not.toContain("too large");
  });

  it.each([
    ["no grant is left", [BOTH, []]],
    ["the grants keep changing", [BOTH, [TRACK_GRANT], BOTH, [TRACK_GRANT]]],
  ])("is refused when %s", async (_why, live) => {
    const { isError, text } = await call("list_granted_scopes", {}, live);
    expect(isError).toBe(true);
    expect(JSON.parse(text).error).toBe("access_not_confirmed");
    expect(text).not.toContain("pdpp.");
  });

  it("has one time limit, however often it is made", async () => {
    vi.useFakeTimers();
    try {
      const readScopeBlocks = vi
        .fn()
        .mockImplementationOnce(
          () =>
            new Promise((_, reject) =>
              setTimeout(() => reject(new Error("not now")), 20_000),
            ),
        )
        .mockImplementation(() => new Promise(() => {}));
      const start = Date.now();
      const answer = call(
        "read_scope",
        { scope: TRACKS },
        [BOTH, [TRACK_GRANT], [TRACK_GRANT]],
        true,
        { readScopeBlocks },
      ).then((result) => ({ ...result, after: Date.now() - start }));
      await vi.advanceTimersByTimeAsync(60_000);
      const { isError, text, after } = await answer;
      expect(readScopeBlocks).toHaveBeenCalledTimes(2);
      expect(isError).toBe(true);
      expect(text).toContain("timed out");
      expect(after).toBeLessThanOrEqual(31_000);
    } finally {
      vi.useRealTimers();
    }
  });

  it("is not checked again on a server with its own copy", async () => {
    await call("list_granted_scopes", {}, [BOTH], false);
  });
});
