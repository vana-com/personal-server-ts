import { describe, expect, it, vi } from "vitest";
import { buildDataBlocksAsync } from "../storage/blocks/build.js";
import { readBuiltScopeBlocks } from "../storage/blocks/page.js";
import { McpDataReadError, type McpDataReadClient } from "./read-client.js";
import { MCP_TOOLS } from "./memory-tools.js";
import type { McpConnectionRecord } from "./types.js";

const SCOPE = "pdpp.chatgpt.messages";
const WORD = "quasarword";

const search = MCP_TOOLS.find(
  ({ name }) => name === "search_personal_context",
)!;

/** 2,000 messages; every 50th holds the word, so 40 messages do. */
async function messageScope() {
  const records = Array.from({ length: 2000 }, (_, i) => ({
    id: `msg-${i}`,
    conversation_id: `conv-${i % 300}`,
    text:
      `Line ${i}: ${"lorem ipsum dolor ".repeat(6)}` +
      (i % 50 === 0 ? ` ${WORD}` : ""),
  }));
  const built = await buildDataBlocksAsync({
    scope: SCOPE,
    collectedAt: "2026-12-01T00:00:00.000Z",
    content: { records },
  });
  const holding = built.blocks
    .filter((block) => JSON.stringify(block.value).includes(WORD))
    .map((block) => block.id);
  return { built, holding };
}

type Read = McpDataReadClient["readScopeBlocks"];

/** As a server that builds the whole scope for a read: it passes each page. */
const passingPages =
  (read: Read): Read =>
  async (params) => {
    const first = await read(params);
    for (let page = first; params.onPage?.(page) && page.nextCursor;)
      page = await read({ ...params, cursor: page.nextCursor });
    return first;
  };

function client(
  built: Awaited<ReturnType<typeof messageScope>>["built"],
  extra: Partial<McpDataReadClient>,
): McpDataReadClient {
  return {
    enforcesPayment: false,
    listScopes: async () => ({ scopes: [], total: 0, limit: 0, offset: 0 }),
    getScopeMetadata: async () => ({ scope: SCOPE, collectedAt: "" }),
    readScopeBlocks: async ({ cursor, maxBytes }) => ({
      status: 200,
      ...(await readBuiltScopeBlocks(built, {
        cursor,
        maxBytes: maxBytes ?? 64 * 1024,
      })),
    }),
    ...extra,
  } as unknown as McpDataReadClient;
}

const connection = {
  id: "c",
  grants: [{ grantId: "g", scopes: [SCOPE] }],
} as unknown as McpConnectionRecord;

async function searchAll(readClient: McpDataReadClient, maxResults: number) {
  const found: string[] = [];
  let cursor: string | undefined;
  for (let call = 0; call < 50; call += 1) {
    const result = await search.handler(
      { query: WORD, scopes: [SCOPE], maxResults, ...(cursor && { cursor }) },
      { connection, readClient },
    );
    const body = JSON.parse((result.content[0] as { text: string }).text) as {
      results: Array<{ blockRef?: string }>;
      nextSearchCursor?: string;
    };
    found.push(...body.results.map((hit) => hit.blockRef!));
    cursor = body.nextSearchCursor;
    if (!cursor) break;
  }
  return found;
}

describe("a search of one large page", () => {
  it.each([3, 20])(
    "reaches every block that holds the word, %i results at a time",
    async (maxResults) => {
      const { built, holding } = await messageScope();
      expect(holding.length).toBeGreaterThan(5);
      const pageOfAll = 4 * 1024 * 1024;
      const found = await searchAll(
        client(built, {
          searchPageBytes: pageOfAll,
          scopesChangePerCall: true,
        }),
        maxResults,
      );
      expect([...found].sort()).toEqual([...holding].sort());
    },
  );

  it("finds what a search in pages of the default size finds", async () => {
    const { built, holding } = await messageScope();
    // Pages of the caller's size, as on Desktop: unchanged.
    expect((await searchAll(client(built, {}), 20)).sort()).toEqual(
      [...holding].sort(),
    );
  });
});

describe("a search of a scope that is built for every read", () => {
  const hosted = { searchPageBytes: 64 * 1024, scopesChangePerCall: true };

  async function setUp(extra: Partial<McpDataReadClient> = {}) {
    const { built, holding } = await messageScope();
    const perPage = client(built, { ...hosted, ...extra });
    const read = vi.fn(passingPages(perPage.readScopeBlocks));
    return {
      holding,
      perPage,
      read,
      once: { ...perPage, readScopeBlocks: read },
    };
  }
  const ask = async (
    readClient: McpDataReadClient,
    args: Record<string, unknown> = {},
  ) => {
    const { content } = await search.handler(
      { query: WORD, scopes: [SCOPE], ...args },
      { connection, readClient },
    );
    const body = JSON.parse((content[0] as { text: string }).text);
    return { ...body, elapsedMs: 0 } as Record<string, unknown> & {
      results: unknown[];
      nextSearchCursor?: string;
    };
  };

  it.each([1, 3, 20])(
    "answers as one that reads a page at a time, %i results at a time",
    async (maxResults) => {
      const { perPage, once, read, holding } = await setUp();
      let cursor: string | undefined;
      let calls = 0;
      do {
        const args = { maxResults, ...(cursor && { cursor }) };
        const answer = await ask(once, args);
        // The places are the same too, so either goes on from the other's.
        expect(answer).toEqual(await ask(perPage, args));
        cursor = answer.nextSearchCursor;
        calls += 1;
      } while (cursor);
      expect(calls).toBe(Math.ceil(holding.length / maxResults));
      expect(read).toHaveBeenCalledTimes(calls);
    },
  );

  it("reads it once when nothing is found", async () => {
    const { once, read } = await setUp();
    const answer = await ask(once, { query: "absentword" });
    expect(answer).toMatchObject({ results: [], searchedScopes: [SCOPE] });
    expect(read).toHaveBeenCalledTimes(1);
  });

  it("gives nothing that a read found before it was refused", async () => {
    const { once, read } = await setUp();
    const given = read.getMockImplementation()!;
    read.mockImplementation(async (params) => {
      await given(params);
      throw new McpDataReadError(403, { error: "GRANT_REVOKED" });
    });
    const answer = await ask(once);
    expect(answer).toMatchObject({ results: [], errors: [{ status: 403 }] });
  });

  it("gives nothing of another version than the place it goes on from", async () => {
    const { once, read } = await setUp();
    const given = read.getMockImplementation()!;
    let version = 1;
    read.mockImplementation(async (params) => ({
      ...(await given(params)),
      version,
    }));
    const { nextSearchCursor: cursor } = await ask(once, { maxResults: 1 });
    version = 2;
    expect(await ask(once, { maxResults: 1, cursor })).toMatchObject({
      error: "search_cursor_stale",
    });
  });
});
