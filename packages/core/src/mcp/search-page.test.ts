import { describe, expect, it } from "vitest";
import { buildDataBlocksAsync } from "../storage/blocks/build.js";
import { readBuiltScopeBlocks } from "../storage/blocks/page.js";
import type { McpDataReadClient } from "./read-client.js";
import { MCP_TOOLS } from "./tools.js";
import type { McpConnectionRecord } from "./types.js";

const SCOPE = "pdpp.chatgpt.messages";
const WORD = "quasarword";

const search = MCP_TOOLS.find(
  ({ name }) => name === "search_personal_context",
)!;

/** 2,000 messages; every 50th holds the word, so 40 messages in 11 blocks. */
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
