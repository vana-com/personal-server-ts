import { describe, expect, it, vi } from "vitest";
import { failedLoad, type ScopeLoad } from "../sync/scope-load.js";
import { McpDataReadError, type McpDataReadClient } from "./read-client.js";
import { McpScopeUnavailableError, withScopeLoads } from "./scope-loads.js";
import { MCP_TOOLS, requestedDataScopes } from "./tools.js";
import type { McpConnectionRecord } from "./types.js";

const CHATS = "chatgpt.conversations";
const PROFILE = "spotify.profile";

const connection = (scopes: string[]) =>
  ({
    id: "c",
    grants: [{ grantId: "g", scopes }],
  }) as unknown as McpConnectionRecord;

/** A server whose local copy still holds every scope it ever read. */
function localCopy() {
  const row = (scope: string) => ({
    scope,
    latestCollectedAt: "2026-01-21T10:00:00Z",
    versionCount: 1,
  });
  return {
    enforcesPayment: false,
    listScopes: vi.fn(async () => ({
      scopes: [row(CHATS), row(PROFILE)],
      total: 2,
      limit: 200,
      offset: 0,
    })),
    getScopeMetadata: vi.fn(async (scope: string) => ({
      scope,
      collectedAt: "",
    })),
    readScopeBlocks: vi.fn(async () => ({ status: 200, blocks: [] })),
    readRawScopeFile: vi.fn(async () => ({ status: 200 })),
    readBlockManifest: vi.fn(async () => ({ blocks: [] })),
    searchScopeIndex: vi.fn(async () => ({ status: "hit", hits: [] })),
  } as unknown as Required<McpDataReadClient>;
}

describe("withScopeLoads", () => {
  it.each<[string, ScopeLoad[]]>([
    ["only another scope was loaded", [{ scope: CHATS, state: "loaded" }]],
    ["nothing was loaded", []],
  ])("refuses a scope nobody loaded for this call: %s", async (_why, loads) => {
    const local = localCopy();
    const client = withScopeLoads(local, loads) as Required<McpDataReadClient>;
    const params = { scope: PROFILE, grantId: "g" };
    for (const read of [
      () => client.readScopeBlocks(params),
      () => client.readRawScopeFile(params),
      () => client.readBlockManifest(params),
      () => client.getScopeMetadata(PROFILE, "g"),
    ])
      await expect(read()).rejects.toBeInstanceOf(McpScopeUnavailableError);
    expect(
      await client.searchScopeIndex({ ...params, query: "x", maxResults: 5 }),
    ).toEqual({ status: "missing" });
    const listed = await client.listScopes();
    expect(listed.scopes.map(({ scope }) => scope)).not.toContain(PROFILE);
    expect(listed.total).toBe(listed.scopes.length);
    for (const read of [
      local.readScopeBlocks,
      local.readRawScopeFile,
      local.readBlockManifest,
      local.getScopeMetadata,
      local.searchScopeIndex,
    ])
      expect(read).not.toHaveBeenCalled();
  });

  it("reads what a load covers, by name or by pattern", async () => {
    const client = withScopeLoads(localCopy(), [
      { scope: CHATS, state: "loaded" },
      { scope: "github.*", state: "absent" },
    ]);
    for (const scope of [CHATS, "github.profile"])
      await expect(
        client.readScopeBlocks({ scope, grantId: "g" }),
      ).resolves.toMatchObject({ status: 200 });
    // A grant entry is described by what was found under it.
    for (const scope of ["chatgpt.*", "github.*"])
      await expect(client.getScopeMetadata(scope)).resolves.toBeTruthy();
  });

  it("does not leave a scope out of a search while it has a place free", () => {
    // Loaded for a grant that held CHATS, asked for one that no longer does.
    const client = withScopeLoads(localCopy(), [
      { scope: CHATS, state: "loaded" },
      {
        scope: PROFILE,
        state: "failed",
        reason: "over_limit",
        retryable: false,
      },
    ]);
    const chosen = client.loadedForSearch!([PROFILE], 1);
    expect(chosen.scopes).toEqual([]);
    expect(chosen.skipped).toEqual([]);
    expect(chosen.unavailable).toEqual([
      expect.objectContaining({ scope: PROFILE, retryable: true }),
    ]);
    // With its place taken, it was left out for the limit.
    expect(client.loadedForSearch!([CHATS, PROFILE], 1)).toMatchObject({
      scopes: [CHATS],
      skipped: [PROFILE],
      unavailable: [],
    });
  });
});

describe("requestedDataScopes", () => {
  const granted = [CHATS, PROFILE, "github.*", "write:memory.claude"];
  const everything = [CHATS, "github.*", PROFILE];
  const call = (name: string, args: Record<string, unknown>) =>
    requestedDataScopes(connection(granted), {
      method: "tools/call",
      params: { name, arguments: args },
    });

  it.each(["read_scope", "list_scope_blocks", "get_scope_file"])(
    "takes the one scope %s reads, and no other argument",
    (tool) => {
      expect(call(tool, { scope: CHATS, scopes: [PROFILE] })).toEqual([CHATS]);
      expect(call(tool, { scope: "github.profile" })).toEqual([
        "github.profile",
      ]);
      // The tool refuses these before it reads.
      expect(call(tool, { scope: "gmail.messages" })).toEqual([]);
      expect(call(tool, { scopes: [PROFILE] })).toEqual([]);
    },
  );

  it("takes the scopes a search reads, as the search reads them", () => {
    const search = (args: Record<string, unknown>) =>
      call("search_personal_context", { query: "x", ...args });
    expect(search({ scope: CHATS })).toEqual([CHATS, "github.*", PROFILE]);
    expect(search({ scope: CHATS, scopes: [PROFILE] })).toEqual([PROFILE]);
    expect(
      search({ scopes: [` ${CHATS} `, "github.profile", "gmail.messages"] }),
    ).toEqual([CHATS, "github.profile"]);
  });

  it("takes every granted scope a search asks for, whatever its limit", () => {
    // Only their loads say which of them have data to search.
    const search = (scopes: string[] | undefined, maxScopes: unknown) =>
      call("search_personal_context", { query: "x", scopes, maxScopes });
    expect(search(["gmail.messages", PROFILE, CHATS], 1)).toEqual([
      PROFILE,
      CHATS,
    ]);
    expect(search(undefined, 1)).toEqual(everything);
  });

  it.each([
    "list_granted_sources",
    "request_scope_access",
    "remember",
    "forget",
  ])("takes nothing for %s, which reads nothing", (tool) => {
    expect(call(tool, { scope: CHATS, scopes: [CHATS] })).toEqual([]);
  });

  it.each(["list_granted_scopes", "a_tool_added_later"])(
    "takes everything readable for %s, whatever it was passed",
    (tool) => {
      expect(call(tool, { scope: CHATS, scopes: [CHATS] })).toEqual(everything);
    },
  );

  it("takes the scope a resource read names, and everything else otherwise", () => {
    const ask = (message: unknown) =>
      requestedDataScopes(connection(granted), message);
    const read = (uri: unknown) => ({
      method: "resources/read",
      params: { uri },
    });
    expect(ask(read("vana://scope/github.profile/raw"))).toEqual([
      "github.profile",
    ]);
    expect(ask(read("vana://scope/gmail.messages/raw"))).toEqual([]);
    expect(ask(read("not a uri"))).toEqual(everything);
    expect(ask({ method: "resources/list" })).toEqual(everything);
    expect(
      ask([
        read("vana://scope/github.profile/raw"),
        {
          method: "tools/call",
          params: { name: "read_scope", arguments: { scope: CHATS } },
        },
      ]),
    ).toEqual(["github.profile", CHATS]);
  });
});

describe("a search that runs out of time on its only source", () => {
  const search = MCP_TOOLS.find(
    ({ name }) => name === "search_personal_context",
  )!;
  const run = async (at: "before it" | "after its first page") => {
    const start = Date.now();
    let late = false;
    vi.spyOn(Date, "now").mockImplementation(() =>
      late ? start + 120_000 : start,
    );
    const local = localCopy();
    local.readScopeBlocks.mockImplementation(async () => {
      late = true;
      return { status: 200, blocks: [], nextCursor: "page-2" } as never;
    });
    const loaded = withScopeLoads(local, [{ scope: CHATS, state: "loaded" }]);
    const readClient: McpDataReadClient = {
      ...loaded,
      // Searched page by page, as a hosted server does.
      searchScopeIndex: undefined,
      loadedForSearch(...args) {
        if (at === "before it") late = true;
        return loaded.loadedForSearch!(...args);
      },
    };
    try {
      const result = await search.handler(
        { query: "needle", scopes: [CHATS] },
        { connection: connection([CHATS]), readClient },
      );
      return JSON.parse((result.content[0] as { text: string }).text);
    } finally {
      vi.restoreAllMocks();
    }
  };

  it.each([
    ["before it", "ChatGPT couldn't be loaded"],
    ["after its first page", "Only a part of ChatGPT could be searched"],
  ] as const)(
    "says so in its notice, as a source that timed out does: %s",
    async (at, notice) => {
      const body = await run(at);
      expect(body.results).toEqual([]);
      expect(body.nextSearchCursor).toEqual(expect.any(String));
      expect(body.errors).toEqual([
        expect.objectContaining({
          scope: CHATS,
          error: "search_total_timeout",
        }),
      ]);
      expect(body.notice).toContain(notice);
    },
  );
});

describe("a search whose time runs out between pages and sources", () => {
  const MESSAGES = "chatgpt.messages";
  const search = MCP_TOOLS.find(
    ({ name }) => name === "search_personal_context",
  )!;
  /**
   * Each scope holds one matching block per page, and those in `paged` have a
   * second page. `late` says where the time runs out: at each page read, or
   * while the scopes are chosen.
   */
  const run = async (
    scopes: string[],
    {
      cursor,
      late,
      maxResults,
      paged = [CHATS],
    }: {
      paged?: string[];
      cursor?: string;
      late?: "reading" | "choosing";
      maxResults?: number;
    } = {},
  ) => {
    let now = Date.now();
    vi.spyOn(Date, "now").mockImplementation(() => now);
    const local = localCopy();
    local.readScopeBlocks.mockImplementation((async ({
      scope,
      cursor: page,
    }: {
      scope: string;
      cursor?: string;
    }) => {
      if (late === "reading") now += 120_000;
      return {
        status: 200,
        blocks: [{ id: `${scope}#${page ?? "1"}`, path: "$", value: "needle" }],
        ...(paged.includes(scope) && !page && { nextCursor: "2" }),
      };
    }) as never);
    const loaded = withScopeLoads(
      local,
      scopes.map((scope) => ({ scope, state: "loaded" }) as const),
    );
    const readClient: McpDataReadClient = {
      ...loaded,
      searchScopeIndex: undefined,
      loadedForSearch(...args) {
        if (late === "choosing") now += 120_000;
        return loaded.loadedForSearch!(...args);
      },
    };
    try {
      const result = await search.handler(
        { query: "needle", scopes, cursor, maxResults },
        { connection: connection(scopes), readClient },
      );
      const body = JSON.parse((result.content[0] as { text: string }).text);
      return {
        ...body,
        found: (body.results as Array<{ blockRef: string }>).map(
          ({ blockRef }) => blockRef,
        ),
      };
    } finally {
      vi.restoreAllMocks();
    }
  };

  it("says only a part of a source was searched when one of its scopes was", async () => {
    const body = await run([CHATS, MESSAGES], { late: "reading", paged: [] });
    expect(body.found).toEqual([`${CHATS}#1`]);
    expect(body.errors).toEqual([
      expect.objectContaining({
        scope: MESSAGES,
        error: "search_total_timeout",
      }),
    ]);
    expect(body.notice).toContain("Only a part of ChatGPT could be searched");
    expect(body.notice).not.toContain("couldn't be loaded");
  });

  it("goes on in the source it stopped in, before the next one", async () => {
    const first = await run([CHATS, PROFILE], { late: "reading" });
    expect(first.found).toEqual([`${CHATS}#1`]);
    expect(first.truncatedScopes).toEqual([CHATS]);
    expect(first.errors).toEqual([
      expect.objectContaining({ scope: CHATS, error: "search_total_timeout" }),
    ]);
    const next = await run([CHATS, PROFILE], {
      cursor: first.nextSearchCursor,
    });
    expect(next.found).toEqual([`${CHATS}#2`, `${PROFILE}#1`]);
  });

  it("keeps its place when a continued search runs out before it reads", async () => {
    const first = await run([CHATS], { maxResults: 1 });
    expect(first.found).toEqual([`${CHATS}#1`]);
    const late = await run([CHATS], {
      cursor: first.nextSearchCursor,
      late: "choosing",
      maxResults: 1,
    });
    expect(late.found).toEqual([]);
    expect(late.nextSearchCursor).toBe(first.nextSearchCursor);
    const resumed = await run([CHATS], { cursor: late.nextSearchCursor });
    expect(resumed.found).toEqual([`${CHATS}#2`]);
  });
});

describe("a search that stops early", () => {
  const MESSAGES = "chatgpt.messages";
  const SOURCES = [CHATS, MESSAGES, PROFILE];
  const search = MCP_TOOLS.find(
    ({ name }) => name === "search_personal_context",
  )!;
  const loaded = (scope: string): ScopeLoad => ({ scope, state: "loaded" });
  /**
   * Each scope holds one matching block on each of two pages, and the search
   * has one second. The read of `stall` never answers. The read of `slow`
   * answers 200 ms before the time is up. With `late`, the time runs out
   * while the scopes are chosen. `pages` and `match` change how many pages a
   * scope has and which of them match; `at` sets the clock, in milliseconds
   * after the start, as the read of a page begins.
   */
  const run = async ({
    loads = SOURCES.map(loaded),
    cursor,
    maxResults = 10,
    stall,
    fail,
    slow,
    late,
    pages = () => 2,
    match = () => true,
    at = {},
  }: {
    loads?: ScopeLoad[];
    cursor?: string;
    maxResults?: number;
    stall?: string;
    /** The scope whose reads the server refuses for now. */
    fail?: string;
    slow?: string;
    late?: boolean;
    pages?: (scope: string) => number;
    match?: (scope: string, page: number) => boolean;
    at?: Record<string, number>;
  } = {}) => {
    vi.useFakeTimers();
    const start = Date.now();
    const local = localCopy();
    local.readScopeBlocks.mockImplementation((async ({
      scope,
      cursor: page = "1",
    }: {
      scope: string;
      cursor?: string;
    }) => {
      const id = `${scope}#${page}`;
      if (at[id] !== undefined) vi.setSystemTime(start + at[id]);
      if (id === stall) return new Promise(() => {});
      if (scope === fail)
        throw new McpDataReadError(503, {
          error: { message: "not now", details: { retryable: true } },
        });
      if (id === slow) vi.setSystemTime(start + 800);
      return {
        status: 200,
        blocks: [
          { id, path: "$", value: match(scope, +page) ? "needle" : "other" },
        ],
        ...(+page < pages(scope) && { nextCursor: String(+page + 1) }),
      };
    }) as never);
    const client = withScopeLoads(local, loads);
    const readClient: McpDataReadClient = {
      ...client,
      searchScopeIndex: undefined,
      loadedForSearch(...args) {
        if (late) vi.setSystemTime(start + 1001);
        return client.loadedForSearch!(...args);
      },
    };
    try {
      const answer = search.handler(
        { query: "needle", scopes: ["*"], timeoutMs: 1000, cursor, maxResults },
        { connection: connection(["*"]), readClient },
      );
      await vi.advanceTimersByTimeAsync(1001);
      const result = await answer;
      const body = JSON.parse((result.content[0] as { text: string }).text);
      return {
        ...body,
        isError: result.isError,
        found: ((body.results ?? []) as Array<{ blockRef: string }>).map(
          ({ blockRef }) => blockRef,
        ),
      };
    } finally {
      vi.useRealTimers();
    }
  };

  it("goes on from a page whose read used up the time, in the last source", async () => {
    const first = await run({ stall: `${PROFILE}#2` });
    expect(first.found).toHaveLength(5);
    expect(first.errors).toContainEqual(
      expect.objectContaining({
        scope: PROFILE,
        error: "search_total_timeout",
      }),
    );
    const next = await run({ cursor: first.nextSearchCursor });
    expect(next.found).toEqual([`${PROFILE}#2`]);
  });

  it("goes on from a page whose read used up the time, before the next source", async () => {
    const first = await run({ slow: `${MESSAGES}#1`, stall: `${MESSAGES}#2` });
    expect(first.found).toEqual([`${CHATS}#1`, `${CHATS}#2`, `${MESSAGES}#1`]);
    const next = await run({ cursor: first.nextSearchCursor });
    expect(next.found).toEqual([
      `${MESSAGES}#2`,
      `${PROFILE}#1`,
      `${PROFILE}#2`,
    ]);
  });

  it.each(["storage_unavailable", "key_mismatch"] as const)(
    "gives back its cursor when time ran out before it read, beside a scope that failed: %s",
    async (reason) => {
      const loads = [
        loaded(CHATS),
        failedLoad(MESSAGES, reason),
        loaded(PROFILE),
      ];
      const first = await run({ loads, maxResults: 1 });
      expect(first.found).toEqual([`${CHATS}#1`]);
      const late = await run({
        loads,
        cursor: first.nextSearchCursor,
        maxResults: 1,
        late: true,
      });
      expect(late.error).toBeUndefined();
      expect(late.nextSearchCursor).toBe(first.nextSearchCursor);
      expect(late.errors).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            scope: CHATS,
            error: "search_total_timeout",
          }),
          expect.objectContaining({
            scope: MESSAGES,
            error: "scope_unavailable",
          }),
        ]),
      );
    },
  );

  it("keeps its place in a scope that hit the page cap when a later scope stalls", async () => {
    const opts = {
      loads: [loaded(CHATS), loaded(PROFILE)],
      pages: (scope: string) => (scope === CHATS ? 257 : 1),
      match: (scope: string, page: number) => scope === PROFILE || page === 257,
    };
    const first = await run({ ...opts, stall: `${PROFILE}#1` });
    const next = await run({ ...opts, cursor: first.nextSearchCursor });
    expect([...first.found, ...next.found]).toEqual([
      `${CHATS}#257`,
      `${PROFILE}#1`,
    ]);
  });

  it("does not give a scope twice after the page cap", async () => {
    const opts = {
      loads: [loaded(CHATS), loaded(PROFILE)],
      pages: (scope: string) => (scope === CHATS ? 257 : 1),
      match: (scope: string, page: number) => scope === PROFILE || page === 257,
    };
    const first = await run(opts);
    const next = await run({ ...opts, cursor: first.nextSearchCursor });
    expect([...first.found, ...next.found].sort()).toEqual([
      `${CHATS}#257`,
      `${PROFILE}#1`,
    ]);
  });

  it("keeps the page whose read timed out late, after the time was up", async () => {
    const opts = { loads: [loaded(CHATS), loaded(PROFILE)] };
    // 251 ms are left when the second page's read starts, and starting it
    // takes 6 ms more: its 250 ms timer fires after the search's deadline.
    const first = await run({
      ...opts,
      at: { [`${CHATS}#1`]: 749, [`${CHATS}#2`]: 755 },
      stall: `${CHATS}#2`,
    });
    const next = await run({ ...opts, cursor: first.nextSearchCursor });
    expect([...first.found, ...next.found]).toEqual([
      `${CHATS}#1`,
      `${CHATS}#2`,
      `${PROFILE}#1`,
      `${PROFILE}#2`,
    ]);
  });

  it("tells a source that used up its share of the time as slow, not out of reach", async () => {
    const body = await run({
      loads: [loaded(CHATS), loaded(PROFILE)],
      stall: `${CHATS}#2`,
    });
    expect(body.found).toEqual([`${CHATS}#1`, `${PROFILE}#1`, `${PROFILE}#2`]);
    expect(body.errors).toEqual([
      expect.objectContaining({ scope: CHATS, error: "scope_search_timeout" }),
    ]);
    expect(body.truncatedScopes).toContain(CHATS);
    expect(body.notice).toBe(
      `Only a part of ChatGPT could be searched in time. Search ${CHATS} on its own to reach more of it.`,
    );
  });

  it("tells a source that answered no page in its share of the time as slow", async () => {
    const body = await run({
      loads: [loaded(CHATS), loaded(PROFILE)],
      stall: `${CHATS}#1`,
    });
    expect(body.found).toEqual([`${PROFILE}#1`, `${PROFILE}#2`]);
    expect(body.notice).toBe(
      `ChatGPT took too long to search beside the others. Search ${CHATS} on its own to reach more of it.`,
    );
  });

  it("tells every failure when nothing could be searched", async () => {
    const body = await run({
      loads: [loaded(CHATS), loaded(PROFILE)],
      stall: `${CHATS}#1`,
      fail: PROFILE,
    });
    expect(body.isError).toBe(true);
    expect(body.errors).toEqual([
      expect.objectContaining({ scope: CHATS, error: "scope_search_timeout" }),
      expect.objectContaining({ scope: PROFILE, error: "scope_unavailable" }),
    ]);
    expect(body.notice).toContain("Spotify couldn't be loaded");
    expect(body.notice).toContain(`Search ${CHATS} on its own`);
  });

  it("advises trying again only for the source where that can help", async () => {
    const body = await run({
      loads: [
        loaded(CHATS),
        failedLoad(MESSAGES, "key_mismatch"),
        loaded(PROFILE),
        failedLoad("spotify.tracks", "storage_unavailable"),
      ],
    });
    expect(body.notice).toContain("Only a part of ChatGPT could be searched.");
    expect(body.notice).toContain(
      "Only a part of Spotify could be searched. Try again shortly.",
    );
    expect(body.notice).not.toContain("ChatGPT and Spotify");
  });

  it("does not advise trying again for a missing object", async () => {
    const body = await run({
      loads: [loaded(CHATS), failedLoad(MESSAGES, "object_missing")],
    });
    expect(JSON.stringify(body)).not.toContain("Try again");
  });

  it("names each PDPP source apart", async () => {
    const body = await run({
      loads: [
        loaded(`pdpp.${CHATS}`),
        failedLoad(`pdpp.${PROFILE}`, "storage_unavailable"),
      ],
    });
    expect(body.notice).toContain("Spotify couldn't be loaded");
    expect(body.notice).not.toContain("Pdpp");
  });

  it.each([
    ["storage_unavailable", true],
    ["key_mismatch", false],
  ] as const)(
    "advises trying again only where that can help: %s",
    async (reason, retry) => {
      const body = await run({
        loads: [loaded(CHATS), failedLoad(MESSAGES, reason)],
      });
      expect(body.notice).toContain("Only a part of ChatGPT could be searched");
      expect(body.notice.includes("Try again")).toBe(retry);
    },
  );
});
