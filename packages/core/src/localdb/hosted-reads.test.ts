import { describe, expect, it, vi } from "vitest";
import {
  LEGACY_SCOPE_BINDINGS,
  legacyAliasScopes,
} from "../legacy-projection/index.js";
import { sourceStreams } from "../stream-sync-read/declarations/source-streams.generated.js";
import {
  HostedReadError,
  type HostedGrant,
  type HostedSourcePosition,
  type HostedSourceState,
  type HostedSourceStatus,
  type HostedStreamReader,
} from "./hosted-reader.js";
import {
  createHostedStreamReads,
  type HostedStreamReadsOptions,
} from "./hosted-reads.js";

const at = (
  connector: string,
  controlVersion: number,
  logPosition: number,
): HostedSourcePosition => ({
  connector,
  namespace: "",
  controlVersion,
  logPosition,
});
const input = {
  scope: "pdpp.chatgpt.conversations",
  connection: null,
  cursor: null,
  legacyFile: false,
  isOwnerView: false,
} as Parameters<ReturnType<HostedStreamReader["forGrant"]>["resolve"]>[0];

/** Reads over a reader that only says what it was asked. */
function reads(
  options: Partial<HostedStreamReadsOptions> & {
    state?: HostedSourceState;
    /** States that differ from `state`, by connector. */
    states?: Record<string, HostedSourceState>;
    /** What the reader finds for a grant to everything. */
    owned?: string[];
    /** Every scope the ready sources hold. */
    held?: string[];
  } = {},
) {
  const {
    state = { state: "loading" },
    states = {},
    owned = [],
    held = [],
    ...overrides
  } = options;
  const grants: HostedGrant[] = [];
  const closed = vi.fn(async () => undefined);
  let report: (position: HostedSourcePosition) => void = () => undefined;
  const open = vi.fn(
    async (
      _known: readonly HostedSourcePosition[],
      onPosition: typeof report,
    ): Promise<HostedStreamReader> => {
      report = onPosition;
      return {
        close: closed,
        forGrant(grant: HostedGrant) {
          grants.push(grant);
          const { connectors } = grant;
          const statuses = (connectors === "all" ? owned : connectors).map(
            (connector) =>
              ({
                connector,
                namespace: "",
                ...(states[connector] ?? state),
              }) as HostedSourceStatus,
          );
          return {
            list: async ({ canRead }: { canRead(scope: string): boolean }) => ({
              scopes: held
                .filter(canRead)
                .map((scope) => ({ scope, latestCollectedAt: "2026-01-21" })),
              sources: statuses,
            }),
            resolve: async () => {
              throw new HostedReadError(
                503,
                "SOURCE_FAILED",
                "not for people",
                true,
                statuses,
              );
            },
          };
        },
      } as unknown as HostedStreamReader;
    },
  );
  const warn = vi.fn();
  const made = createHostedStreamReads({
    open,
    streamScopeDeclarations: sourceStreams,
    aliasScopes: () => LEGACY_SCOPE_BINDINGS.keys(),
    aliasTargets: legacyAliasScopes,
    waitMs: 50,
    logger: { warn },
    ...overrides,
  });
  const list = { canRead: () => true };
  return {
    made,
    open,
    closed,
    warn,
    grants,
    report: (position: HostedSourcePosition) => report(position),
    connectors: async (scopes: string[] | null) => {
      await made.forGrant(scopes).list(list);
      const { connectors: asked } = grants.at(-1)!;
      return asked === "all" ? asked : [...asked].sort();
    },
    sources: async (scopes: string[]) =>
      (await made.forGrant(scopes).list(list)).sources,
  };
}

describe("the sources a grant names", () => {
  it.each([
    [["pdpp.chatgpt.conversations"], ["chatgpt"]],
    [["pdpp.chatgpt.*"], ["chatgpt"]],
    // The connector's own name differs from its source's.
    [["pdpp.claude.conversations"], ["anthropic"]],
    [["chatgpt.conversations"], ["chatgpt"]],
    [["chatgpt.*"], ["chatgpt"]],
    [["memory.claude"], []],
    [["pdpp.unheard_of.things"], []],
    [
      ["pdpp.chatgpt.messages", "pdpp.spotify.saved_tracks"],
      ["chatgpt", "spotify"],
    ],
  ])("%j", async (scopes, connectors) => {
    const asked = await reads({ owned: ["github"] }).connectors(scopes);
    expect(asked).toEqual(expect.arrayContaining(connectors));
    expect(asked).not.toContain("github");
  });

  it.each([[null], [["*"]], [["pdpp.*"]]])(
    "are left to the reader's own listing for %j",
    async (scopes) => expect(await reads().connectors(scopes)).toBe("all"),
  );
});

describe("what a person reads about a source", () => {
  const failed = (reason: string, retryable: boolean) =>
    ({ state: "failed", reason, retryable }) as HostedSourceState;
  it.each([
    [
      { state: "loading" },
      "Your ChatGPT data is still loading. Try again in a few seconds.",
      true,
    ],
    [
      { state: "too_large", bytes: 2, maxBytes: 1 },
      "Your ChatGPT data is too large for always-on right now. Open Vana on your computer to use it.",
      false,
    ],
    [
      { state: "update_required" },
      "Always-on needs an update before it can read this source.",
      false,
    ],
    [
      { state: "deleted", position: at("chatgpt", 2, 0) },
      "This source was disconnected.",
      false,
    ],
    [
      failed("storage_unavailable", true),
      "Vana can't reach your data right now. Try again shortly.",
      true,
    ],
    [
      failed("unreadable", false),
      "Always-on needs to be set up again in Vana.",
      false,
    ],
    [
      failed("key_mismatch", false),
      "Always-on needs to be set up again in Vana.",
      false,
    ],
    [
      failed("invalid_data", false),
      "Always-on can't read your ChatGPT data. Open Vana on your computer to use it.",
      false,
    ],
    [
      failed("gateway_refused", false),
      "Always-on can't read your ChatGPT data. Open Vana on your computer to use it.",
      false,
    ],
    [
      failed("no_control", true),
      "Vana can't reach your data right now. Try again shortly.",
      true,
    ],
    [
      failed("database_failed", true),
      "Vana can't reach your data right now. Try again shortly.",
      true,
    ],
    [
      failed("over_budget", false),
      "That is too much data for always-on to read at once. Ask about one source at a time.",
      false,
    ],
  ] as [HostedSourceState, string, boolean][])(
    "%j",
    async (state, message, retryable) => {
      const { sources, made } = reads({ state });
      const scope = "pdpp.chatgpt.conversations";
      expect(await sources([scope])).toMatchObject([
        { source: "chatgpt", name: "ChatGPT", message, retryable },
      ]);
      await expect(made.forGrant([scope]).resolve(input)).rejects.toMatchObject(
        { message, details: { retryable } },
      );
    },
  );

  it("never reports missing verification history as loaded beside another source", async () => {
    const chat = "pdpp.chatgpt.conversations";
    const spotify = "pdpp.spotify.saved_tracks";
    const { made } = reads({
      states: {
        chatgpt: failed("history_unavailable", true),
        spotify: { state: "ready", position: at("spotify", 1, 1) },
      },
      held: [spotify],
    });
    const missing = {
      scope: chat,
      state: "failed",
      reason: "history_unavailable",
      retryable: true,
    };
    expect(await made.load([chat, spotify])).toMatchObject([
      missing,
      { scope: spotify, state: "loaded" },
    ]);
    expect(await made.load([chat])).toEqual([missing]);
  });

  it("does not hide a history gap when another input of the same scope needs a separate read", async () => {
    const alias = "combined.conversations";
    const { made } = reads({
      aliasScopes: () => [alias],
      aliasTargets: () =>
        legacyAliasScopes("chatgpt.conversations").flatMap((target) => [
          target,
          { ...target, connector: "anthropic" },
        ]),
      states: {
        chatgpt: failed("history_unavailable", true),
        anthropic: failed("over_budget", false),
        spotify: { state: "ready", position: at("spotify", 1, 1) },
      },
    });
    const [combined] = await made.load([alias, "pdpp.spotify.saved_tracks"]);
    expect(combined).toMatchObject({
      scope: alias,
      state: "failed",
      reason: "history_unavailable",
      retryable: true,
    });
  });

  it.each([
    ["chatgpt", "anthropic"],
    ["anthropic", "chatgpt"],
  ])(
    "puts a history gap ahead of a lack of room in one scope (%s first)",
    async (first, second) => {
      const alias = "combined.conversations";
      const { made } = reads({
        aliasScopes: () => [alias],
        aliasTargets: () =>
          legacyAliasScopes("chatgpt.conversations").flatMap((target) => [
            { ...target, connector: first! },
            { ...target, connector: second! },
          ]),
        states: {
          chatgpt: failed("history_unavailable", true),
          anthropic: failed("over_budget", false),
        },
      });
      expect(await made.load([alias])).toMatchObject([
        { scope: alias, state: "failed", reason: "history_unavailable" },
      ]);
      await expect(
        made.forGrant([alias]).resolve({ ...input, scope: alias }),
      ).rejects.toMatchObject({
        message: expect.not.stringContaining("one source at a time"),
        details: { retryable: true },
      });
    },
  );

  it("says nothing of a source that loaded, or that the owner has not", async () => {
    for (const state of [
      { state: "ready", position: at("chatgpt", 1, 1) },
      { state: "absent" },
    ] as const) {
      const [source] = await reads({ state }).sources(["pdpp.chatgpt.*"]);
      expect(source).not.toHaveProperty("message");
    }
  });
});

it("says to set always-on up again when the key cannot be used", async () => {
  const { made } = reads({
    open: async () => {
      throw Object.assign(new Error("bad key"), {
        code: "STREAM_SYNC_KEY_CONFIG",
      });
    },
  });
  await expect(made.forGrant(null).resolve(input)).rejects.toMatchObject({
    errorCode: "ALWAYS_ON_SETUP_REQUIRED",
    details: { retryable: false },
  });
  expect(await made.load(["pdpp.chatgpt.*"])).toEqual([
    {
      scope: "pdpp.chatgpt.*",
      state: "failed",
      reason: "key_mismatch",
      retryable: false,
    },
  ]);
});

it("opens one reader for all reads, and again only after it failed", async () => {
  const r = reads();
  r.open.mockRejectedValueOnce(new Error("no memory"));
  await expect(r.connectors(["pdpp.chatgpt.*"])).rejects.toThrow("no memory");
  await Promise.all([
    r.connectors(["pdpp.chatgpt.*"]),
    r.connectors(["pdpp.spotify.*"]),
  ]);
  expect(r.open).toHaveBeenCalledTimes(2);
});

it("refuses every read once closed, and closes the reader", async () => {
  const r = reads();
  await r.connectors(["pdpp.chatgpt.*"]);
  await r.made.close();
  expect(r.closed).toHaveBeenCalledOnce();
  await expect(r.connectors(["pdpp.chatgpt.*"])).rejects.toMatchObject({
    errorCode: "READER_CLOSED",
  });
});

describe("the position store", () => {
  it("gives each reader the newest positions, and saves only newer ones", async () => {
    const saved: HostedSourcePosition[] = [];
    const floor = at("chatgpt", 2, 5);
    const r = reads({
      positions: {
        load: async () => [floor],
        save: async (position) => void saved.push(position),
      },
    });
    await r.connectors(["pdpp.chatgpt.*"]);
    expect(r.open.mock.lastCall![0]).toEqual([floor]);
    const newer = at("chatgpt", 2, 6);
    const reconnected = at("chatgpt", 4, 1);
    for (const position of [floor, newer, at("chatgpt", 1, 9), reconnected])
      r.report(position);
    expect(saved).toEqual([newer, reconnected]);
    // The same place, now with the hash of what is there.
    const checked = { ...reconnected, logHash: "0x1" };
    r.report(checked);
    r.report(reconnected);
    expect(saved).toEqual([newer, reconnected, checked]);
  });

  it("refuses reads it has no saved positions for, until it has", async () => {
    const load = vi
      .fn<() => Promise<HostedSourcePosition[]>>()
      .mockRejectedValueOnce(new Error("store down"))
      .mockResolvedValue([]);
    const r = reads({ positions: { load, save: async () => undefined } });
    await expect(r.connectors(["pdpp.chatgpt.*"])).rejects.toMatchObject({
      details: { retryable: true },
    });
    expect(r.open).not.toHaveBeenCalled();
    await r.connectors(["pdpp.chatgpt.*"]);
  });

  it("goes on when a position is not saved", async () => {
    const r = reads({
      positions: {
        load: async () => [],
        save: async () => {
          throw new Error("store down");
        },
      },
    });
    await r.connectors(["pdpp.chatgpt.*"]);
    r.report(at("chatgpt", 1, 1));
    await vi.waitFor(() => expect(r.warn).toHaveBeenCalledOnce());
  });
});

describe("the wait of one request", () => {
  const scope = "pdpp.chatgpt.conversations";
  const late = {
    message: "Your ChatGPT data is still loading. Try again in a few seconds.",
    details: { retryable: true },
  };

  it("is shared by its load and the reads after it", async () => {
    const { made, grants } = reads({ waitMs: 40_000 });
    const request = made.forRequest();
    expect(request.forRequest()).toBe(request);
    await request.load([scope]);
    // What is left is for the reads, which only confirm what was loaded.
    expect(grants[0]!.waitMs).toBeGreaterThan(34_000);
    expect(grants[0]!.waitMs).toBeLessThanOrEqual(35_000);
    await request.forGrant([scope]).list({ canRead: () => true });
    expect(grants[1]!.waitMs).toBeLessThanOrEqual(5_000);
    // A read outside a request still waits for its own load.
    await made.forGrant([scope]).list({ canRead: () => true });
    expect(grants[2]!.waitMs).toBeGreaterThan(39_000);
  });

  it("counts from when the request began, for a read that loads by itself", async () => {
    const { made, grants } = reads({ waitMs: 40_000 });
    const request = made.since(Date.now() - 15_000);
    const list = (from: typeof request) =>
      from.forGrant([scope]).list({ canRead: () => true });
    await list(request);
    expect(grants[0]!.waitMs).toBeGreaterThan(24_000);
    expect(grants[0]!.waitMs).toBeLessThanOrEqual(25_000);
    // Made again, it has what is left of the same wait.
    const again = request.forAnswer({ afresh: true });
    expect(again.deadlineAt).toBe(request.deadlineAt);
    const over = made.since(Date.now() - 41_000);
    await expect(list(over)).rejects.toMatchObject(late);
  });

  it("ends a read that begins late, and a wait for a turn", async () => {
    const { made } = reads({ waitMs: 60, maxConcurrentBodies: 1 });
    const giveBack = await made.takeTurn();
    const request = made.forRequest();
    await expect(request.takeTurn()).rejects.toMatchObject({
      code: 503,
      details: { retryable: true },
    });
    // A timer can fire a millisecond before Date.now() reaches the deadline.
    await vi.waitFor(() =>
      expect(Date.now()).toBeGreaterThanOrEqual(request.deadlineAt),
    );
    await expect(
      request.forGrant([scope]).list({ canRead: () => true }),
    ).rejects.toMatchObject(late);
    giveBack();
    (await made.forRequest().takeTurn())();
  });

  it("covers a reader that is slow to open", async () => {
    const never = () => new Promise<never>(() => undefined);
    const start = Date.now();
    const request = reads({ open: never, waitMs: 40 }).made.forRequest();
    expect(await request.load(["*"])).toMatchObject([
      { scope: "*", state: "failed", retryable: true },
    ]);
    await expect(
      request.forGrant(["*"]).list({ canRead: () => true }),
    ).rejects.toMatchObject({ details: { retryable: true } });
    expect(Date.now() - start).toBeLessThan(1_000);
  });
});

describe("turns to hold a scope in memory", () => {
  it("gives out only so many at once, in the order asked", async () => {
    const { made } = reads({ maxConcurrentBodies: 2 });
    const order: number[] = [];
    let now = 0;
    let most = 0;
    await Promise.all(
      Array.from({ length: 6 }, async (_, i) => {
        const giveBack = await made.takeTurn();
        order.push(i);
        most = Math.max(most, ++now);
        await new Promise((resolve) => setTimeout(resolve, 5));
        now--;
        giveBack();
        // Given back once, however often it is called.
        giveBack();
      }),
    );
    expect(most).toBe(2);
    expect(order).toEqual([0, 1, 2, 3, 4, 5]);
  });

  it("lets a wait be given up, without losing a turn", async () => {
    const { made } = reads({ maxConcurrentBodies: 1 });
    const giveBack = await made.takeTurn();
    const gone = new AbortController();
    const waiting = made.takeTurn(gone.signal);
    const next = made.takeTurn();
    gone.abort(new Error("timed out"));
    await expect(waiting).rejects.toThrow("timed out");
    await expect(made.takeTurn(gone.signal)).rejects.toThrow("timed out");
    giveBack();
    (await next)();
    (await made.takeTurn())();
  });
});

describe("what a load says about each scope", () => {
  const ready = { state: "ready", position: at("x", 1, 1) } as const;
  const deleted = { state: "deleted", position: at("x", 2, 0) } as const;
  const loaded = (scope: string) => ({
    scope,
    state: "loaded",
    collectedAt: "2026-01-21",
  });

  it("answers a pattern with every scope under it", async () => {
    const { made } = reads({
      state: ready,
      held: ["pdpp.chatgpt.messages", "pdpp.chatgpt.memories", "ps.secret"],
    });
    expect(
      await made.load(["pdpp.chatgpt.*", "pdpp.chatgpt.messages"]),
    ).toEqual([
      loaded("pdpp.chatgpt.memories"),
      loaded("pdpp.chatgpt.messages"),
    ]);
  });

  it("names the one source that failed under a grant to everything", async () => {
    const { made } = reads({
      state: ready,
      states: { anthropic: { state: "loading" }, spotify: deleted },
      owned: ["chatgpt", "anthropic", "spotify"],
      held: ["pdpp.chatgpt.messages"],
    });
    expect(await made.load(["*"])).toEqual([
      loaded("pdpp.chatgpt.messages"),
      {
        scope: "pdpp.claude.*",
        state: "failed",
        reason: "loading",
        retryable: true,
      },
    ]);
  });

  it("tells a deleted source, a missing one and an unknown name apart", async () => {
    const { made } = reads({
      state: { state: "absent" },
      states: { spotify: deleted },
    });
    expect(
      await made.load([
        "pdpp.spotify.saved_tracks",
        "pdpp.chatgpt.messages",
        "gmail.messages",
        "gmail.*",
      ]),
    ).toEqual([
      { scope: "pdpp.spotify.saved_tracks", state: "deleted" },
      { scope: "pdpp.chatgpt.messages", state: "absent" },
      ...["gmail.messages", "gmail.*"].map((scope) => ({
        scope,
        state: "failed",
        reason: "unknown_name",
        retryable: false,
      })),
    ]);
  });

  it("answers for no more scopes than asked, and takes none for what has no data", async () => {
    const { made, grants } = reads({
      state: ready,
      states: { anthropic: { state: "loading" }, spotify: deleted },
      owned: ["chatgpt", "anthropic", "spotify"],
      held: ["pdpp.chatgpt.messages", "pdpp.chatgpt.memories"],
    });
    const over = (scope: string) => ({
      scope,
      state: "failed",
      reason: "over_limit",
      retryable: false,
    });
    expect(await made.load(["*"], { limit: 1 })).toEqual([
      loaded("pdpp.chatgpt.memories"),
      over("pdpp.chatgpt.messages"),
      expect.objectContaining({ scope: "pdpp.claude.*", reason: "loading" }),
    ]);
    // It loads the next one asked for instead, and no more than that.
    grants.length = 0;
    expect(
      await made.load(
        ["pdpp.spotify.saved_tracks", "pdpp.chatgpt.*", "pdpp.github.*"],
        { limit: 1 },
      ),
    ).toEqual([
      { scope: "pdpp.spotify.saved_tracks", state: "deleted" },
      loaded("pdpp.chatgpt.memories"),
      over("pdpp.chatgpt.messages"),
      over("pdpp.github.*"),
    ]);
    expect(grants.map(({ connectors }) => connectors)).toEqual([
      ["spotify"],
      ["chatgpt"],
    ]);
  });

  it("ends with its caller, and begins nothing for one that left", async () => {
    const caller = new AbortController();
    const open = vi.fn(() => new Promise<never>(() => undefined));
    const { made, warn } = reads({ open, waitMs: 60_000 });
    const load = made.load(["*"], { signal: caller.signal });
    caller.abort();
    expect(await load).toMatchObject([{ scope: "*", state: "failed" }]);
    expect(open).toHaveBeenCalledTimes(1);
    const late = reads({ open, waitMs: 60_000 });
    await late.made.load(["*"], { signal: caller.signal });
    expect(open).toHaveBeenCalledTimes(1);
    expect(warn).not.toHaveBeenCalled();
  });
});
