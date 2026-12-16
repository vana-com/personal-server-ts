import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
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
    async (onPosition: typeof report): Promise<HostedStreamReader> => {
      report = onPosition;
      return {
        close: closed,
        forGrant(grant: HostedGrant) {
          grants.push(grant);
          const statuses = grant.connectors.map(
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
    registry: {
      listOwnerRows: async () =>
        owned.map(
          (connector) => ({ scope: controlScope(connector, "") }) as never,
        ),
    },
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
      return [...grants.at(-1)!.connectors].sort();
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
    "are all the owner has for %j",
    async (scopes) =>
      expect(
        await reads({ owned: ["github", "chatgpt"] }).connectors(scopes),
      ).toEqual(["chatgpt", "github"]),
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
  it("gives each read the saved positions, and keeps only newer ones", async () => {
    const saved: HostedSourcePosition[] = [];
    const floor = at("chatgpt", 2, 5);
    const r = reads({
      positions: {
        load: async () => [floor],
        save: async (position) => void saved.push(position),
      },
    });
    await r.connectors(["pdpp.chatgpt.*"]);
    expect(r.grants[0]!.floors).toEqual([floor]);
    const newer = at("chatgpt", 2, 6);
    const reconnected = at("chatgpt", 4, 1);
    for (const position of [floor, newer, at("chatgpt", 1, 9), reconnected])
      r.report(position);
    expect(saved).toEqual([newer, reconnected]);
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
      loaded("pdpp.chatgpt.messages"),
      loaded("pdpp.chatgpt.memories"),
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
        "memory.claude",
      ]),
    ).toEqual([
      { scope: "pdpp.spotify.saved_tracks", state: "deleted" },
      { scope: "pdpp.chatgpt.messages", state: "absent" },
      { scope: "memory.claude", state: "absent" },
    ]);
  });
});
