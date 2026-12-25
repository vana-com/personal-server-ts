import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import type {
  OnDemandGrantReads,
  OnDemandRequestReads,
  OnDemandStreamReads,
  StreamSourceNotice,
} from "../api/on-demand-reads.js";
import { ProtocolError } from "../errors/catalog.js";
import { isSystemScope } from "../policy/reserved-scopes.js";
import {
  failedLoad,
  incompleteNotice,
  isScopePattern,
  loadPlaces,
  scopeLoadMessage,
  scopePatternCovers,
  scopeSourceName,
  type ScopeLoad,
  type ScopeLoadFailure,
} from "../sync/scope-load.js";
import { createGrantedSources, type SourceNames } from "./granted-sources.js";
import {
  HostedReadError,
  type HostedGrantReader,
  type HostedSourceId,
  type HostedSourcePosition,
  type HostedSourceStatus,
  type HostedStreamReader,
} from "./hosted-reader.js";

/**
 * A store may seed a whole reader or fetch each source when first needed.
 * Both loads fail closed. Saves are advisory and never delay an answer.
 */
export interface HostedPositionStore {
  load(): Promise<readonly HostedSourcePosition[]>;
  listSources?(): Promise<readonly HostedSourceId[]>;
  onFailure?(): void;
  onForget?(source: HostedSourceId): void;
  loadSource?(source: HostedSourceId): Promise<HostedSourcePosition | null>;
  save(position: HostedSourcePosition): Promise<void>;
}

const NO_POSITION_STORE: HostedPositionStore = {
  load: async () => [],
  save: async () => undefined,
};

/** The most a read of a loaded source waits for the Gateway to confirm it. */
const CONFIRM_WAIT_MS = 5_000;
/** The part of a request's wait its load leaves for the reads after it. */
const CONFIRM_SHARE = 1 / 4;

/** Holds the same declarations and aliases the reader was given. */
export interface HostedStreamReadsOptions extends SourceNames {
  /**
   * Opens the one reader of this process. Called again after it failed. The
   * reader refuses what is older than `knownPositions`, and all it read since.
   */
  readonly open: (
    knownPositions: readonly HostedSourcePosition[],
    onPosition: (position: HostedSourcePosition) => void,
    positions: HostedPositionStore,
  ) => Promise<HostedStreamReader>;
  readonly positions?: HostedPositionStore;
  readonly waitMs: number;
  /** How many reads may hold a whole scope in memory at once. Default 2. */
  readonly maxConcurrentBodies?: number;
  readonly logger: {
    warn(details: Record<string, unknown>, message: string): void;
  };
}

export interface HostedStreamReads extends OnDemandStreamReads {
  invalidatePosition(
    source: HostedSourceId,
    reason: "behind" | "conflict",
  ): void;
  /** Drops all loaded data. Every later read is refused. */
  close(): Promise<void>;
}

type LoadOptions = NonNullable<Parameters<OnDemandStreamReads["load"]>[1]>;
type UnavailableLoad = Extract<ScopeLoad, { state: "failed" | "deleted" }>;

/** What a source's status means for a scope that reads from it. */
function unavailable(
  scope: string,
  status: HostedSourceStatus,
): UnavailableLoad | null {
  switch (status.state) {
    case "ready":
    case "absent":
    // A read names only sources its grant covers.
    case "not_granted":
      return null;
    case "deleted":
      return { scope, state: "deleted" };
    case "loading":
    case "too_large":
    case "update_required":
      return failedLoad(scope, status.state);
    case "failed": {
      const { reason, retryable } = status;
      switch (reason) {
        case "gateway_unavailable":
        case "storage_unavailable":
        case "object_missing":
        case "unreadable":
        case "key_mismatch":
        case "history_unavailable":
        case "over_budget":
          return { scope, state: "failed", reason, retryable };
        default:
          return failedLoad(
            scope,
            retryable || reason === "closed"
              ? "gateway_unavailable"
              : "invalid_data",
          );
      }
    }
  }
}

/** Why a read failed before it could say how any one source stands. */
function failureOf(error: unknown): ScopeLoadFailure | null {
  if ((error as { code?: unknown } | null)?.code === "STREAM_SYNC_KEY_CONFIG")
    return "key_mismatch";
  if (!(error instanceof HostedReadError)) return null;
  switch (error.errorCode) {
    case "GATEWAY_UNAVAILABLE":
    case "READER_CLOSED":
    // Outside the load of any one source: the reader's own database.
    case "SOURCE_FAILED":
      return "gateway_unavailable";
    case "GATEWAY_REFUSED":
      return "invalid_data";
    case "READ_CHANGED":
    case "SOURCE_LOADING":
      return "loading";
    default:
      return null;
  }
}

/**
 * The reads of a hosted server: chooses the sources a grant names, so nothing
 * else is loaded, and says in plain words why a source has no answer.
 */
export function createHostedStreamReads(
  options: HostedStreamReadsOptions,
): HostedStreamReads {
  const { named, connectorsOf, connectorsFor, patternOf } =
    createGrantedSources(options);

  function notice(
    status: HostedSourceStatus,
    entries: readonly string[],
  ): StreamSourceNotice {
    const pattern = patternOf(status.connector);
    const why = unavailable(pattern, status);
    return {
      source: status.connector,
      name: scopeSourceName(pattern)!,
      state: status.state,
      ...(why && {
        message: scopeLoadMessage(why),
        retryable: why.state === "failed" && why.retryable,
      }),
      scopes: entries.filter((entry) => {
        const connectors = connectorsOf(entry);
        return connectors === "all" || connectors.has(status.connector);
      }),
    };
  }

  function refusal(error: unknown, entries: readonly string[]): unknown {
    const read = error instanceof HostedReadError ? error : undefined;
    const statuses = read?.sources ?? [];
    const sources = statuses.map((s) => notice(s, entries));
    // Advice to ask about less cannot help a source that failed otherwise.
    const lackOfRoom = (i: number) => {
      const status = statuses[i]!;
      return Number(
        status.state === "failed" && status.reason === "over_budget",
      );
    };
    const first = sources
      .map((source, i) => ({ source, rank: lackOfRoom(i) }))
      .filter(({ source }) => source.message !== undefined)
      .sort((a, b) => a.rank - b.rank)[0]?.source;
    const reason = failureOf(error);
    const load = reason && failedLoad(entries[0] ?? "*", reason);
    if (!first && !load) return error;
    return new ProtocolError(
      read?.code ?? 503,
      read?.errorCode ?? "ALWAYS_ON_SETUP_REQUIRED",
      first?.message ?? scopeLoadMessage(load!),
      first
        ? { retryable: first.retryable, sources }
        : { retryable: load!.retryable },
    );
  }

  const positions = options.positions ?? NO_POSITION_STORE;
  /** The furthest position each source was read at, by any reader so far. */
  const newest = new Map<string, HostedSourcePosition>();
  function keepNewest(position: HostedSourcePosition): boolean {
    const id = controlScope(position.connector, position.namespace);
    const known = newest.get(id);
    if (
      known &&
      (position.controlVersion < known.controlVersion ||
        (position.controlVersion === known.controlVersion &&
          (position.logPosition < known.logPosition ||
            (position.logPosition === known.logPosition &&
              (known.logHash !== undefined || !position.logHash)))))
    )
      return false;
    newest.set(id, position);
    return true;
  }
  function onPosition(position: HostedSourcePosition): void {
    if (!keepNewest(position)) return;
    void positions
      .save(position)
      .catch((error: unknown) =>
        options.logger.warn(
          { error: String(error) },
          "hosted reads: a source position was not saved",
        ),
      );
  }

  let closed = false;
  let opening: Promise<HostedStreamReader> | undefined;
  let lastOpened: HostedStreamReader | undefined;
  function reader(): Promise<HostedStreamReader> {
    if (closed)
      return Promise.reject(
        new HostedReadError(503, "READER_CLOSED", "The reader is closed", true),
      );
    opening ??= (async () => {
      const saved = await positions.load().catch((cause: unknown) => {
        throw new HostedReadError(
          503,
          "GATEWAY_UNAVAILABLE",
          "The saved source positions could not be read",
          true,
          [],
          { cause },
        );
      });
      for (const position of saved) keepNewest(position);
      lastOpened = await options.open(
        [...newest.values()],
        onPosition,
        positions,
      );
      return lastOpened;
    })();
    const attempt = opening;
    attempt.catch(() => {
      if (opening === attempt) opening = undefined;
    });
    return attempt;
  }

  const tooLate = () =>
    new HostedReadError(
      503,
      "SOURCE_LOADING",
      "The time of this read is over",
      true,
    );

  /**
   * Gives up at `until`, or with the caller. What it began goes on for other
   * reads.
   */
  async function before<T>(
    until: number,
    begin: () => Promise<T>,
    caller?: AbortSignal,
  ): Promise<T> {
    caller?.throwIfAborted();
    if (Date.now() >= until) throw tooLate();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let left = () => {};
    const over = new Promise<never>((_, reject) => {
      // A timer takes no infinite delay: it would fire at once.
      if (until !== Infinity)
        timer = setTimeout(() => reject(tooLate()), until - Date.now());
      left = () => reject(caller!.reason);
      caller?.addEventListener("abort", left, { once: true });
    });
    try {
      return await Promise.race([begin(), over]);
    } finally {
      clearTimeout(timer);
      caller?.removeEventListener("abort", left);
    }
  }

  /**
   * The state each source had in the reads of one answer. A load only names the
   * scopes of a source, so a later read of that source stands in for it.
   */
  interface MadeFrom {
    loaded(sources: readonly HostedSourceStatus[]): void;
    read(sources: readonly HostedSourceStatus[]): void;
    /**
     * A pattern over these connectors was expanded to the scopes these sources
     * had. No later read stands in for that: it may show a scope more.
     */
    expanded(
      connectors: readonly string[] | "all",
      sources: readonly HostedSourceStatus[],
    ): void;
    isNewest(): boolean;
    isStillHeld(): boolean;
    catchUp(until: number): Promise<void>;
    copy(): MadeFrom;
  }
  const idOf = (source: HostedSourceStatus) =>
    controlScope(source.connector, source.namespace);
  function madeFrom(
    loads = new Map<string, HostedSourceStatus>(),
    reads: HostedSourceStatus[] = [],
    found = new Map<string, HostedSourceStatus>(),
    under: ReadonlySet<string> | "all" = new Set(),
  ): MadeFrom {
    const answeredFrom = () => [...loads.values(), ...reads];
    return {
      loaded(sources) {
        for (const source of sources) loads.set(idOf(source), source);
      },
      read(sources) {
        for (const source of sources) loads.delete(idOf(source));
        reads.push(...sources);
      },
      expanded(connectors, sources) {
        under =
          connectors === "all" || under === "all"
            ? "all"
            : new Set([...under, ...connectors]);
        // Each source keeps the state its first expansion saw: a later batch
        // of the same answer may see it newer, and must not hide that.
        for (const source of sources)
          if (
            (connectors === "all" || connectors.includes(source.connector)) &&
            !found.has(idOf(source))
          )
            found.set(idOf(source), source);
      },
      isNewest: () =>
        !lastOpened ||
        (lastOpened.isNewest(answeredFrom()) &&
          lastOpened.isNewest([...found.values()], under)),
      isStillHeld: () => lastOpened?.isStillHeld(answeredFrom()) ?? true,
      async catchUp(until) {
        const connectors = [
          ...new Set(answeredFrom().map(({ connector }) => connector)),
        ];
        if (connectors.length === 0) return;
        await before(until, async () =>
          within(await reader(), connectors, until).sources(),
        ).catch(() => undefined);
      },
      copy: () => madeFrom(new Map(loads), [...reads], new Map(found), under),
    };
  }

  const within = (
    open: HostedStreamReader,
    connectors: readonly string[] | "all",
    until: number,
    onSources?: (sources: readonly HostedSourceStatus[]) => void,
  ) =>
    open.forGrant({
      connectors,
      waitMs: Math.max(1, until - Date.now()),
      ...(onSources && { onSources }),
    });

  type Listed = Awaited<ReturnType<HostedGrantReader["list"]>>;
  const overBudget = ({ sources }: Listed) =>
    sources.flatMap((source) =>
      source.state === "failed" && source.reason === "over_budget"
        ? [source.connector]
        : [],
    );

  /**
   * List what the entries name. The sources of a pattern that do not fit
   * beside the others are loaded after them, in their place: only a loaded
   * source says which scopes a pattern has.
   */
  async function listInTurn(
    entries: readonly string[],
    until: number,
    made: MadeFrom,
    signal?: AbortSignal,
  ): Promise<Listed & { readonly fits: boolean }> {
    const open = await before(until, reader);
    const list = (connectors: readonly string[] | "all") =>
      within(open, connectors, until, made.loaded).list({
        canRead: (scope) =>
          !isSystemScope(scope) &&
          entries.some((entry) => scopePatternCovers(entry, scope)),
        includeIncomplete: true,
      });
    let listed = await list(connectorsFor(entries));
    const fits = overBudget(listed).length === 0;
    const patterns = entries.filter(isScopePattern).map(connectorsOf);
    const left = () =>
      overBudget(listed).filter((connector) =>
        patterns.some((named) => named === "all" || named.has(connector)),
      );
    for (
      let next = left();
      next.length > 0 && Date.now() < until && !signal?.aborted;
    ) {
      const more = await list(next);
      const again = new Set(next);
      listed = {
        scopes: [...listed.scopes, ...more.scopes],
        sources: [
          ...listed.sources.filter(({ connector }) => !again.has(connector)),
          ...more.sources,
        ],
      };
      const still = left();
      if (still.length === next.length) break;
      next = still;
    }
    const expanded = entries.filter(isScopePattern);
    if (expanded.length > 0)
      made.expanded(connectorsFor(expanded), listed.sources);
    return { ...listed, fits };
  }

  const load = (
    scopes: readonly string[],
    until: number,
    made: MadeFrom,
    { limit = Infinity, signal }: LoadOptions = {},
  ): Promise<ScopeLoad[]> =>
    loadPlaces([...new Set(scopes)], limit, (entries) =>
      loadAll(entries, until, made, signal),
    );

  async function loadAll(
    entries: readonly string[],
    until: number,
    made: MadeFrom,
    signal?: AbortSignal,
  ): Promise<ScopeLoad[]> {
    let listed: Awaited<ReturnType<typeof listInTurn>>;
    try {
      const list = () => listInTurn(entries, until, made, signal);
      // The reader ends its own wait at `until`, and says why for each source.
      listed = await (signal ? before(Infinity, list, signal) : list());
    } catch (error) {
      // The caller left: that says nothing about the sources.
      if (signal?.aborted)
        return entries.map((entry) => failedLoad(entry, "loading"));
      options.logger.warn(
        { error: String(error) },
        "hosted reads: the sources of a read could not be loaded",
      );
      const reason = failureOf(error) ?? "gateway_unavailable";
      return entries.map((entry) => failedLoad(entry, reason));
    }
    // Keyed by scope: an exact grant and a pattern may name the same one.
    const loads = new Map<string, ScopeLoad>();
    const inTurn = !listed.fits && { inTurn: true as const };
    for (const entry of entries) {
      const connectors = connectorsOf(entry);
      if (connectors !== "all" && connectors.size === 0) {
        loads.set(entry, failedLoad(entry, "unknown_name"));
        continue;
      }
      const own = listed.sources.filter(
        ({ connector }) => connectors === "all" || connectors.has(connector),
      );
      const rows = listed.scopes.filter(({ scope }) =>
        scopePatternCovers(entry, scope),
      );
      for (const { scope, latestCollectedAt, dataStatus } of rows)
        loads.set(scope, {
          scope,
          state: "loaded",
          collectedAt: latestCollectedAt,
          ...(dataStatus === "incomplete" && { incomplete: true }),
          ...inTurn,
        });
      const missing = own.flatMap((status) => {
        const why = unavailable(
          connectors === "all" ? patternOf(status.connector) : entry,
          status,
        );
        // Another source can still serve what a deleted one did, and a grant
        // to everything does not ask for a source by name.
        return why === null ||
          (why.state === "deleted" && (rows.length > 0 || connectors === "all"))
          ? []
          : [why];
      });
      // Loading an exact scope on its own can resolve contention for room,
      // but cannot repair a verification failure on another input.
      if (
        !isScopePattern(entry) &&
        own.length < listed.sources.length &&
        missing.some(
          (load) => load.state === "failed" && load.reason === "over_budget",
        )
      ) {
        const failure = missing.find(
          (load) => load.state === "failed" && load.reason !== "over_budget",
        );
        loads.set(
          entry,
          failure ?? { scope: entry, state: "loaded", inTurn: true },
        );
        continue;
      }
      // The last reason for a scope stands: a failure says more than a delete
      // of another source of the same scope, and a failure other than a lack
      // of room says more than that lack, which a narrower read can resolve.
      const weight = (load: (typeof missing)[number]) =>
        load.state !== "failed" ? 0 : load.reason === "over_budget" ? 1 : 2;
      missing.sort((a, b) => weight(a) - weight(b));
      for (const why of missing) loads.set(why.scope, why);
      if (rows.length === 0 && missing.length === 0)
        loads.set(entry, { scope: entry, state: "absent" });
    }
    return [...loads.values()];
  }

  function forGrant(
    granted: readonly string[] | null,
    untilOf: () => number,
    made: MadeFrom,
  ): OnDemandGrantReads {
    const entries = granted ?? ["*"];
    async function ask<T>(
      work: (reader: HostedGrantReader) => Promise<T>,
    ): Promise<T> {
      try {
        const until = untilOf();
        const open = await before(until, reader);
        return await work(
          within(open, connectorsFor(entries), until, made.read),
        );
      } catch (error) {
        throw refusal(error, entries);
      }
    }
    return {
      resolve: (input) => ask((r) => r.resolve(input)),
      resolveStreaming: (input) => ask((r) => r.resolveStreaming(input)),
      list: (input) =>
        ask(async (r) => {
          // Listed with what is left out, to say so of its source.
          const { scopes: all, sources } = await r.list({
            ...input,
            includeIncomplete: true,
          });
          const patterns = entries.filter(isScopePattern);
          if (patterns.length > 0)
            made.expanded(connectorsFor(patterns), sources);
          const hidden = input.includeIncomplete
            ? []
            : all.filter(({ dataStatus }) => dataStatus === "incomplete");
          const leftOut = new Set(hidden.flatMap(({ scope }) => named(scope)));
          return {
            scopes: all.filter((row) => !hidden.includes(row)),
            sources: sources.map((source) => ({
              ...notice(source, entries),
              ...(source.state === "ready" &&
                leftOut.has(source.connector) && {
                  state: "incomplete",
                  message: incompleteNotice([patternOf(source.connector)]),
                }),
            })),
          };
        }),
      history: {
        versions: (input) => ask((r) => r.history.versions(input)),
        lineage: (input) => ask((r) => r.history.lineage(input)),
      },
    };
  }

  let turnsLeft = options.maxConcurrentBodies ?? 2;
  const waiting = new Set<() => void>();
  function takeTurn(signal?: AbortSignal): Promise<() => void> {
    return new Promise((resolve, reject) => {
      const giveUp = () => {
        waiting.delete(start);
        reject(signal!.reason);
      };
      const start = () => {
        signal?.removeEventListener("abort", giveUp);
        let held = true;
        resolve(() => {
          if (!held) return;
          held = false;
          const [next] = waiting;
          if (next) {
            waiting.delete(next);
            next();
          } else turnsLeft++;
        });
      };
      if (signal?.aborted) giveUp();
      else if (turnsLeft > 0) {
        turnsLeft--;
        start();
      } else {
        waiting.add(start);
        signal?.addEventListener("abort", giveUp, { once: true });
      }
    });
  }
  /**
   * One request: all its waits end before its deadline. One that `loads` what
   * it reads waits only a little for each of those reads.
   */
  function forRequest(
    deadlineAt: number,
    loads: boolean,
    made = madeFrom(),
  ): OnDemandRequestReads {
    const left = () => deadlineAt - Date.now();
    const request: OnDemandRequestReads = {
      deadlineAt,
      forRequest: () => request,
      since: () => request,
      isNewest: made.isNewest,
      isStillHeld: made.isStillHeld,
      catchUp: () =>
        made.catchUp(Math.min(deadlineAt, Date.now() + CONFIRM_WAIT_MS)),
      forAnswer: ({ afresh = false } = {}) =>
        forRequest(deadlineAt, loads, afresh ? madeFrom() : made.copy()),
      load: (scopes, asked) =>
        load(
          scopes,
          // A source that stalls must leave time to read the ones beside it.
          loads
            ? deadlineAt - Math.min(CONFIRM_WAIT_MS, left() * CONFIRM_SHARE)
            : deadlineAt,
          made,
          asked,
        ),
      forGrant: (scopes) =>
        forGrant(
          scopes,
          () =>
            loads
              ? Math.min(deadlineAt, Date.now() + CONFIRM_WAIT_MS)
              : deadlineAt,
          made,
        ),
      async takeTurn(signal) {
        const late = new AbortController();
        const timer = setTimeout(
          () => late.abort(refusal(tooLate(), ["*"])),
          Math.max(0, left()),
        );
        try {
          return await takeTurn(
            signal ? AbortSignal.any([signal, late.signal]) : late.signal,
          );
        } finally {
          clearTimeout(timer);
        }
      },
    };
    return request;
  }

  const fromNow = () => Date.now() + options.waitMs;
  return {
    load: (scopes, asked) => load(scopes, fromNow(), madeFrom(), asked),
    forGrant: (scopes) => forGrant(scopes, fromNow, madeFrom()),
    takeTurn,
    forRequest: () => forRequest(fromNow(), true),
    since: (startedAt) => forRequest(startedAt + options.waitMs, false),
    invalidatePosition(source, reason) {
      newest.delete(controlScope(source.connector, source.namespace));
      lastOpened?.invalidatePosition(source, reason);
    },
    async close() {
      closed = true;
      const open = await opening?.catch(() => undefined);
      await open?.close();
    },
  };
}
