import {
  classifyControl,
  classifyStreamRow,
  controlHashes,
  controlScope,
  deriveKeyCheck,
  isLogStream,
  logScope,
  parseScope,
  segmentBlobName,
  snapshotPartBlobName,
  type ControlRead,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { ProtocolError } from "../errors/catalog.js";
import type { StreamCryptoPort } from "../stream-sync/crypto-port.js";
import { keccakOf } from "../stream-sync/crypto-port.js";
import {
  RegistryOverloadError,
  RegistryReadRefusedError,
  RegistryRefusedError,
  RegistryUnavailableError,
  type StreamSyncBlobReader,
  type StreamSyncFiles,
  type StreamSyncKeyReader,
  type StreamSyncRegistryReader,
} from "../stream-sync/ports.js";
import {
  createStreamScopeResolver,
  type SourceStreamDeclaration,
  type StreamScopeResolver,
} from "../stream-sync-read/scope-resolution.js";
import type {
  ReadDecision,
  ResolveInput,
  StreamedReadDecision,
} from "../stream-sync-read/service.js";
import { applyConnectionWith } from "./apply.js";
import { bootstrapConnections, type OwnerRows } from "./bootstrap.js";
import {
  createLinkedRecordQuery,
  type ConnectionLink,
} from "./connection-link.js";
import type { LocalReadDeps } from "./deps.js";
import { readerOf, type SqlDriver, type SqlReader } from "./driver.js";
import { createLocalHistory, type LocalHistory } from "./history.js";
import {
  createLocalListing,
  type ListedScope,
  type LocalListing,
} from "./listing.js";
import { fetchWireSegment } from "./log-apply.js";
import { LogObservationChanged } from "./log-observation.js";
import type { LogRecovery } from "./log-recovery.js";
import { readLogState } from "./log-state.js";
import { withOrigin } from "./merge.js";
import { openLocalDb } from "./open.js";
import { PartialViewMoved } from "./partial-read.js";
import {
  createGrantHistory,
  createRecordQuery,
  type RecordQuery,
} from "./query.js";
import { connectionQueue } from "./queue.js";
import { targetsForScope } from "./read-selection.js";
import { registeredReadPosition } from "./registered-read.js";
import {
  createResolverWith,
  type AliasScopes,
  type AliasTargets,
} from "./resolve.js";
import { UpdateRequiredError } from "./update-required.js";

/** One stored source: a connector, and its namespace ("" when it has none). */
export interface HostedSourceId {
  readonly connector: string;
  readonly namespace: string;
}

/**
 * How far a source was read. A host keeps it outside the sandbox and passes it
 * back as a floor, so a fresh sandbox refuses a Gateway that shows less.
 */
export interface HostedSourcePosition extends HostedSourceId {
  readonly controlVersion: number;
  readonly logPosition: number;
}

export type HostedFailureReason =
  /** The Gateway did not answer while the source loaded. */
  | "gateway_unavailable"
  /** The Gateway answered 401 or 403 while the source loaded. */
  | "gateway_refused"
  | "storage_unavailable"
  /** The log names an object that storage does not hold. */
  | "object_missing"
  /** A wrong key and a damaged object cannot be told apart here. */
  | "unreadable"
  /** The object decrypts, but it is not what the log says it is. */
  | "invalid_data"
  /** The source's control row was written with another owner key. */
  | "key_mismatch"
  /** The Gateway shows less than the caller's floor. */
  | "behind_floor"
  /** The Gateway no longer shows a delete or a log that this reader saw. */
  | "rolled_back"
  /** The Gateway shows streams of the source and not its control row. */
  | "no_control"
  /** The source has streams in storage and no log, which this reader needs. */
  | "no_log"
  /** The source changed while it loaded. */
  | "changed"
  /** This reader's own database failed: a full disk, say. */
  | "database_failed"
  /** The sources of this one request are together above `maxTotalBytes`. */
  | "over_budget"
  | "closed";

export type HostedSourceState =
  | { readonly state: "not_granted" }
  /** The Gateway lists no such source for this owner. */
  | { readonly state: "absent" }
  | { readonly state: "loading" }
  | { readonly state: "ready"; readonly position: HostedSourcePosition }
  | {
      readonly state: "failed";
      readonly reason: HostedFailureReason;
      readonly retryable: boolean;
    }
  | { readonly state: "deleted"; readonly position: HostedSourcePosition }
  | {
      readonly state: "too_large";
      /** What is known to be above the limit; the whole may be more. */
      readonly bytes: number;
      readonly maxBytes: number;
    }
  | { readonly state: "update_required" };

export type HostedSourceStatus = HostedSourceId & HostedSourceState;

export type HostedReadErrorCode =
  | "GATEWAY_UNAVAILABLE"
  | "GATEWAY_REFUSED"
  | "UNKNOWN_SCOPE"
  | "SOURCE_NOT_GRANTED"
  | "SOURCE_NOT_FOUND"
  | "SOURCE_DELETED"
  | "SOURCE_LOADING"
  | "SOURCE_TOO_LARGE"
  | "REQUEST_TOO_LARGE"
  | "SOURCE_UPDATE_REQUIRED"
  | "SOURCE_FAILED"
  | "READ_CHANGED"
  | "READER_CLOSED";

/** Why a hosted read has no answer. Never means that the source is empty. */
export class HostedReadError extends ProtocolError {
  constructor(
    status: number,
    errorCode: HostedReadErrorCode,
    message: string,
    readonly retryable: boolean,
    readonly sources: readonly HostedSourceStatus[] = [],
    options?: { readonly cause?: unknown },
  ) {
    super(status, errorCode, message, {
      retryable,
      ...(sources.length > 0 && { sources }),
    });
    if (options?.cause !== undefined) this.cause = options.cause;
  }
}

export interface HostedStreamReaderOptions {
  /** An empty database. The reader owns it and closes it. */
  readonly driver: SqlDriver;
  readonly owner: `0x${string}`;
  readonly network: string;
  readonly registry: StreamSyncRegistryReader;
  readonly blobs: StreamSyncBlobReader;
  /** Ports of the one key root the owner delivered. No other key is tried. */
  readonly keys: StreamSyncKeyReader;
  readonly streamCrypto?: StreamCryptoPort;
  readonly logger: LocalReadDeps["logger"];
  readonly now?: () => number;
  /** The most one source may take in storage. Default 25 MiB. */
  readonly maxSourceBytes?: number;
  /**
   * The most all loaded sources may take in storage together; the database
   * takes more. Default twice `maxSourceBytes`. To make room, the source read longest ago is removed;
   * one that a read, a stream or a body uses is not.
   */
  readonly maxTotalBytes?: number;
  /** How many sources load at once. Default 2. */
  readonly maxConcurrentLoads?: number;
  /** How long one read waits for the Gateway and for loads. Default 20 s. */
  readonly waitMs?: number;
  /** Called with the position of each load that ends ready or deleted. */
  readonly onPosition?: (position: HostedSourcePosition) => void;
  readonly streamScopeDeclarations?: readonly SourceStreamDeclaration[];
  readonly aliasScopes?: AliasScopes;
  readonly aliasTargets?: AliasTargets;
  readonly aliasSpool?: StreamSyncFiles;
}

export interface HostedGrant {
  /** The connectors this read may see. Nothing of another one is fetched. */
  readonly connectors: readonly string[];
  /** The least each source must be at; see `HostedSourcePosition`. */
  readonly floors?: readonly HostedSourcePosition[];
  /** Overrides the reader's `waitMs`. */
  readonly waitMs?: number;
}

type ListInput = Parameters<LocalListing["listScopes"]>[0];

/**
 * The reads of one grant, in the shapes a server already consumes. Each call
 * lists the owner's rows first and answers from no older state. A source that
 * cannot be read rejects the call with `HostedReadError`.
 */
export interface HostedGrantReader {
  /** Loads what the grant covers. A connector outside it is `not_granted`. */
  sources(
    connectors?: readonly string[],
  ): Promise<readonly HostedSourceStatus[]>;
  /** The scopes of the sources that are ready, beside every source's status. */
  list(input: ListInput): Promise<{
    readonly scopes: readonly ListedScope[];
    readonly sources: readonly HostedSourceStatus[];
  }>;
  /** As `list`, and rejects when a granted source could not be read. */
  listScopes(input: ListInput): Promise<readonly ListedScope[]>;
  resolve(input: ResolveInput): Promise<ReadDecision>;
  resolveStreaming(input: ResolveInput): Promise<StreamedReadDecision>;
  /** `changesSince` always answers "gone": its cursors name one sandbox. */
  recordsFor(link: ConnectionLink): RecordQuery;
  changesFor(link: ConnectionLink): ReturnType<typeof createGrantHistory>;
  readonly history: Pick<LocalHistory, "versions" | "lineage">;
}

export interface HostedStreamReader {
  forGrant(grant: HostedGrant): HostedGrantReader;
  /**
   * Ends the loads and closes the database. A host that backed the database
   * with a file deletes the file, which still holds the rows.
   */
  close(): Promise<void>;
}

const DEFAULT_MAX_SOURCE_BYTES = 25 * 1024 * 1024;
const DEFAULT_CONCURRENT_LOADS = 2;
const DEFAULT_WAIT_MS = 20_000;
const ATTEMPTS = 3;

type Found = Extract<ControlRead, { found: true }>;
type Settled = Exclude<
  HostedSourceState,
  { readonly state: "not_granted" | "loading" }
>;

/** A source's state, and the change count it was true at. */
interface Answer {
  readonly state: HostedSourceState;
  readonly changes: number;
}

/** An owner listing, its rows by source, and its order among this reader's. */
interface Listing {
  readonly order: number;
  readonly rows: ReadonlyMap<string, OwnerRows>;
}

interface Source extends HostedSourceId {
  readonly id: string;
  /** The newest listing whose rows `status` answers for. */
  order: number;
  /** The rows `status` was decided on; undefined: decide again. */
  key?: string;
  status?: Settled;
  /** Rises before and after the rows may change. */
  changes: number;
  /** Rises when the local copy is dropped. */
  copy: number;
  held: boolean;
  /** Rows of a dropped copy may be left: the removal failed, or runs now. */
  stale: boolean;
  control?: Found;
  /** The log position of the last copy that was ready in this lifetime. */
  logPosition: number;
  /** What this copy takes in storage, as `maxTotalBytes` counts it. */
  bytes: number;
  /**
   * The objects of this copy that no segment lists with a size, by key. Large
   * bodies are such objects, and the log can name one many times.
   */
  readonly unlisted: Map<string, number>;
  /** The streams and bodies being read from this copy. */
  readonly open: Set<OpenRead>;
  /** When it was last read, in an order of this reader's reads. */
  used: number;
  flight?: { readonly key: string; readonly done: Promise<Answer | undefined> };
}

/** A stream or a body a caller reads after its call was answered. */
interface OpenRead {
  touchedAt: number;
}

/** A call in progress, and the sources it waits for or reads. */
interface Read {
  /** An earlier call has the right to room that a later one only waits in. */
  readonly ticket: number;
  wanted: Set<Source>;
  /** Told when what this call wants is together too large. */
  overBudget: Map<Source, () => void>;
  /** Every source is there, and the call reads them now. */
  asking: boolean;
}

/** The log is not a continuation of the copy this reader holds. */
class CopySuperseded extends Error {}

class SourceTooLarge extends Error {
  constructor(readonly bytes: number) {
    super("the source is larger than this reader loads");
  }
}

/** Other loaded sources are in use and leave no room for this one. */
class NoRoom extends Error {
  constructor(readonly bytes: number) {
    super("the reader holds no more sources now");
  }
}

/** A load waited for room, and every call that wanted the source has ended. */
class NobodyWaits extends Error {}

// A device puts back history the log lost. This host has no history of its
// own: it drops the copy and reads the log the Gateway shows.
const readOnlyRecovery: LogRecovery = {
  recommitApplied: () => Promise.reject(new CopySuperseded()),
  rebaseOnLog: () => Promise.reject(new CopySuperseded()),
  seedFromRecords: async () => undefined,
};

const sourceOf = (source: HostedSourceId): HostedSourceId => ({
  connector: source.connector,
  namespace: source.namespace,
});

const unsettled = (state: HostedSourceState["state"]): boolean =>
  state !== "ready" && state !== "absent" && state !== "deleted";

function refusal(sources: readonly HostedSourceStatus[]): HostedReadError {
  const of = (state: HostedSourceState["state"]) =>
    sources.filter((source) => source.state === state);
  if (of("failed").length > 0) {
    const failed = of("failed") as Extract<
      HostedSourceStatus,
      { state: "failed" }
    >[];
    if (failed.every(({ reason }) => reason === "over_budget"))
      return new HostedReadError(
        413,
        "REQUEST_TOO_LARGE",
        "The sources of this request are together larger than this server can load; ask for fewer",
        false,
        failed,
      );
    return new HostedReadError(
      503,
      "SOURCE_FAILED",
      `The source could not be read (${failed[0]!.reason})`,
      failed.every((source) => source.retryable),
      failed,
    );
  }
  if (of("too_large").length > 0)
    return new HostedReadError(
      413,
      "SOURCE_TOO_LARGE",
      "The source is larger than this server can load",
      false,
      of("too_large"),
    );
  if (of("update_required").length > 0)
    return new HostedReadError(
      503,
      "SOURCE_UPDATE_REQUIRED",
      "The source is stored in a format this server cannot read yet",
      false,
      of("update_required"),
    );
  if (of("loading").length > 0)
    return new HostedReadError(
      503,
      "SOURCE_LOADING",
      "The source is still loading; try again shortly",
      true,
      of("loading"),
    );
  if (of("not_granted").length > 0)
    return new HostedReadError(
      403,
      "SOURCE_NOT_GRANTED",
      "The grant does not cover this source",
      false,
      of("not_granted"),
    );
  if (of("deleted").length > 0)
    return new HostedReadError(
      410,
      "SOURCE_DELETED",
      "The source was deleted",
      false,
      of("deleted"),
    );
  return new HostedReadError(
    404,
    "SOURCE_NOT_FOUND",
    "The owner has no such source",
    false,
    sources,
  );
}

/**
 * The host's database, and whether an error is its own. A refused constraint
 * is not: the data was wrong, and not the database.
 */
function watchedDriver(inner: SqlDriver) {
  const errors = new WeakSet<object>();
  const watch = async <T>(work: Promise<T>): Promise<T> => {
    try {
      return await work;
    } catch (error) {
      if (
        error instanceof Error &&
        !/constraint|datatype mismatch/i.test(error.message)
      )
        errors.add(error);
      throw error;
    }
  };
  const reader = (of: SqlReader): SqlReader => ({
    query: (sql, params) => watch(of.query(sql, params)),
  });
  const driver: SqlDriver = {
    info: inner.info,
    ...reader(inner),
    batch: (statements) => watch(inner.batch(statements)),
    close: () => inner.close(),
    ...(inner.reads && { reads: reader(inner.reads) }),
  };
  return {
    driver,
    failedIn(error: unknown): boolean {
      for (
        let cause = error;
        cause instanceof Error;
        cause = (cause as { cause?: unknown }).cause
      )
        if (errors.has(cause)) return true;
      return false;
    },
  };
}

/**
 * A read-only stream-sync reader for a server that holds nothing between
 * runs. It loads the sources a grant covers from the owner's logs, with the
 * engine Desktop uses, and has no port that writes to the Gateway or storage.
 */
export async function createHostedStreamReader(
  options: HostedStreamReaderOptions,
): Promise<HostedStreamReader> {
  const maxSourceBytes = options.maxSourceBytes ?? DEFAULT_MAX_SOURCE_BYTES;
  const maxTotalBytes = options.maxTotalBytes ?? 2 * maxSourceBytes;
  const maxBytes = Math.min(maxSourceBytes, maxTotalBytes);
  const waitMs = options.waitMs ?? DEFAULT_WAIT_MS;
  const { driver, failedIn } = watchedDriver(options.driver);
  const db = await openLocalDb(driver, {
    owner: options.owner,
    network: options.network,
    deviceId: "hosted-reader",
  });
  // What this reader knows of its copy lives in memory, so rows of an earlier
  // process could not be checked.
  if ((await db.query("SELECT 1 FROM connections LIMIT 1")).length > 0)
    throw new Error("the hosted reader needs an empty database");

  const stop = new AbortController();
  const closedError = () =>
    new HostedReadError(503, "READER_CLOSED", "The reader is closed", false);
  /** A port may ignore a signal; a close does not wait for it. */
  async function untilClosed<T>(work: Promise<T>): Promise<T> {
    let abort = () => {};
    try {
      return await Promise.race([
        work,
        new Promise<never>((_, reject) => {
          abort = () => reject(closedError());
          stop.signal.addEventListener("abort", abort, { once: true });
          if (stop.signal.aborted) abort();
        }),
      ]);
    } finally {
      stop.signal.removeEventListener("abort", abort);
    }
  }

  const { registry, blobs, keys } = options;
  let operation = 0;
  // Only the read methods are carried, whatever object the host passed.
  const deps: LocalReadDeps = {
    db,
    queue: connectionQueue(),
    ownerAddress: options.owner,
    registry: {
      read: (scope, signal) => untilClosed(registry.read(scope, signal)),
      listOwnerRows: () => untilClosed(registry.listOwnerRows()),
      ...(registry.observedHead && {
        observedHead: (scope: string) => registry.observedHead!(scope),
      }),
    },
    blobs: {
      governor: blobs.governor,
      get: (key, signal) => blobs.get(key, signal),
    },
    keys: {
      namespaceHmac: (message) => keys.namespaceHmac(message),
      decrypt: (scope, bytes) => keys.decrypt(scope, bytes),
    },
    logger: options.logger,
    now: options.now ?? Date.now,
    newOp: () => `hosted-${++operation}`,
    ...(options.streamCrypto && { streamCrypto: options.streamCrypto }),
    bootstrapFirstLoad: false,
  };
  const keyCheck = await deriveKeyCheck((message) =>
    deps.keys.namespaceHmac(message),
  );
  const hashes = await controlHashes(keccakOf(deps.streamCrypto), keyCheck);
  const scopes = createStreamScopeResolver(
    options.streamScopeDeclarations ?? [],
  );

  const sources = new Map<string, Source>();
  function sourceFor(connector: string, namespace: string): Source {
    const id = controlScope(connector, namespace);
    let source = sources.get(id);
    if (!source) {
      source = {
        id,
        connector,
        namespace,
        order: 0,
        changes: 0,
        copy: 0,
        held: false,
        stale: false,
        logPosition: 0,
        bytes: 0,
        unlisted: new Map(),
        open: new Set(),
        used: 0,
      };
      sources.set(id, source);
    }
    return source;
  }

  let listings = 0;
  async function list(): Promise<Listing> {
    const order = ++listings;
    const rows = new Map<string, OwnerRows[number][]>();
    for (const row of await deps.registry.listOwnerRows()) {
      const scope = parseScope(row.scope);
      if (!scope) continue;
      const id = controlScope(scope.connector, scope.ns);
      const own = rows.get(id);
      if (own) own.push(row);
      else rows.set(id, [row]);
    }
    return { order, rows };
  }

  async function dropCopy(source: Source): Promise<void> {
    source.copy++;
    source.stale = true;
    await deps.queue.run(source.id, "purge", async () => {
      const tables = await db.query<{ name: string }>(
        `SELECT m.name FROM sqlite_master m JOIN pragma_table_info(m.name) c
         WHERE m.type='table' AND c.name='connection_id'
           AND m.name NOT LIKE 'log\\_apply\\_%' ESCAPE '\\'
           AND m.name NOT IN ('connections','stream_change_marks','view_versions')
         ORDER BY m.name='record_changes'`,
      );
      await db.batch(
        withOrigin("purge", [
          ...tables.map(({ name }) => ({
            sql: `DELETE FROM "${name}" WHERE connection_id=?`,
            params: [source.id],
          })),
          {
            sql: "UPDATE connections SET apply_partial=0, checkpoint=NULL WHERE connection_id=?",
            params: [source.id],
          },
        ]),
      );
    });
    source.stale = false;
    source.held = false;
    source.unlisted.clear();
    source.bytes = 0;
    roomChanged();
  }

  // What one reader holds is bounded. Room is given by these rules, so that
  // calls that each want several sources cannot wait for one another:
  // - A load that finds no room drops what it has, and waits with nothing.
  // - The earliest call may take a source that later calls only wait in. Only
  //   a call that reads, a stream or a body keeps one from it, and those end
  //   without more room.
  // - Room that comes free goes to the earliest call that waits for some. A
  //   later one that took it first would be removed again before its own call
  //   could read it, and so on without end.
  const reads = new Set<Read>();
  let tickets = 0;
  let uses = 0;
  let roomChanged: () => void = () => undefined;
  let nextRoom: Promise<void>;
  const expectRoom = () => {
    nextRoom = new Promise((resolve) => {
      roomChanged = () => {
        expectRoom();
        resolve();
      };
    });
  };
  expectRoom();

  const readsOf = (source: Source): readonly Read[] =>
    [...reads].filter((read) => read.wanted.has(source));
  const ticketOf = (source: Source): number =>
    Math.min(Infinity, ...readsOf(source).map((read) => read.ticket));

  /** The source read longest ago that `source` may replace. */
  function replaceable(source: Source): Source | undefined {
    const ticket = ticketOf(source);
    // A host can leave a stream without ending it.
    const abandoned = Date.now() - waitMs;
    return [...sources.values()]
      .filter(
        (other) =>
          other !== source &&
          other.bytes > 0 &&
          !other.flight &&
          [...other.open].every(({ touchedAt }) => touchedAt <= abandoned) &&
          readsOf(other).every((read) => !read.asking && read.ticket > ticket),
      )
      .sort((a, b) => a.used - b.used)[0];
  }

  const roomWaiters = new Set<Source>();
  const isBehindAWaiter = (source: Source): boolean =>
    [...roomWaiters].some(
      (other) => other !== source && ticketOf(other) < ticketOf(source),
    );

  /** Count what `source` now takes, if the rest leaves or can make room. */
  async function claim(source: Source, need: () => number): Promise<boolean> {
    for (;;) {
      let others = 0;
      for (const other of sources.values())
        if (other !== source) others += other.bytes;
      const bytes = need();
      if (bytes > source.bytes && isBehindAWaiter(source)) return false;
      if (others + bytes <= maxTotalBytes) {
        source.bytes = bytes;
        return true;
      }
      if (stop.signal.aborted) throw closedError();
      const replaced = replaceable(source);
      if (!replaced) return false;
      await remove(replaced);
    }
  }

  /** Wait, with nothing of `source` held, until `need` bytes of it fit. */
  async function awaitRoom(source: Source, need: number): Promise<void> {
    for (;;) {
      const changed = nextRoom;
      for (const read of readsOf(source)) {
        let together = need;
        for (const other of read.wanted)
          if (other !== source) together += other.bytes;
        if (together > maxTotalBytes) read.overBudget.get(source)?.();
      }
      if (readsOf(source).length === 0) throw new NobodyWaits();
      if (await claim(source, () => need)) return;
      let timer: ReturnType<typeof setTimeout> | undefined;
      // An abandoned stream makes room by nothing but time.
      const later = new Promise<void>((resolve) => {
        timer = setTimeout(resolve, Math.min(waitMs, 1000));
      });
      try {
        await untilClosed(Promise.race([changed, later]));
      } finally {
        clearTimeout(timer);
      }
    }
  }

  let freeSlots = Math.max(
    1,
    options.maxConcurrentLoads ?? DEFAULT_CONCURRENT_LOADS,
  );
  const slotWaiters: (() => void)[] = [];
  /** A turn to load. Who has one waits for the Gateway and storage alone. */
  async function loadSlot(): Promise<() => void> {
    if (freeSlots > 0) freeSlots--;
    else
      await untilClosed(
        new Promise<void>((resolve) => slotWaiters.push(resolve)),
      );
    return () => {
      const next = slotWaiters.shift();
      if (next) next();
      else freeSlots++;
    };
  }

  /**
   * The engine's ports for one load of one source, and why it stopped.
   * `reserved` is the room this load already has.
   */
  function loadPorts(source: Source, generation: number, reserved: number) {
    const log = `${logScope(source.connector, source.namespace)}/`;
    const listed = new Set<string>();
    const load = {
      listedBytes: 0,
      failure: undefined as HostedFailureReason | undefined,
      /** Kept here, because the engine may wrap what a port throws. */
      stopped: undefined as SourceTooLarge | NoRoom | undefined,
    };
    let newest: { key: string; bytes: Uint8Array } | undefined;
    const size = () => {
      let bytes = load.listedBytes;
      for (const unlisted of source.unlisted.values()) bytes += unlisted;
      return bytes;
    };
    const check = async () => {
      if (size() > maxBytes) load.stopped ??= new SourceTooLarge(size());
      else if (!(await claim(source, () => Math.max(reserved, size()))))
        load.stopped ??= new NoRoom(size());
      if (load.stopped) throw load.stopped;
    };
    const get = async (key: string, signal?: AbortSignal) => {
      if (!key.startsWith(log))
        throw new Error("a load asked for an object of another source");
      if (newest?.key === key) return newest.bytes.slice();
      const within = signal
        ? AbortSignal.any([signal, stop.signal])
        : stop.signal;
      let bytes: Uint8Array | null;
      try {
        bytes = await untilClosed(deps.blobs.get(key, within));
      } catch (error) {
        load.failure ??= stop.signal.aborted ? "closed" : "storage_unavailable";
        throw error;
      }
      if (bytes === null) load.failure ??= "object_missing";
      else if (!listed.has(key)) {
        source.unlisted.set(key, bytes.length);
        await check();
      }
      return bytes;
    };
    const ports: LocalReadDeps = {
      ...deps,
      blobs: { governor: deps.blobs.governor, get },
      keys: {
        ...deps.keys,
        decrypt: async (scope, bytes) => {
          try {
            return await deps.keys.decrypt(scope, bytes);
          } catch (error) {
            load.failure ??= "unreadable";
            throw error;
          }
        },
      },
    };
    return {
      load,
      ports,
      size,
      /** Read the newest segment, which names the size of everything before it. */
      async measure(head: Found): Promise<void> {
        const scope = logScope(source.connector, source.namespace);
        const key = `${scope}/${segmentBlobName(head.dataHash.toLowerCase())}`;
        const bytes = await get(key);
        if (bytes === null) throw new Error("the newest segment is missing");
        newest = { key, bytes };
        const { segment } = await fetchWireSegment(
          ports,
          scope,
          { connector: source.connector, ns: source.namespace, keyCheck },
          head.dataHash,
          head.version,
          head.metadataHash,
        );
        // The engine reads nothing more of a lifetime that ended.
        if (segment.generation < generation) return;
        listed.add(key);
        load.listedBytes = bytes.length;
        for (const ref of segment.refs) {
          listed.add(`${scope}/${segmentBlobName(ref.dataHash)}`);
          load.listedBytes += ref.bytes;
        }
        for (const part of segment.snapshot?.parts ?? []) {
          listed.add(`${scope}/${snapshotPartBlobName(part.dataHash)}`);
          load.listedBytes += part.bytes;
        }
        for (const name of listed) source.unlisted.delete(name);
        await check();
      },
    };
  }

  const found = (rows: OwnerRows, scope: string): Found | undefined => {
    const read = rows.find((row) => row.scope === scope)?.read;
    return read?.found ? read : undefined;
  };
  const sameRow = (a: Found, b: Found) =>
    a.version === b.version &&
    a.dataHash.toLowerCase() === b.dataHash.toLowerCase();
  const failed = (reason: HostedFailureReason, retryable = true): Settled => ({
    state: "failed",
    reason,
    retryable,
  });

  /** Is what the Gateway shows older than, or other than, the local copy? */
  async function behind(source: Source, rows: OwnerRows): Promise<boolean> {
    if (!source.control) return false;
    const control = found(rows, source.id);
    if (!control || control.version < source.control.version) return true;
    if (control.version > source.control.version) return false;
    if (!sameRow(control, source.control)) return true;
    const local = await readLogState(deps, source.id);
    if (local.position === 0) return false;
    const log = found(rows, logScope(source.connector, source.namespace));
    if (!log || log.version < local.position) return true;
    const last = local.refs.at(-1)?.dataHash;
    return (
      log.version === local.position &&
      last !== undefined &&
      last.toLowerCase() !== log.dataHash.toLowerCase()
    );
  }

  /** Does the Gateway show a log or a stream of this source? */
  const showsStreams = (rows: OwnerRows): boolean =>
    rows.some(({ scope, read }) => {
      const parsed = parseScope(scope);
      return (
        parsed?.kind === "stream" &&
        read.found &&
        (isLogStream(parsed.stream) ||
          classifyStreamRow(read, hashes) === "present")
      );
    });

  /** `basis` is the listing the answer holds for; a newer one replaces it. */
  async function load(
    source: Source,
    basis: { listing: Listing },
  ): Promise<Settled> {
    if (source.stale) await dropCopy(source);
    const rowsNow = () => basis.listing.rows.get(source.id) ?? [];
    const logAddress = logScope(source.connector, source.namespace);
    // A listing can arrive after a newer one was applied. Only one that began
    // after this load took its turn can show a Gateway that went back.
    let wentBack = await behind(source, rowsNow());
    if (wentBack) {
      basis.listing = await list();
      if (source.status && source.key === keyOf(rowsNow()))
        return source.status;
      wentBack = await behind(source, rowsNow());
    }
    const rows = rowsNow();
    const control = found(rows, source.id);
    const head = found(rows, logAddress);
    if (wentBack) {
      await dropCopy(source);
      // An older control row may be of a lifetime the owner deleted since.
      if (!control || !source.control || !sameRow(control, source.control))
        return failed("rolled_back");
    }
    if (!control)
      return showsStreams(rows) ? failed("no_control") : { state: "absent" };
    if (source.control && !sameRow(source.control, control)) {
      // Another lifetime: nothing of the one this copy is of may stay.
      await dropCopy(source);
      source.logPosition = 0;
    }
    if (!head && source.logPosition > 0) return failed("rolled_back");

    const failures = new Map<string, unknown>();
    await bootstrapConnections(deps, rows, failures);
    if (failures.size > 0) throw failures.values().next().value;
    const [connection] = await db.query<{
      control_state: string;
      control_version: number;
    }>(
      "SELECT control_state, control_version FROM connections WHERE connection_id=?",
      [source.id],
    );
    const position = (logPosition: number): HostedSourcePosition => ({
      ...sourceOf(source),
      controlVersion: connection!.control_version,
      logPosition,
    });
    if (connection?.control_state === "foreign")
      return failed("key_mismatch", false);
    if (connection?.control_state === "deleted") {
      source.control = control;
      // The engine removed the rows with the install of this control row.
      source.bytes = 0;
      source.unlisted.clear();
      roomChanged();
      return { state: "deleted", position: position(0) };
    }
    if (
      connection?.control_state !== "active" ||
      connection.control_version !== control.version
    )
      return failed("changed");
    source.control = control;

    if (!head) {
      const legacy = rows.some(({ scope: name, read }) => {
        const parsed = parseScope(name);
        return (
          parsed?.kind === "stream" &&
          !isLogStream(parsed.stream) &&
          classifyStreamRow(read, hashes) === "present"
        );
      });
      if (legacy) return failed("no_log", false);
    }
    const { generation } = classifyControl(control, hashes) as {
      generation: number;
    };
    let reserved = 0;
    for (let cold = !source.held; ; cold = true) {
      if (reserved > source.bytes) {
        roomWaiters.add(source);
        try {
          await awaitRoom(source, reserved);
        } finally {
          roomWaiters.delete(source);
          roomChanged();
        }
      }
      const endTurn = await loadSlot();
      source.held = true;
      const { load, ports, size, measure } = loadPorts(
        source,
        generation,
        reserved,
      );
      try {
        if (head && classifyStreamRow(head, hashes) === "present")
          await measure(head);
        else if (!cold) throw new CopySuperseded();
        const outcome = await applyConnectionWith(
          readOnlyRecovery,
          ports,
          source.id,
          rows,
          control,
        );
        if (load.stopped) throw load.stopped;
        if (outcome.kind !== "applied") return failed("changed");
        source.bytes = size();
        roomChanged();
        break;
      } catch (cause) {
        const error = load.stopped ?? cause;
        if (error instanceof NoRoom) {
          await dropCopy(source);
          reserved = Math.max(reserved, error.bytes);
          continue;
        }
        const restart =
          error instanceof CopySuperseded || error instanceof SourceTooLarge;
        if (restart) await dropCopy(source);
        // The same log may fit, or apply, when nothing was held before it.
        if (restart && !cold) continue;
        if (error instanceof CopySuperseded) return failed("changed");
        if (load.failure && !(error instanceof SourceTooLarge)) {
          if (load.failure === "unreadable") await dropCopy(source);
          return failed(load.failure, load.failure !== "unreadable");
        }
        throw error;
      } finally {
        endTurn();
      }
    }
    const local = await readLogState(deps, source.id);
    // The engine returns without an error when the log is of a lifetime this
    // control row does not name yet.
    if (head && local.position < head.version) return failed("changed");
    source.logPosition = local.position;
    return { state: "ready", position: position(local.position) };
  }

  async function failure(
    source: Source,
    error: unknown,
  ): Promise<Settled | undefined> {
    if (stop.signal.aborted) return failed("closed", false);
    if (error instanceof NobodyWaits) return undefined;
    if (error instanceof SourceTooLarge)
      return { state: "too_large", bytes: error.bytes, maxBytes };
    options.logger.warn(
      { connector: source.connector, error: String(error) },
      "hosted reader: a source did not load",
    );
    if (error instanceof LogObservationChanged) return failed("changed");
    if (
      error instanceof RegistryUnavailableError ||
      error instanceof RegistryOverloadError
    )
      return failed("gateway_unavailable");
    if (isRefusal(error)) return failed("gateway_refused", false);
    try {
      await dropCopy(source);
    } catch {
      return failed("database_failed");
    }
    if (error instanceof UpdateRequiredError)
      return { state: "update_required" };
    return failedIn(error)
      ? failed("database_failed")
      : failed("invalid_data", false);
  }
  const isRefusal = (error: unknown): boolean =>
    error instanceof RegistryReadRefusedError ||
    error instanceof RegistryRefusedError;

  /** What a caller gets for an error met outside a load. */
  function readError(error: unknown): unknown {
    if (stop.signal.aborted) return closedError();
    if (error instanceof HostedReadError) return error;
    if (error instanceof PartialViewMoved) return changedError(error);
    if (failedIn(error))
      return new HostedReadError(
        503,
        "SOURCE_FAILED",
        "The reader's database failed",
        true,
        [],
        { cause: error },
      );
    return error;
  }
  const changedError = (cause?: unknown) =>
    new HostedReadError(
      503,
      "READ_CHANGED",
      "The source changed while it was read; try again shortly",
      true,
      [],
      { cause },
    );

  const keyOf = (rows: OwnerRows): string =>
    JSON.stringify(
      rows
        .map(({ scope, read }) =>
          read.found
            ? [scope, read.version, read.dataHash, read.metadataHash]
            : [scope],
        )
        .sort(),
    );

  /** Undefined when the source was removed, or its load given up. */
  const answer = ({ status, changes }: Source): Answer | undefined =>
    status && { state: status, changes };

  function start(
    source: Source,
    key: string,
    work: () => Promise<void>,
  ): Promise<Answer | undefined> {
    source.changes++;
    const done = (async () => {
      try {
        await work();
      } finally {
        source.changes++;
        source.flight = undefined;
        roomChanged();
      }
      return answer(source);
    })();
    source.flight = { key, done };
    return done;
  }

  /** Bring one source to a listing. Calls for the same rows share one load. */
  async function settle(
    read: Read,
    source: Source,
    listing: Listing,
  ): Promise<Answer> {
    const key = keyOf(listing.rows.get(source.id) ?? []);
    for (;;) {
      if (stop.signal.aborted) throw closedError();
      // The call ended, or has another answer for this source.
      if (!read.wanted.has(source))
        return { state: { state: "loading" }, changes: 0 };
      if (source.flight) {
        const joined = source.flight;
        const shared = await joined.done;
        if (joined.key === key && shared) return shared;
        continue;
      }
      const known = answer(source);
      if (known && listing.order <= source.order) return known;
      if (known && source.key === key) {
        source.order = listing.order;
        return known;
      }
      const loaded = await start(source, key, async () => {
        const basis = { listing };
        const status = await load(source, basis).catch((error: unknown) =>
          failure(source, error),
        );
        if (status?.state === "ready" || status?.state === "deleted")
          options.onPosition?.(status.position);
        source.key = undefined;
        source.status = status;
        source.order = basis.listing.order;
        if (!status) return;
        // A failure is tried again by the next read. So is a load that went
        // past its listing: its rows are not the ones these were decided on.
        const rows = basis.listing.rows.get(source.id) ?? [];
        const log = found(rows, logScope(source.connector, source.namespace));
        if (
          status.state === "ready"
            ? status.position.logPosition === (log?.version ?? 0)
            : status.state !== "failed"
        )
          source.key = keyOf(rows);
      });
      if (loaded) return loaded;
    }
  }

  /** Remove the copy of a lifetime that ended, whoever is reading. */
  async function dropEnded(source: Source, listing: Listing): Promise<void> {
    const control = found(listing.rows.get(source.id) ?? [], source.id);
    if (
      source.flight ||
      !source.held ||
      !source.control ||
      !control ||
      control.version <= source.control.version
    )
      return;
    // Another call than the one that reads this source may be here. Its rows
    // stay marked `stale`, and no read gets them.
    await remove(source).catch((error: unknown) =>
      options.logger.warn(
        { connector: source.connector, error: String(error) },
        "hosted reader: the rows of an ended source were not removed",
      ),
    );
  }

  /** Remove a copy that no load works on. */
  async function remove(source: Source): Promise<void> {
    let failure: { readonly error: unknown } | undefined;
    await start(source, "", async () => {
      source.key = undefined;
      source.status = undefined;
      await dropCopy(source).catch((error: unknown) => {
        failure = { error };
      });
    });
    if (failure) throw failure.error;
  }

  interface View {
    readonly sources: readonly HostedSourceStatus[];
  }

  /** The state a caller gets: nothing below a floor it named is served. */
  function aboveFloors(
    floors: readonly HostedSourcePosition[],
    state: HostedSourceState,
  ): HostedSourceState {
    const at =
      state.state === "ready" || state.state === "deleted"
        ? state.position
        : undefined;
    const below = at
      ? floors.some(
          (floor) =>
            at.controlVersion < floor.controlVersion ||
            (state.state === "ready" && at.logPosition < floor.logPosition),
        )
      : state.state === "absent" && floors.length > 0;
    return below ? failed("behind_floor") : state;
  }

  function belowFloor(floor: HostedSourcePosition, rows: OwnerRows): boolean {
    const control = found(rows, controlScope(floor.connector, floor.namespace));
    if (!control || control.version < floor.controlVersion) return true;
    if (classifyControl(control, hashes).kind === "deleted") return false;
    const log = found(rows, logScope(floor.connector, floor.namespace));
    return (log?.version ?? 0) < floor.logPosition;
  }

  /**
   * One read: list, load what it needs, ask, and answer only when no source
   * it used changed meanwhile.
   */
  async function readWith<T>(
    grant: HostedGrant,
    connectors: readonly string[],
    ask: (view: View) => Promise<T>,
    discard: (result: T) => unknown = () => undefined,
  ): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let isLate = false;
    const late = new Promise<"late">((resolve) => {
      timer = setTimeout(() => {
        isLate = true;
        resolve("late");
      }, grant.waitMs ?? waitMs);
    });
    const unreachable = (cause?: unknown) =>
      new HostedReadError(
        503,
        "GATEWAY_UNAVAILABLE",
        "The Gateway did not answer; try again shortly",
        true,
        [],
        { cause },
      );
    const read: Read = {
      ticket: ++tickets,
      wanted: new Set(),
      overBudget: new Map(),
      asking: false,
    };
    reads.add(read);
    try {
      for (let attempt = 1; ; attempt++) {
        if (stop.signal.aborted) throw closedError();
        const listed = list();
        listed.catch(() => undefined);
        const listing = await Promise.race([listed, late]).catch(
          (error: unknown) => {
            if (error instanceof HostedReadError) throw error;
            if (isRefusal(error))
              throw new HostedReadError(
                502,
                "GATEWAY_REFUSED",
                "The Gateway refused to list the owner's sources",
                false,
                [],
                { cause: error },
              );
            throw unreachable(error);
          },
        );
        if (listing === "late") throw unreachable();

        const wanted = sourcesOf(connectors, listing, grant.floors ?? []);
        read.wanted = new Set(wanted);
        read.overBudget.clear();
        const settledBy = async (source: Source): Promise<Answer> => {
          const floors = (grant.floors ?? []).filter(
            (f) => controlScope(f.connector, f.namespace) === source.id,
          );
          const rows = listing.rows.get(source.id) ?? [];
          if (floors.some((floor) => belowFloor(floor, rows))) {
            read.wanted.delete(source);
            return { state: failed("behind_floor"), changes: 0 };
          }
          const answered = await Promise.race([
            settle(read, source, listing),
            new Promise<Answer>((resolve) =>
              read.overBudget.set(source, () => {
                read.wanted.delete(source);
                resolve({ state: failed("over_budget", false), changes: 0 });
              }),
            ),
            late,
          ]);
          return answered === "late"
            ? { state: { state: "loading" }, changes: 0 }
            : {
                state: aboveFloors(floors, answered.state),
                changes: answered.changes,
              };
        };
        const ended = [...sources.values()].filter((s) => !wanted.includes(s));
        const [settled] = await Promise.all([
          Promise.all(wanted.map(settledBy)),
          Promise.race([
            Promise.all(ended.map((source) => dropEnded(source, listing))),
            late,
          ]),
        ]);
        const moved = (source: Source, i: number) =>
          settled[i]!.state.state === "ready" &&
          source.changes !== settled[i]!.changes;
        // An earlier call can take a source while this one waits for another.
        while (!isLate && wanted.some(moved))
          for (const [i, source] of wanted.entries())
            if (moved(source, i)) settled[i] = await settledBy(source);
        const last = attempt === ATTEMPTS;
        if (
          !last &&
          settled.some(
            ({ state }) =>
              state.state === "failed" &&
              (state.reason === "changed" || state.reason === "object_missing"),
          )
        )
          continue;
        read.asking = true;
        for (const source of wanted) source.used = ++uses;
        const result = await ask({
          sources: wanted.map((source, i) => ({
            ...sourceOf(source),
            ...settled[i]!.state,
          })),
        });
        if (!wanted.some(moved)) return result;
        await discard(result);
        read.asking = false;
        roomChanged();
        if (last)
          throw new HostedReadError(
            503,
            "READ_CHANGED",
            "The source kept changing while it was read; try again shortly",
            true,
          );
      }
    } catch (error) {
      throw readError(error);
    } finally {
      clearTimeout(timer);
      reads.delete(read);
      read.wanted.clear();
      roomChanged();
    }
  }

  /** Keep the copies of these sources while a caller reads on from them. */
  function openOn(of: readonly Source[]) {
    const opened: OpenRead = { touchedAt: Date.now() };
    const copies = of.map((source) => source.copy);
    for (const source of of) source.open.add(opened);
    return {
      touch() {
        opened.touchedAt = Date.now();
      },
      /** Throws when a copy was dropped: the rest of its rows is gone. */
      check() {
        if (stop.signal.aborted) throw closedError();
        if (of.some((source, i) => source.copy !== copies[i]))
          throw changedError();
      },
      end() {
        for (const source of of) source.open.delete(opened);
        roomChanged();
      },
    };
  }

  function heldOpen(
    body: ReadableStream<Uint8Array>,
    of: readonly Source[],
  ): ReadableStream<Uint8Array> {
    const opened = openOn(of);
    const from = body.getReader();
    return new ReadableStream<Uint8Array>(
      {
        async pull(to) {
          opened.touch();
          try {
            const { done, value } = await from.read();
            opened.touch();
            if (!done) return to.enqueue(value);
            opened.end();
            to.close();
          } catch (error) {
            opened.end();
            throw readError(error);
          }
        },
        async cancel(reason) {
          opened.end();
          await from.cancel(reason);
        },
      },
      { highWaterMark: 0 },
    );
  }

  /** The sources of the connectors, with one entry for a connector not listed. */
  function sourcesOf(
    connectors: readonly string[],
    listing: Listing,
    floors: readonly HostedSourcePosition[],
  ): readonly Source[] {
    return [...new Set(connectors)].flatMap((connector) => {
      const own = new Set<Source>();
      for (const [id, rows] of listing.rows) {
        const parsed = parseScope(id)!;
        if (
          parsed.connector === connector &&
          (rows.some(({ scope }) => scope === id) || showsStreams(rows))
        )
          own.add(sourceFor(connector, parsed.ns));
      }
      for (const source of sources.values())
        if (source.connector === connector && source.control) own.add(source);
      // The caller read these once, so none of them is absent.
      for (const floor of floors)
        if (floor.connector === connector)
          own.add(sourceFor(connector, floor.namespace));
      return own.size > 0 ? [...own] : [sourceFor(connector, "")];
    });
  }

  function forGrant(grant: HostedGrant): HostedGrantReader {
    const granted = new Set(grant.connectors);
    // Every local read below goes through these, so rows another grant loaded
    // are not candidates.
    const streamScopes: StreamScopeResolver = {
      ...scopes,
      resolve: (name) =>
        scopes.resolve(name)?.filter((p) => granted.has(p.connector)) ?? null,
      namesFor: (connector, stream) =>
        granted.has(connector) ? scopes.namesFor(connector, stream) : [],
    };
    const aliasTargets: AliasTargets = (scope) =>
      (options.aliasTargets?.(scope) ?? []).filter((target) =>
        granted.has(target.connector),
      );
    const names = {
      streamScopes: () => streamScopes,
      ...(options.aliasScopes && { aliasScopes: options.aliasScopes }),
      aliasTargets,
      ...(options.aliasSpool && { aliasSpool: options.aliasSpool }),
    };
    const reader = readerOf(db);
    const resolver = createResolverWith(
      {
        // `readWith` loaded the source before it asked.
        apply: async () => undefined,
        ensureRegistered: async (id, streams) =>
          (await registeredReadPosition(deps, id, streams)) !== null,
      },
      deps,
      { ...names, query: createRecordQuery(reader) },
    );
    const history = createLocalHistory(deps, names);

    const notGranted = (connectors: Iterable<string>) =>
      refusal(
        [...connectors].map((connector) => ({
          connector,
          namespace: "",
          state: "not_granted" as const,
        })),
      );

    /** The granted connectors a scope reads from; every one it names counts. */
    function connectorsOf(scope: string): readonly string[] {
      const named = new Set(
        targetsForScope(
          scope,
          new Set(options.aliasScopes?.() ?? []),
          options.aliasTargets,
          scopes,
        ).map((target) => target.connector as string),
      );
      if (named.size === 0)
        throw new HostedReadError(
          404,
          "UNKNOWN_SCOPE",
          "The scope names no source",
          false,
        );
      const readable = [...named].filter((connector) => granted.has(connector));
      if (readable.length === 0) throw notGranted(named);
      return readable;
    }

    function refuseUnsettled(view: View): void {
      const blocked = view.sources.filter(({ state }) => unsettled(state));
      if (blocked.length > 0) throw refusal(blocked);
    }

    async function resolveWith<T extends StreamedReadDecision>(
      input: ResolveInput,
      resolve: (input: ResolveInput) => Promise<T>,
    ): Promise<T | ReadDecision> {
      return readWith<T | ReadDecision>(
        grant,
        connectorsOf(input.scope),
        async (view) => {
          refuseUnsettled(view);
          if (view.sources.every(({ state }) => state === "absent"))
            return { kind: "unavailable", reason: "connection_not_found" };
          const decision = await resolve(input);
          if (!("body" in decision)) return decision;
          const of = view.sources
            .filter(({ state }) => state === "ready")
            .map((id) => sourceFor(id.connector, id.namespace));
          return { ...decision, body: heldOpen(decision.body, of) };
        },
        (decision) => ("body" in decision ? decision.body.cancel() : undefined),
      );
    }

    async function readHistory<T>(
      scope: string,
      ask: () => Promise<T>,
    ): Promise<T> {
      const alias = [...(options.aliasScopes?.() ?? [])].includes(scope);
      const qualified = alias
        ? null
        : (parseScope(scope) ?? parseScope(`pdpp.${scope}`));
      const connectors =
        qualified?.kind === "stream"
          ? [qualified.connector]
          : connectorsOf(scope);
      const ungranted = connectors.filter((name) => !granted.has(name));
      if (ungranted.length > 0) throw notGranted(ungranted);
      return readWith(grant, connectors, async (view) => {
        refuseUnsettled(view);
        return ask();
      });
    }

    async function list(input: ListInput) {
      return readWith(grant, [...granted], async (view) => {
        const readable = new Set(
          view.sources
            .filter(({ state }) => state === "ready")
            .map((source) => controlScope(source.connector, source.namespace)),
        );
        const blocked = new Set(
          view.sources
            .filter(({ state }) => unsettled(state))
            .map(({ connector }) => connector),
        );
        const listed =
          readable.size === 0
            ? []
            : // Overlapping calls of one listing share a snapshot, which may
              // predate the load this call waited for.
              await createLocalListing({ ...deps, ...names }).listScopes(input);
        return {
          // A scope that more than one connector can serve is left out while
          // one of them is unknown: the choice between them could change.
          scopes: listed.filter(
            (entry) =>
              readable.has(controlScope(entry.connector, entry.ns)) &&
              !connectorsOf(entry.scope).some((name) => blocked.has(name)),
          ),
          sources: view.sources,
        };
      });
    }

    /** Run one query of linked records with each named source ready. */
    async function linked<T>(
      link: ConnectionLink,
      stream: string,
      instances: readonly string[],
      ask: () => Promise<T>,
      discard?: (result: T) => unknown,
    ): Promise<T> {
      const named = instances.map((instance) => link(instance, stream));
      if (named.some((target) => target === null))
        throw new HostedReadError(
          404,
          "UNKNOWN_SCOPE",
          "The connection names no source",
          false,
        );
      const connectors = named.map((target) => target!.connector);
      const ungranted = connectors.filter((name) => !granted.has(name));
      if (ungranted.length > 0) throw notGranted(ungranted);
      const refuseOthers = (view: View) => {
        const wanted = named.map((target): HostedSourceStatus => {
          const { connector, namespace } = target!;
          return (
            view.sources.find(
              (source) =>
                source.connector === connector &&
                source.namespace === namespace,
            ) ?? { connector, namespace, state: "absent" }
          );
        });
        const blocked = wanted.filter(({ state }) => state !== "ready");
        if (blocked.length > 0) throw refusal(blocked);
      };
      return readWith(
        grant,
        connectors,
        (view) => {
          refuseOthers(view);
          return ask();
        },
        discard,
      );
    }

    return {
      async sources(connectors) {
        const asked = [...new Set(connectors ?? granted)];
        const statuses = await readWith(
          grant,
          asked.filter((name) => granted.has(name)),
          async (view) => view.sources,
        );
        return [
          ...statuses,
          ...asked
            .filter((name) => !granted.has(name))
            .map((connector) => ({
              connector,
              namespace: "",
              state: "not_granted" as const,
            })),
        ];
      },
      list,
      async listScopes(input) {
        const listed = await list(input);
        refuseUnsettled(listed);
        return listed.scopes;
      },
      // `resolve` never spools, so neither does its type.
      resolve: (input) => resolveWith(input, resolver.resolve),
      resolveStreaming: (input) =>
        resolveWith(input, resolver.resolveStreaming),
      recordsFor(link) {
        const query = createLinkedRecordQuery(reader, link);
        return {
          listRecords: (input) =>
            linked(link, input.stream, [input.connectionId], () =>
              query.listRecords(input),
            ),
          getRecord: (input) =>
            linked(link, input.stream, [input.connectionId], () =>
              query.getRecord(input),
            ),
          changesSince: async () => "gone",
          async *streamRecords(instance, stream) {
            const opened = await linked(
              link,
              stream,
              [instance],
              async () => {
                const { connector, namespace } = link(instance, stream)!;
                return openOn([sourceFor(connector, namespace)]);
              },
              (unused) => unused.end(),
            );
            try {
              // A copy that was dropped ends the rows early, which must not
              // read as the end of the stream.
              for await (const row of query.streamRecords(instance, stream)) {
                opened.check();
                opened.touch();
                yield row;
                opened.touch();
              }
              opened.check();
            } catch (error) {
              throw readError(error);
            } finally {
              opened.end();
            }
          },
        };
      },
      changesFor(link) {
        const changes = createGrantHistory(reader, link);
        return (stream, input) =>
          linked(link, stream, input.instanceIds, () => changes(stream, input));
      },
      history: {
        versions: (input) =>
          readHistory(input.scope, () => history.versions(input)),
        lineage: (input) =>
          readHistory(input.scope, () => history.lineage(input)),
      },
    };
  }

  let closing: Promise<void> | undefined;
  return {
    forGrant,
    close() {
      closing ??= (async () => {
        stop.abort();
        await Promise.allSettled(
          [...sources.values()].map((source) => source.flight?.done),
        );
        await db.close();
      })();
      return closing;
    },
  };
}
