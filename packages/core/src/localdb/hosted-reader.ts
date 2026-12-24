import {
  classifyControl,
  classifyStreamRow,
  controlHashes,
  controlScope,
  deriveKeyCheck,
  isBodyPieceBlobName,
  isLogStream,
  logScope,
  parseScope,
  segmentBlobName,
  snapshotPartBlobName,
  type CiphertextReference,
  type ControlRead,
  type SegmentRef,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { ProtocolError } from "../errors/catalog.js";
import { isReservedSystemConnector } from "../policy/reserved-scopes.js";
import type { StreamCryptoPort } from "../stream-sync/crypto-port.js";
import { keccakOf } from "../stream-sync/crypto-port.js";
import type { LifetimeCustodyPort } from "../stream-sync/lifetime-custody.js";
import { ciphertextLogMetadata } from "../stream-sync/log-metadata.js";
import {
  BlobOverLimitError,
  RegistryOverloadError,
  RegistryReadRefusedError,
  RegistryRefusedError,
  RegistryUnavailableError,
  type BoundedStreamSyncBlobReader,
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
import {
  createHostedMoves,
  readingEvidence,
  type HostedControl,
  type HostedMovesPort,
} from "./hosted-moves.js";
import { acceptedRecordMode } from "./local-heads.js";
import { localAcceptedRevision } from "./log-accepted-read.js";
import { fetchWireSegment } from "./log-apply.js";
import { connectionUsesReplication } from "./log-cutover-state.js";
import { LogObservationChanged } from "./log-observation.js";
import type { LogRecovery } from "./log-recovery.js";
import {
  sameHash,
  type StreamLogAcceptance,
  type StreamLogReplicationEvidence,
} from "./log-replication-evidence.js";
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
 * How far a source was read. A host that keeps it outside the sandbox gives it
 * to the next reader (`knownPositions`), which then refuses a Gateway that
 * shows less.
 */
export interface HostedSourcePosition extends HostedSourceId {
  readonly controlVersion: number;
  readonly logPosition: number;
  /**
   * The hash of the segment at `logPosition`, which this reader checked. Absent
   * when no segment is there: an empty log, a deleted source.
   */
  readonly logHash?: string;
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
  /**
   * The Gateway shows an older control row or log than this reader has seen, or
   * another history. Reads work again once it shows the same or a later one.
   */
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
  /** A listed hash was evicted and the current snapshot does not cover it. */
  | "history_unavailable"
  | "closed";

export type HostedSourceState =
  | { readonly state: "not_granted" }
  /** The Gateway lists no such source for this owner. */
  | { readonly state: "absent" }
  | { readonly state: "loading" }
  | {
      readonly state: "ready";
      readonly position: HostedSourcePosition;
      /**
       * The last entry the answer holds, when it is past `position`. It is
       * accepted and can still be withdrawn, so no one may keep it as a floor.
       */
      readonly accepted?: Pick<HostedSourcePosition, "logPosition" | "logHash">;
    }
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
  /** `createStorageStreamSyncBlobs` makes one from a bounded storage adapter. */
  readonly blobs: BoundedStreamSyncBlobReader;
  /** Ports of the one key root the owner delivered. No other key is tried. */
  readonly keys: StreamSyncKeyReader;
  readonly streamCrypto?: StreamCryptoPort;
  readonly logger: LocalReadDeps["logger"];
  readonly now?: () => number;
  /** The most one source may take in storage, encrypted. Default 10 MB. */
  readonly maxSourceBytes?: number;
  /**
   * The most all loaded sources may take in storage together; the database
   * takes more. Default twice `maxSourceBytes`. To make room, the source read
   * longest ago is removed; one that a read, a stream or a body uses is not.
   */
  readonly maxTotalBytes?: number;
  /** How many sources load at once. Default 2. */
  readonly maxConcurrentLoads?: number;
  /** If storage is signed per request, the lifetime of the caller signing it. */
  readonly requestSignal?: () => AbortSignal;
  /** How long one read waits for the Gateway and for loads. Default 20 s. */
  readonly waitMs?: number;
  /**
   * What earlier readers of this owner reported to `onPosition`. Every read is
   * held to them, as if this reader had read that far itself.
   */
  readonly knownPositions?: readonly HostedSourcePosition[];
  /** Refuse even a partial answer if a checkpoint cannot be verified. */
  readonly onPositionFailure?: () => void;
  /** Release idle lookup resources. Reacquire them before further reports. */
  readonly onPositionForgotten?: (source: HostedSourceId) => void;
  readonly listPositionSources?: () => Promise<readonly HostedSourceId[]>;
  /** Fetched once per granted source, before even an absent result can be served. */
  readonly loadPosition?: (
    source: HostedSourceId,
  ) => Promise<HostedSourcePosition | null>;
  /**
   * Called when a source was read further than before: at once when its newest
   * segment is checked, also if the rest then does not load, and on a delete.
   */
  readonly onPosition?: (position: HostedSourcePosition) => void;
  readonly streamScopeDeclarations?: readonly SourceStreamDeclaration[];
  readonly aliasScopes?: AliasScopes;
  readonly aliasTargets?: AliasTargets;
  readonly aliasSpool?: StreamSyncFiles;
  /** Follow sources that moved to record replication. Default: read none. */
  readonly moves?: HostedMovesPort;
}

export interface HostedGrant {
  /**
   * The connectors this read may see. Nothing of another one is fetched. "all"
   * is each one the listing of the read shows, and each one seen before,
   * without this server's own records (`vana-system-*`).
   */
  readonly connectors: readonly string[] | "all";
  /**
   * The least each source must be at for this grant. Only the numbers are
   * compared; `knownPositions` holds every grant, and to the same history.
   */
  readonly floors?: readonly HostedSourcePosition[];
  /** Overrides the reader's `waitMs`. */
  readonly waitMs?: number;
  /** Told, as a read ends, what each source was that its answer is made from. */
  readonly onSources?: (sources: readonly HostedSourceStatus[]) => void;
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
  /** Reload on next use. Only a fork invalidates the current answer. */
  invalidatePosition(
    source: HostedSourceId & { readonly controlVersion?: number },
    reason: "behind" | "conflict",
  ): void;
  forGrant(grant: HostedGrant): HostedGrantReader;
  /**
   * Has this reader seen nothing newer of these sources since? With `within`,
   * also no source of those connectors beside them.
   */
  isNewest(
    sources: readonly HostedSourceStatus[],
    within?: ReadonlySet<string> | "all",
  ): boolean;
  /**
   * May an answer from these states still be shown, though newer data was seen?
   * Only if the newest log was checked, continues them, and deletes nothing
   * after them. A record edited since is shown as it was.
   */
  isStillHeld(sources: readonly HostedSourceStatus[]): boolean;
  /**
   * Ends the loads and closes the database. A host that backed the database
   * with a file deletes the file, which still holds the rows.
   */
  close(): Promise<void>;
}

const DEFAULT_MAX_SOURCE_BYTES = 10_000_000;
const DEFAULT_CONCURRENT_LOADS = 2;
const DEFAULT_WAIT_MS = 20_000;
const ATTEMPTS = 3;
// A hash, position and Map slot or SegmentRef, including object overhead.
// Charge conservatively for both kinds of history in the 160 MiB sandbox.
// Fixed control, checkpoint and head fields are bounded by the source limit.
const HISTORY_ENTRY_BYTES = 384;
const MAX_HISTORY_BYTES = 24 * 1024 * 1024;
const MAX_LISTED_ROWS = 256;
/** Two histories were listed at one position. No log can be held to both. */
const CONTRADICTED = "";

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

/**
 * What the Gateway has shown of one source, in any listing or read. It outlives
 * the rows, and nothing older is served.
 */
interface Seen {
  /** `hash` is absent for a row of another key, and for a host's position. */
  control?: { readonly version: number; hash?: string };
  /** Authoritative throughout this control lifetime, even after head advances. */
  saved?: { readonly position: number; readonly hash?: string };
  /** The furthest log position shown in the lifetime of `control`. */
  log: number;
  /**
   * The furthest segment that was checked: its references cover the tail after the snapshot.
   * `refs` are those after `base`; a position a host gave has none. `hash` is
   * absent for the end of an earlier lifetime.
   */
  head?: {
    readonly position: number;
    readonly hash?: string;
    readonly base?: number;
    readonly refs?: readonly SegmentRef[];
  };
  /**
   * The hashes of listed rows that no checked log has, by position. The next
   * log that loads must have them.
   */
  listed: Map<number, string>;
  /** The furthest position left out of `listed` to bound it. */
  unlisted?: number;
  /**
   * The Gateway showed another history. Until it shows this one again, how long
   * a log is listed says nothing about it.
   */
  forked?: boolean;
  /** When one of these last rose. Only a later listing can show a rollback. */
  at: number;
  /**
   * What the newest listing has as the end of the log. For a moved source it is
   * no floor, because the Gateway can withdraw an entry until it is final.
   */
  shown?: { readonly order: number; readonly log: Found };
}

/** An owner listing, its rows by source, and when it was asked for. */
interface Listing {
  readonly order: number;
  readonly rows: ReadonlyMap<string, OwnerRows>;
}

interface Source extends HostedSourceId {
  lookup?: { done: Promise<void>; stale: boolean };
  /** False blocks even current answers after a conflict. Undefined needs a lookup. */
  positionLoaded?: boolean;
  /** A rejected save bars further reports in that lifetime until reload. */
  reloadThrough?: number;
  invalidatedAt?: number;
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
  /** The room this copy has of `maxTotalBytes`. */
  bytes: number;
  /**
   * The objects of this copy by key, each once: the encrypted bytes of one that
   * was fetched, and until then the clear length that the log lists.
   */
  readonly objects: Map<string, number>;
  /** The sum of `objects`. */
  size: number;
  /** What downloads under way took beyond what `objects` counts for them. */
  arriving: number;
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

/** A load has not begun, and every call that wanted the source has ended. */
class NobodyWaits extends Error {}

/** The log is of another history than the one this reader checked. */
class AnotherHistory extends Error {}
class HistoryUnavailable extends Error {}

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
  const evidence =
    options.moves && readingEvidence(options.moves.evidence, untilClosed);
  const moves =
    options.moves &&
    createHostedMoves({
      db,
      owner: options.owner,
      signal: stop.signal,
      port: {
        successor: (scope, signal) =>
          untilClosed(options.moves!.successor(scope, signal)),
        evidence: evidence!,
      },
      replace,
      onSuccessor: keepFinalOnly,
      onWithdrawn(id) {
        const known = seen.get(id);
        if (known) releaseHistory(known);
        seen.delete(id);
      },
    });
  let clock = 0;
  const seen = new Map<string, Seen>();
  let historyBytes = 0;
  // Listing an owner's other sources isn't a read of them. Evict from those
  // first, then from verified sources in order of last use. A checked head
  // and the highest pending listing are never eviction candidates.
  const cold = new Set<Seen>();
  const recent = new Set<Seen>();
  function touch(known: Seen) {
    if (known.head) {
      cold.delete(known);
      recent.delete(known);
      recent.add(known);
    }
  }
  function evictListing(known: Seen) {
    let oldest = Infinity;
    for (const p of known.listed.keys()) oldest = Math.min(oldest, p);
    known.unlisted = Math.max(known.unlisted ?? 0, oldest);
    forgetListed(known, oldest);
  }
  function trimHistory(known: Seen) {
    if (known.listed.size > 1 || known.head?.refs?.length)
      (known.head ? recent : cold).add(known);
    while (historyBytes > MAX_HISTORY_BYTES) {
      const queue = cold.size ? cold : recent;
      const victim = queue.values().next().value;
      if (!victim) break;
      const head = victim.head;
      if (head?.refs?.length) {
        // The checked head still commits to the entire tail. Re-fetch it
        // if a later checkpoint needs a comparison we can no longer make.
        const count = Math.min(
          head.refs.length,
          (historyBytes - MAX_HISTORY_BYTES) / HISTORY_ENTRY_BYTES,
        );
        victim.head = { ...head, refs: head.refs.slice(count) };
        historyBytes -= count * HISTORY_ENTRY_BYTES;
      } else if (victim.listed.size > 1) evictListing(victim);
      else queue.delete(victim);
    }
  }
  function releaseHistory(known: Seen) {
    cold.delete(known);
    recent.delete(known);
    historyBytes -=
      HISTORY_ENTRY_BYTES *
      (known.listed.size + (known.head?.refs?.length ?? 0));
  }
  function forgetListed(known: Seen, position: number) {
    if (known.listed.delete(position)) historyBytes -= HISTORY_ENTRY_BYTES;
  }
  // Match the durable store's per-identity, per-epoch limit. Evicting real
  // observations could make an omitted source appear never to have existed.
  function checkCapacity(size: number) {
    if (!options.loadPosition || size < 4096) return;
    options.onPositionFailure?.();
    throw new HostedReadError(
      413,
      "REQUEST_TOO_LARGE",
      "Too many hosted sources",
      false,
    );
  }
  function remember(known: HostedSourcePosition) {
    const id = controlScope(known.connector, known.namespace);
    moves?.saw(id, known);
    const held = seen.get(id);
    if (!held) checkCapacity(seen.size);
    const version = held?.control?.version ?? 0;
    if (version > known.controlVersion) return;
    // A listing can already have arrived. Preserve its observations and
    // check even a longer log against the saved hash from this lifetime.
    const current: Seen =
      held && version === known.controlVersion
        ? held
        : {
            control: { version: known.controlVersion },
            log: 0,
            listed: new Map(),
            at: 0,
          };
    if (held && held !== current) releaseHistory(held);
    current.log = Math.max(current.log, known.logPosition);
    const saved = {
      position: known.logPosition,
      hash: known.logHash?.toLowerCase(),
    };
    if (
      !current.saved ||
      current.saved.position < saved.position ||
      (current.saved.position === saved.position && saved.hash)
    )
      current.saved = saved;
    if (
      known.logHash &&
      (!current.head || current.head.position < known.logPosition)
    ) {
      // At this height the previously checked hash is authoritative. Do
      // not pin a conflicting first listing after the Gateway corrects it.
      if (current.head?.hash)
        listRow(current, current.head.position, current.head.hash);
      forgetListed(current, known.logPosition);
      historyBytes -= HISTORY_ENTRY_BYTES * (current.head?.refs?.length ?? 0);
      current.head = saved;
      touch(current);
    }
    seen.set(id, current);
  }
  for (const known of options.knownPositions ?? []) remember(known);
  /** Of a source that took over from another, only final entries are a floor. */
  function keepFinalOnly(id: string): void {
    const known = seen.get(id);
    if (!known) return;
    releaseHistory(known);
    const { control, saved, at, shown } = known;
    const kept: Seen = {
      control,
      saved,
      log: saved?.position ?? 0,
      ...(saved?.hash && { head: saved }),
      listed: new Map(),
      at,
      shown,
    };
    seen.set(id, kept);
    touch(kept);
  }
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
      // `loadPorts` gives each load its own, which counts what it fetches.
      get: () => Promise.reject(new Error("only a load fetches objects")),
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
    ...(evidence && { cutover: { replication: evidence } }),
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
      checkCapacity(sources.size);
      source = {
        id,
        connector,
        namespace,
        order: 0,
        changes: 0,
        copy: 0,
        held: false,
        stale: false,
        bytes: 0,
        objects: new Map(),
        size: 0,
        arriving: 0,
        open: new Set(),
        used: 0,
      };
      sources.set(id, source);
    }
    return source;
  }

  const found = (rows: OwnerRows, scope: string): Found | undefined => {
    const read = rows.find((row) => row.scope === scope)?.read;
    return read?.found ? read : undefined;
  };

  const shownScope = (id: string): string => {
    const { connector, ns } = parseScope(id)!;
    return logScope(connector, ns);
  };

  /** The hash the checked log has at a position, where it names one. */
  const checkedHash = ({ head }: Seen, position: number): string | undefined =>
    head?.position === position
      ? head.hash
      : head?.refs
          ?.find((ref) => ref.position === position)
          ?.dataHash.toLowerCase();

  /**
   * Keep the hash of a row that is not further than the rows seen before it,
   * unless the checked log has it. `isLate`: the row may have been read before
   * those, so it counts as much as they do. One asked for after them shows a
   * Gateway that went back, and that says nothing about what they showed.
   */
  function seeEarlier(known: Seen, log: Found, isLate: boolean): void {
    const { version: position } = log;
    const hash = log.dataHash.toLowerCase();
    const checkedTo = known.head?.position ?? 0;
    if (!isLate && (known.forked || position <= checkedTo)) return;
    // A snapshot took the place of that segment.
    if (position <= (known.head?.base ?? 0)) return;
    // A saved hash settles a disagreement between concurrent listings.
    // Without it, both listings still count, even after one has loaded.
    if (known.saved?.hash && position === known.saved.position) return;
    if (checkedHash(known, position) === hash) return;
    const before = known.listed.get(position);
    if (before === undefined) listRow(known, position, hash);
    else if (before !== hash && isLate)
      known.listed.set(position, CONTRADICTED);
  }

  function listRow(known: Seen, position: number, hash: string): void {
    if (!known.listed.has(position)) historyBytes += HISTORY_ENTRY_BYTES;
    known.listed.set(position, hash);
    if (known.listed.size > MAX_LISTED_ROWS) evictListing(known);
    trimHistory(known);
  }

  /**
   * Remember what the Gateway showed of one source, if it is news. `order` is
   * when it was asked.
   */
  function see(
    id: string,
    control: Found | undefined,
    log: Found | undefined,
    order: number,
  ): void {
    let known = seen.get(id);
    if (order <= (sources.get(id)?.invalidatedAt ?? 0)) return;
    const isLate = known !== undefined && order < known.at;
    if (!known) {
      if (!control && !log) return;
      checkCapacity(seen.size);
      seen.set(id, (known = { log: 0, listed: new Map(), at: ++clock }));
    }
    if (control) {
      const hash =
        classifyControl(control, hashes).kind === "foreign"
          ? undefined
          : control.dataHash.toLowerCase();
      const { version } = known.control ?? { version: 0 };
      if (control.version > version) {
        // Another lifetime, or the end of one: its log is counted anew.
        if (known.control) {
          releaseHistory(known);
          known.log = 0;
          known.head = undefined;
          known.saved = undefined;
          known.listed.clear();
          known.unlisted = undefined;
          known.forked = false;
        }
        known.control = { version: control.version, hash };
        known.at = ++clock;
      } else if (control.version < version) return;
      else if (known.control!.hash === undefined) known.control!.hash = hash;
      else if (known.control!.hash !== hash) return;
    } else if (known.control) return;
    if (!log) return;
    if (order >= (known.shown?.order ?? 0)) known.shown = { order, log };
    if (moves?.isSuccessor(id)) return;
    if (log.version <= known.log) return seeEarlier(known, log, isLate);
    known.log = log.version;
    known.at = ++clock;
    if (!known.forked) listRow(known, log.version, log.dataHash.toLowerCase());
  }

  /** Has a later listing another end of the log of this moved source? */
  function overtaken(id: string, listing: Listing): boolean {
    const shown = seen.get(id)?.shown;
    if (!moves?.isSuccessor(id) || !shown || listing.order >= shown.order)
      return false;
    const log = found(listing.rows.get(id) ?? [], shownScope(id));
    return !log || !sameRow(log, shown.log);
  }

  /** Does the Gateway show less of this source than it did, or another one? */
  function behind(id: string, rows: OwnerRows): boolean {
    const known = seen.get(id);
    if (!known) return false;
    const control = found(rows, id);
    if (
      known.control &&
      (!control ||
        control.version < known.control.version ||
        (known.control.hash !== undefined &&
          control.version === known.control.version &&
          control.dataHash.toLowerCase() !== known.control.hash))
    )
      return true;
    // A tombstone has position zero. The listing can still include rows
    // from the old log, but only a higher control version resets the floor.
    if (control && classifyControl(control, hashes).kind === "deleted")
      return (
        control.version === known.control?.version &&
        (known.saved?.position ?? 0) > 0
      );
    const { connector, ns } = parseScope(id)!;
    const log = found(rows, logScope(connector, ns));
    if (!log) return known.log > 0;
    const shown =
      known.listed.get(log.version) ??
      (known.head?.position === log.version ? known.head.hash : undefined);
    return (
      log.version < known.log ||
      (shown !== undefined && log.dataHash.toLowerCase() !== shown)
    );
  }

  /**
   * Note the newest segment of a log once it is checked. `refs` are the
   * segments from `base` on, which its hash vouches for. One that was read or
   * listed before must be among them, unless a snapshot now covers its position.
   */
  function checked(
    source: Source,
    controlVersion: number,
    log: {
      readonly position: number;
      readonly base: number;
      readonly refs: readonly SegmentRef[];
      /** Absent at the end of a lifetime, which is no segment. */
      readonly hash?: string;
    },
  ): void {
    if (source.positionLoaded === false) throw new AnotherHistory();
    const known = seen.get(source.id);
    // A newer lifetime was listed meanwhile; the next read loads that.
    if (known?.control?.version !== controlVersion) return;
    const hash = log.hash?.toLowerCase();
    const { head } = known;
    // Further back than the log names its segments, and it may not have them.
    if (known.unlisted !== undefined && known.unlisted > log.base)
      throw new HistoryUnavailable();
    const shown: [number, string][] = [...known.listed];
    // Saved and in-memory positions both trust the snapshot through base.
    // A fork within that compacted range is no longer detectable.
    if (head?.hash) shown.push([head.position, head.hash]);
    for (const [position, before] of shown.sort(([x], [y]) => x - y)) {
      // Rows listed after this log was are for the read that loads them.
      if (position > log.position && position !== head?.position) continue;
      const now =
        position === log.position
          ? hash
          : log.refs.find((ref) => ref.position === position)?.dataHash;
      if (
        position > log.position ||
        (position > log.base && now?.toLowerCase() !== before)
      ) {
        // What was listed beyond it may be of this other history.
        for (const later of known.listed.keys())
          if (later > position) forgetListed(known, later);
        // A fork disqualifies hashes on that branch, never the height we
        // must reach. This also preserves floors supplied without a hash.
        known.forked = true;
        throw new AnotherHistory();
      }
    }
    const { position, base, refs } = log;
    // A reload needing an evicted reference deferred its report until
    // this comparison, even if the verified head itself has not moved.
    const reconciled =
      known.saved?.hash &&
      known.saved.position < position &&
      known.listed.has(known.saved.position);
    for (const p of known.listed.keys())
      if (p <= position) forgetListed(known, p);
    if (hash || !head) {
      historyBytes +=
        HISTORY_ENTRY_BYTES * (refs.length - (head?.refs?.length ?? 0));
      known.head = { position, hash, base, refs };
      touch(known);
      trimHistory(known);
    }
    known.forked = false;
    known.unlisted = undefined;
    if (head?.position === position && !reconciled) return;
    if (log.position > known.log) {
      known.log = log.position;
      known.at = ++clock;
    }
    report(source, {
      ...sourceOf(source),
      controlVersion,
      logPosition: log.position,
      ...(hash && { logHash: hash }),
    });
  }

  function report(source: Source, position: HostedSourcePosition): void {
    // An in-flight read can finish after a behind reply. Its head cannot
    // overwrite a possibly different history until we compare the saved hash.
    // A higher control version (delete or reconnect) starts a new lifetime.
    if (
      source.positionLoaded === false ||
      position.controlVersion <= (source.reloadThrough ?? -1)
    )
      return;
    moves?.saw(source.id, position);
    try {
      options.onPosition?.(position);
    } catch (error) {
      options.logger.warn(
        { connector: position.connector, error: String(error) },
        "hosted reader: the host did not take a position",
      );
    }
  }

  /** Is this answer about a source still the newest this reader knows? */
  function isNewestState(id: string, state: HostedSourceState): boolean {
    const known = seen.get(id);
    if (sources.get(id)?.positionLoaded === false) return false;
    // It is a source no more, and what it held is out of date.
    if (moves?.successorOf(id)) return false;
    if (!known) return true;
    if (state.state === "absent") return false;
    if (state.state !== "ready" && state.state !== "deleted") return true;
    const { controlVersion, logPosition, logHash } = state.position;
    if (controlVersion < (known.control?.version ?? 0)) return false;
    // A reload can raise the floor beneath an already cached tombstone.
    if (state.state === "deleted")
      return logPosition >= (known.saved?.position ?? 0);
    if (moves?.isSuccessor(id) && known.shown) {
      const { version, dataHash } = known.shown.log;
      const end = state.accepted ?? state.position;
      if (end.logPosition !== version || end.logHash !== dataHash.toLowerCase())
        return false;
    }
    const { head } = known;
    return (
      known.unlisted === undefined &&
      logPosition >= known.log &&
      // A row of that length or less came late, and this log does not have it.
      [...known.listed.keys()].every((position) => position > logPosition) &&
      // The log was found to be another history than the one that counts.
      (!head?.hash ||
        !logHash ||
        logPosition < head.position ||
        logHash === head.hash)
    );
  }
  function isNewestOf(
    of: readonly HostedSourceStatus[],
    within: ReadonlySet<string> | "all" = new Set(),
  ): boolean {
    const answered = new Set(
      of.map(({ connector, namespace }) => controlScope(connector, namespace)),
    );
    // An absent connector has one entry, whatever namespace shows up later.
    const absent = new Set(
      of.flatMap((source) =>
        source.state === "absent" ? [source.connector] : [],
      ),
    );
    return (
      of.every((source) =>
        isNewestState(controlScope(source.connector, source.namespace), source),
      ) &&
      [...seen.keys()].every((id) => {
        if (answered.has(id) || moves?.successorOf(id)) return true;
        const { connector } = parseScope(id)!;
        return !(
          (within === "all"
            ? !isReservedSystemConnector(connector)
            : within.has(connector)) || absent.has(connector)
        );
      })
    );
  }
  function isStillHeld(of: readonly HostedSourceStatus[]): boolean {
    return of.every((source) => {
      // Nothing of another state is in an answer.
      if (source.state !== "ready") return true;
      const id = controlScope(source.connector, source.namespace);
      if (isNewestState(id, source)) return true;
      // An entry not read yet can remove a record, and nothing here says so.
      if (moves?.successorOf(id) || moves?.isSuccessor(id)) return false;
      const known = seen.get(id);
      if (!known || sources.get(id)?.positionLoaded === false) return false;
      const { controlVersion, logPosition, logHash } = source.position;
      const { head } = known;
      if (
        controlVersion !== known.control?.version ||
        known.unlisted !== undefined ||
        known.forked ||
        known.listed.size > 0 ||
        !head?.hash ||
        head.position !== known.log ||
        !logHash ||
        checkedHash(known, logPosition) !== logHash
      )
        return false;
      const since = head.refs?.filter((ref) => ref.position > logPosition);
      return (
        since?.length === head.position - logPosition &&
        since.every((ref) => ref.removes === false)
      );
    });
  }
  const isNewest = ({ id, status }: Source): boolean =>
    !status || isNewestState(id, status);

  async function list(): Promise<Listing> {
    const order = ++clock;
    const rows = new Map<string, OwnerRows[number][]>();
    for (const row of await deps.registry.listOwnerRows()) {
      const scope = parseScope(row.scope);
      if (!scope) continue;
      const id = controlScope(scope.connector, scope.ns);
      const own = rows.get(id);
      if (own) own.push(row);
      else rows.set(id, [row]);
    }
    for (const [id, own] of rows) {
      const { connector, ns } = parseScope(id)!;
      see(id, found(own, id), found(own, logScope(connector, ns)), order);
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
    forget(source);
  }

  /** Nothing of this source is held any more. */
  function forget(source: Source): void {
    source.objects.clear();
    source.size = 0;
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

  /** What every other source takes, with what is arriving for it. */
  function besides(source: Source): number {
    let bytes = 0;
    for (const other of sources.values())
      if (other !== source) bytes += other.bytes + other.arriving;
    return bytes;
  }

  /** Count what `source` now takes, if the rest leaves or can make room. */
  async function claim(source: Source, need: () => number): Promise<boolean> {
    for (;;) {
      const bytes = need();
      if (bytes > source.bytes && isBehindAWaiter(source)) return false;
      if (besides(source) + bytes <= maxTotalBytes) {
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
  let slotWaiters: {
    readonly source: Source;
    readonly begin: () => void;
    readonly giveUp: (reason: Error) => void;
  }[] = [];
  /** A turn to load. Who has one waits for the Gateway and storage alone. */
  async function loadSlot(source: Source): Promise<() => void> {
    if (readsOf(source).length === 0) throw new NobodyWaits();
    if (freeSlots > 0) freeSlots--;
    else
      await untilClosed(
        new Promise<void>((begin, giveUp) =>
          slotWaiters.push({ source, begin, giveUp }),
        ),
      );
    return () => {
      const next = slotWaiters.shift();
      if (next) next.begin();
      else freeSlots++;
    };
  }
  /** Take the loads out of the queue that no call waits for any more. */
  function dropUnwantedLoads(): void {
    slotWaiters = slotWaiters.filter(({ source, giveUp }) => {
      if (readsOf(source).length > 0) return true;
      giveUp(new NobodyWaits());
      return false;
    });
  }

  /**
   * The engine's ports for one load of one source, and why it stopped.
   * `reserved` is the room this load already has.
   */
  function loadPorts(source: Source, generation: number, reserved: number) {
    const logAddress = logScope(source.connector, source.namespace);
    const log = `${logAddress}/`;
    const load = {
      failure: undefined as HostedFailureReason | undefined,
      /** The Gateway did not say what is in some slot of a moved source. */
      unanswered: false,
      /** Kept here, because the engine may wrap what a port throws. */
      stopped: undefined as SourceTooLarge | NoRoom | undefined,
    };
    // Ends what is still downloading when the load ends.
    const over = new AbortController();
    const within = AbortSignal.any([stop.signal, over.signal]);
    let newest: { key: string; bytes: Uint8Array } | undefined;
    const count = (key: string, bytes: number) => {
      source.size += bytes - (source.objects.get(key) ?? 0);
      source.objects.set(key, bytes);
    };
    /** Have room for `need`, or stop the load. */
    const ensure = async (need: () => number) => {
      if (need() > maxBytes) load.stopped ??= new SourceTooLarge(need());
      else if (!(await claim(source, () => Math.max(reserved, need()))))
        load.stopped ??= new NoRoom(need());
      if (load.stopped) throw load.stopped;
    };

    // The equal pieces of a body are one object, asked for at the same time.
    const downloads = new Map<string, Promise<Uint8Array | null>>();
    /** Download one object, as far as the limits of the source and the reader. */
    async function download(key: string): Promise<Uint8Array | null> {
      for (;;) {
        const counted = source.objects.get(key) ?? 0;
        let beyond = 0;
        const took = (bytes: number) => {
          if (over.signal.aborted) return;
          source.arriving -= beyond;
          beyond = Math.max(0, bytes - counted);
          source.arriving += beyond;
        };
        try {
          const bytes = await untilClosed(
            blobs.getBounded(
              key,
              {
                limit: () =>
                  over.signal.aborted
                    ? 0
                    : Math.min(maxBytes, maxTotalBytes - besides(source)) -
                      (source.size + source.arriving - beyond - counted),
                took,
              },
              within,
            ),
          );
          over.signal.throwIfAborted();
          took(0);
          if (bytes) count(key, bytes.length);
          return bytes;
        } catch (error) {
          over.signal.throwIfAborted();
          took(0);
          if (!(error instanceof BlobOverLimitError)) throw error;
          const { bytes } = error;
          // Other sources may leave, and then it is downloaded again.
          await ensure(
            () =>
              source.size +
              source.arriving +
              Math.max(0, bytes - (source.objects.get(key) ?? 0)),
          );
        }
      }
    }

    /** One object of this load: counted, and why it failed remembered. */
    const receive = async (
      key: string,
      request: () => Promise<Uint8Array | null>,
    ) => {
      if (newest?.key === key) return newest.bytes.slice();
      let bytes: Uint8Array | null;
      const shared = downloads.get(key);
      const arriving = shared ?? request();
      downloads.set(key, arriving);
      try {
        bytes = await arriving;
        if (shared && bytes) bytes = bytes.slice();
      } catch (error) {
        if (!load.stopped)
          load.failure ??= stop.signal.aborted
            ? "closed"
            : "storage_unavailable";
        throw error;
      } finally {
        downloads.delete(key);
      }
      if (bytes === null) load.failure ??= "object_missing";
      else await ensure(() => source.size);
      return bytes;
    };
    const get = async (key: string) => {
      if (!key.startsWith(log))
        throw new Error("a load asked for an object of another source");
      return receive(key, () => download(key));
    };

    // Storage names the objects of a moved source by their encrypted bytes, and
    // its log lists them by their clear ones. Both are counted as one.
    const names = new Map<string, string>();
    const custodyKey = ({ cipherSha256 }: CiphertextReference) =>
      names.get(cipherSha256) ?? `${log}${cipherSha256}`;
    async function downloadCustody(
      custody: LifetimeCustodyPort,
      ref: CiphertextReference,
    ): Promise<Uint8Array | null> {
      const counted = source.objects.get(custodyKey(ref)) ?? 0;
      const beyond = Math.max(0, ref.sizeBytes - counted);
      source.arriving += beyond;
      try {
        // The length is known before the request, so nothing too large is sent.
        await ensure(() => source.size + source.arriving);
        const bytes = await untilClosed(custody.get(ref, within));
        over.signal.throwIfAborted();
        if (!bytes) return null;
        count(custodyKey(ref), bytes.length);
        return bytes;
      } finally {
        if (!over.signal.aborted) source.arriving -= beyond;
      }
    }
    const custodyOf = options.moves?.evidence.custody;
    const replication: StreamLogReplicationEvidence | undefined =
      evidence && moves?.isSuccessor(source.id)
        ? {
            ...evidence,
            async readSlot(slot, attemptId, signal) {
              const result = await evidence.readSlot(slot, attemptId, signal);
              if (result.kind === "unknown") load.unanswered = true;
              if (result.kind !== "receipt") return result;
              const at = result.receipt.members.find(
                ({ scope }) => scope === logAddress,
              );
              const ref = ciphertextLogMetadata(result.metadata, logAddress);
              if (at && ref)
                names.set(
                  ref.cipherSha256,
                  `${log}${segmentBlobName(at.dataHash.toLowerCase())}`,
                );
              return result;
            },
            ...(custodyOf && {
              custody: (lifetime) => {
                const custody = custodyOf(lifetime);
                return {
                  get: (ref) =>
                    receive(custodyKey(ref), () =>
                      downloadCustody(custody, ref),
                    ),
                  create: () =>
                    Promise.reject(new Error("a hosted reader writes nothing")),
                };
              },
            }),
          }
        : undefined;
    const ports: LocalReadDeps = {
      ...deps,
      ...(replication && { replication, cutover: { replication } }),
      registry: {
        ...deps.registry,
        // The engine asks for a row that the listing did not have.
        read: async (scope, signal) => {
          const order = ++clock;
          const read = await deps.registry.read(scope, signal);
          if (read.found)
            if (scope === source.id) see(source.id, read, undefined, order);
            else if (`${scope}/` === log && source.control)
              see(source.id, source.control, read, order);
          return read;
        },
      },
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
      end() {
        over.abort();
        source.arriving = 0;
      },
      /**
       * Read the newest segment. It names the log's history, and the size of
       * everything before it.
       */
      async measure(head: Found): Promise<void> {
        const scope = logAddress;
        const key = `${scope}/${segmentBlobName(head.dataHash.toLowerCase())}`;
        let bytes: Uint8Array | null;
        let metadata: unknown;
        if (replication) {
          const slot = await replication.readSlot({
            owner: options.owner,
            scope,
            position: head.version,
            generation,
          });
          const isListed =
            slot.kind === "receipt" &&
            slot.receipt.members.some(
              (member) =>
                member.scope === scope &&
                sameHash(member.dataHash, head.dataHash) &&
                sameHash(member.metadataHash, head.metadataHash),
            );
          if (isListed) metadata = slot.metadata;
          const ref = ciphertextLogMetadata(metadata, scope);
          if (!ref) throw new LogObservationChanged();
          bytes = await replication.custody!(source.id).get(ref, within);
        } else bytes = await get(key);
        if (bytes === null) throw new Error("the newest segment is missing");
        newest = { key, bytes };
        const { segment } = await fetchWireSegment(
          ports,
          scope,
          { connector: source.connector, ns: source.namespace, keyCheck },
          head.dataHash,
          head.version,
          head.metadataHash,
          undefined,
          !replication,
          metadata,
        );
        // The engine reads nothing more of a lifetime that ended.
        if (segment.generation < generation) return;
        // The newest entry of a moved source may not be final: see `load`.
        if (segment.generation === generation && !replication)
          checked(source, source.control!.version, {
            position: head.version,
            base: segment.base,
            refs: segment.refs,
            hash: head.dataHash,
          });
        const listed = new Map([[key, bytes.length]]);
        for (const ref of segment.refs)
          listed.set(`${scope}/${segmentBlobName(ref.dataHash)}`, ref.bytes);
        for (const part of segment.snapshot?.parts ?? []) {
          const name = `${scope}/${snapshotPartBlobName(part.dataHash)}`;
          listed.set(name, part.bytes);
          if (part.custody) names.set(part.custody.cipherSha256, name);
        }
        const isPiece = (name: string) =>
          isBodyPieceBlobName(name) || name.startsWith("0x");
        // A snapshot took the place of what is listed no more.
        for (const [name, size] of source.objects)
          if (!listed.has(name) && !isPiece(name.slice(log.length)))
            if (source.objects.delete(name)) source.size -= size;
        for (const [name, size] of listed)
          if (!source.objects.has(name)) count(name, size);
        await ensure(() => source.size);
      },
    };
  }

  const sameRow = (a: Found, b: Found) =>
    a.version === b.version &&
    a.dataHash.toLowerCase() === b.dataHash.toLowerCase();
  const failed = (reason: HostedFailureReason, retryable = true): Settled => ({
    state: "failed",
    reason,
    retryable,
  });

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
    // A listing can arrive after one that was asked for later. Only one asked
    // for after the newest rows were seen can show a Gateway that went back.
    let again = 0;
    for (;;) {
      const isBehind = behind(source.id, rowsNow());
      if (!isBehind && !overtaken(source.id, basis.listing)) break;
      if (isBehind && basis.listing.order > seen.get(source.id)!.at)
        return failed("rolled_back");
      if (again++ === ATTEMPTS) return failed("changed");
      basis.listing = await list();
    }
    if (
      again > 0 &&
      source.status &&
      source.key === keyOf(rowsNow()) &&
      isNewest(source)
    )
      return source.status;
    const rows = rowsNow();
    const control = found(rows, source.id);
    const head = found(rows, logAddress);
    if (!control)
      return showsStreams(rows) ? failed("no_control") : { state: "absent" };
    if (source.control && !sameRow(source.control, control)) {
      // Another lifetime: nothing of the one this copy is of may stay.
      await dropCopy(source);
    }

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
      const isNews = source.control?.version !== control.version;
      source.control = control;
      // The engine removed the rows with the install of this control row.
      forget(source);
      if (isNews) report(source, position(0));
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
    let isUnanswered = false;
    let endTurn: (() => void) | undefined;
    try {
      for (let cold = !source.held; ; cold = true) {
        if (reserved > source.bytes) {
          endTurn?.();
          endTurn = undefined;
          roomWaiters.add(source);
          try {
            await awaitRoom(source, reserved);
          } finally {
            roomWaiters.delete(source);
            roomChanged();
          }
        }
        // A load that starts over keeps its turn: it is not one that waits.
        endTurn ??= await loadSlot(source);
        source.held = true;
        const { load, ports, measure, end } = loadPorts(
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
          isUnanswered = load.unanswered;
          source.bytes = source.size;
          roomChanged();
          break;
        } catch (cause) {
          end();
          const error = load.stopped ?? cause;
          if (error instanceof NoRoom) {
            await dropCopy(source);
            reserved = Math.max(reserved, error.bytes);
            continue;
          }
          // The copy is of the history that was checked. It stays for when the
          // Gateway shows that one again.
          if (error instanceof AnotherHistory) return failed("rolled_back");
          const restart =
            error instanceof CopySuperseded || error instanceof SourceTooLarge;
          if (restart) await dropCopy(source);
          // The same log may fit, or apply, when nothing was held before it.
          if (restart && !cold) continue;
          if (error instanceof CopySuperseded) return failed("changed");
          if (error instanceof LogObservationChanged && load.unanswered)
            return failed("gateway_unavailable");
          if (load.failure && !(error instanceof SourceTooLarge)) {
            if (load.failure === "unreadable") await dropCopy(source);
            return failed(load.failure, load.failure !== "unreadable");
          }
          throw error;
        } finally {
          end();
        }
      }
    } finally {
      endTurn?.();
    }
    const local = await readLogState(deps, source.id);
    const accepted = moves?.isSuccessor(source.id)
      ? await acceptedEnd(source.id, logAddress, local.position)
      : undefined;
    // The engine returns without an error when the log is of a lifetime this
    // control row does not name yet. In a moved source it stops at an entry
    // that does not stand.
    if (head && (accepted?.logPosition ?? local.position) < head.version)
      return failed(isUnanswered ? "gateway_unavailable" : "changed");
    const last = local.refs.at(-1);
    const hash = last?.position === local.position ? last.dataHash : undefined;
    if (moves?.isSuccessor(source.id)) {
      const end = accepted ?? { logPosition: local.position, logHash: hash };
      // The copy holds an entry that the Gateway lists no more. Read on from
      // the copy, that entry would stay until its withdrawal is final.
      if (
        head &&
        (end.logPosition !== head.version ||
          end.logHash?.toLowerCase() !== head.dataHash.toLowerCase())
      ) {
        await dropCopy(source);
        return failed("changed");
      }
      const [move] = await db.query<{ published: number }>(
        "SELECT published FROM log_cutovers WHERE lifetime=?",
        [source.id],
      );
      // Its first entry was withdrawn, or does not hold the whole source yet.
      if (move?.published !== 1) return failed("changed");
      if (local.position > 0) moves.settle(source.id);
    }
    try {
      // The engine may have read a newer log than was listed. Before its first
      // entry is final, a moved source has no position that must hold.
      if (local.position > 0 || !moves?.isSuccessor(source.id))
        checked(source, control.version, { ...local, hash });
    } catch (error) {
      if (!(error instanceof AnotherHistory)) throw error;
      await dropCopy(source);
      return failed("rolled_back");
    }
    return {
      state: "ready",
      position: {
        ...position(local.position),
        ...(hash && { logHash: hash.toLowerCase() }),
      },
      ...(accepted && { accepted }),
    };
  }

  /** The last accepted entry that follows the final ones without a gap. */
  async function acceptedEnd(id: string, scope: string, after: number) {
    const rows = await db.query<{ position: number; receipt: string }>(
      "SELECT position, receipt FROM log_preview_segments WHERE connection_id=? AND position>? ORDER BY position",
      [id, after],
    );
    let end: { logPosition: number; logHash?: string } | undefined;
    for (const { position, receipt } of rows) {
      if (position !== (end?.logPosition ?? after) + 1) break;
      const { members } = JSON.parse(receipt) as StreamLogAcceptance;
      const own = members.find((member) => member.scope === scope);
      end = { logPosition: position, logHash: own?.dataHash.toLowerCase() };
    }
    return end;
  }

  async function failure(
    source: Source,
    error: unknown,
  ): Promise<Settled | undefined> {
    if (stop.signal.aborted) return failed("closed", false);
    if (error instanceof NobodyWaits) return undefined;
    if (error instanceof HistoryUnavailable)
      return failed("history_unavailable");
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
        prune(source);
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
    const caller = options.requestSignal?.();
    for (;;) {
      if (stop.signal.aborted) throw closedError();
      if (listing.order <= (source.invalidatedAt ?? 0)) throw changedError();
      // The call ended, or has another answer for this source.
      if (caller?.aborted || !read.wanted.has(source))
        return { state: { state: "loading" }, changes: 0 };
      if (source.flight) {
        const joined = source.flight;
        const shared = await joined.done;
        if (joined.key === key && shared && isNewest(source)) return shared;
        continue;
      }
      const known = isNewest(source) ? answer(source) : undefined;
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
        source.key = undefined;
        // A cancelled signer's failure says nothing about the source.
        // Leave no answer for joiners so one restarts under its own grant.
        if (caller?.aborted && status?.state === "failed") {
          source.status = undefined;
          return;
        }
        source.status = status;
        source.order = basis.listing.order;
        if (!status) return;
        // A failure is tried again by the next read. So is a load that went
        // past its listing: its rows are not the ones these were decided on.
        const rows = basis.listing.rows.get(source.id) ?? [];
        const log = found(rows, logScope(source.connector, source.namespace));
        if (
          status.state === "ready"
            ? // An entry becomes final, or its writer is removed, with no
              // change in the listing.
              !status.accepted &&
              status.position.logPosition === (log?.version ?? 0)
            : status.state !== "failed"
        )
          source.key = keyOf(rows);
      });
      if (loaded && isNewest(source)) return loaded;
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

  /** Change what these sources are. No load of them runs, and no copy stays. */
  async function replace(
    ids: readonly string[],
    change: () => Promise<void>,
  ): Promise<void> {
    const find = () =>
      ids.map((id) => {
        const { connector, ns } = parseScope(id)!;
        return sourceFor(connector, ns);
      });
    let own = find();
    while (own.some(({ flight }) => flight)) {
      await Promise.all(own.map(({ flight }) => flight?.done));
      own = find();
    }
    let failure: { readonly error: unknown } | undefined;
    const done = (async () => {
      for (const source of own) {
        source.key = undefined;
        source.status = undefined;
        source.control = undefined;
      }
      await Promise.all(own.map(dropCopy));
      await change();
    })().catch((error: unknown) => {
      failure = { error };
    });
    await Promise.all(own.map((source) => start(source, "", () => done)));
    if (failure) throw failure.error;
  }

  /** Ask which connections of these connectors took over from which. */
  async function followMoves(
    connectors: readonly string[],
    listing: Listing,
  ): Promise<ReadonlyMap<string, Settled>> {
    const failures = new Map<string, Settled>();
    const controls = new Map<string, Map<string, HostedControl>>(
      connectors.map((connector) => [connector, new Map()]),
    );
    for (const [id, rows] of listing.rows) {
      const control = found(rows, id);
      if (control)
        controls.get(parseScope(id)!.connector)?.set(id, {
          version: control.version,
          isDeleted: classifyControl(control, hashes).kind === "deleted",
        });
    }
    const queue = controls.entries();
    const worker = async () => {
      for (const [connector, own] of queue)
        await moves!
          .follow(connector, own)
          .catch((error: unknown) =>
            failures.set(connector, moveFailure(connector, error)),
          );
    };
    await Promise.all(Array.from({ length: 4 }, worker));
    return failures;
  }

  function moveFailure(connector: string, error: unknown): Settled {
    if (stop.signal.aborted) return failed("closed", false);
    options.logger.warn(
      { connector, error: String(error) },
      "hosted reader: could not tell whether a source moved",
    );
    if (error instanceof LogObservationChanged) return failed("changed");
    if (
      error instanceof RegistryUnavailableError ||
      error instanceof RegistryOverloadError
    )
      return failed("gateway_unavailable");
    if (isRefusal(error)) return failed("gateway_refused", false);
    return failedIn(error)
      ? failed("database_failed")
      : failed("invalid_data", false);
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
    connectors: readonly string[] | "all",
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
    let view: View | undefined;
    reads.add(read);
    try {
      for (let attempt = 1; ; attempt++) {
        if (stop.signal.aborted) throw closedError();
        view = undefined;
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
        const unfollowed = moves
          ? await Promise.race([
              followMoves(namesOf(connectors, listing), listing),
              late,
            ])
          : new Map<string, Settled>();
        if (unfollowed === "late") throw unreachable();

        let wanted: readonly Source[];
        try {
          wanted = sourcesOf(connectors, listing, grant.floors ?? []);
        } catch (error) {
          // Admission may have stopped partway through a large grant.
          for (const source of sources.values()) prune(source);
          throw error;
        }
        for (const source of wanted) {
          const known = seen.get(source.id);
          if (known) touch(known);
        }
        const previous = read.wanted;
        read.wanted = new Set(wanted);
        for (const source of previous)
          if (!read.wanted.has(source)) prune(source);
        if (options.loadPosition || options.listPositionSources) {
          try {
            const saved = await Promise.race([
              options.listPositionSources?.() ?? [],
              late,
            ]);
            if (saved === "late") throw changedError();
            for (const source of saved) {
              if (
                connectors === "all"
                  ? isReservedSystemConnector(source.connector)
                  : !connectors.includes(source.connector)
              )
                continue;
              const id = controlScope(source.connector, source.namespace);
              if (!found(listing.rows.get(id) ?? [], id))
                throw refusal([
                  {
                    ...source,
                    state: "failed",
                    reason: "rolled_back",
                    retryable: true,
                  },
                ]);
            }
            const moved = wanted.flatMap(({ id }) => moves?.unread(id) ?? []);
            const earlier = moved.map((id) => {
              const { connector, ns } = parseScope(id)!;
              return sourceFor(connector, ns);
            });
            // Wanted only for as long as their saved positions are read.
            for (const source of earlier) read.wanted.add(source);
            await checkPositions([...earlier, ...wanted], late);
            moves?.markRead(moved);
            for (const source of earlier) {
              read.wanted.delete(source);
              prune(source);
            }
          } catch (error) {
            options.onPositionFailure?.();
            throw error instanceof HostedReadError ? error : unreachable(error);
          }
        }
        read.overBudget.clear();
        const settledBy = async (source: Source): Promise<Answer> => {
          const floors = (grant.floors ?? []).filter(
            (f) => controlScope(f.connector, f.namespace) === source.id,
          );
          const rows = listing.rows.get(source.id) ?? [];
          const isBelow =
            floors.some((floor) => belowFloor(floor, rows)) ||
            (grant.floors ?? []).some(
              (floor) =>
                moves?.keeps(
                  source.id,
                  controlScope(floor.connector, floor.namespace),
                  floor,
                ) === false,
            );
          const refused =
            unfollowed.get(source.connector) ??
            (moves?.lostBefore(source.id)
              ? failed("rolled_back")
              : isBelow
                ? failed("behind_floor")
                : undefined);
          if (refused) {
            read.wanted.delete(source);
            prune(source);
            return { state: refused, changes: 0 };
          }
          const answered = await Promise.race([
            settle(read, source, listing),
            new Promise<Answer>((resolve) =>
              read.overBudget.set(source, () => {
                read.wanted.delete(source);
                dropUnwantedLoads();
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
        const ended = [...sources.values()].filter((s) => !read.wanted.has(s));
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
        // Another call's listing can show that this one's copy is not the newest.
        const outdated = (source: Source, i: number) =>
          moved(source, i) ||
          (settled[i]!.state.state === "ready" && !isNewest(source));
        while (wanted.some(outdated))
          for (const [i, source] of wanted.entries())
            if (outdated(source, i))
              settled[i] = isLate
                ? { state: { state: "loading" }, changes: 0 }
                : await settledBy(source);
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
        view = {
          sources: wanted.map((source, i) => ({
            ...sourceOf(source),
            ...settled[i]!.state,
          })),
        };
        if (options.loadPosition) {
          const rolledBack = view.sources.filter(
            (s) => s.state === "failed" && s.reason === "rolled_back",
          );
          if (rolledBack.length) {
            options.onPositionFailure?.();
            throw refusal(rolledBack);
          }
        }
        const result = await ask(view);
        if (!wanted.some(moved) && isNewestOf(view.sources)) return result;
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
      if (view) grant.onSources?.(view.sources);
      reads.delete(read);
      for (const source of read.wanted) prune(source);
      read.wanted.clear();
      dropUnwantedLoads();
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

  // Rollback evidence lives in seen. A listing alone must never pin a
  // lookup permit or the working state of a failed or absent source.
  function prune(source: Source) {
    if (
      source.flight ||
      source.lookup ||
      source.held ||
      source.stale ||
      source.open.size ||
      sources.get(source.id) !== source
    )
      return;
    for (const read of reads) if (read.wanted.has(source)) return;
    if (options.onPositionForgotten) {
      options.onPositionForgotten(sourceOf(source));
      if (source.positionLoaded) source.positionLoaded = undefined;
    }
    // Keep usable cached answers (including size refusals), and a completed
    // lookup if the host did not have to relinquish its permit.
    if (
      seen.has(source.id) &&
      (source.key !== undefined || source.positionLoaded)
    )
      return;
    sources.delete(source.id);
  }

  function resetPosition(source: Source) {
    if (source.lookup) source.lookup.stale = true;
    source.invalidatedAt = ++clock;
    source.positionLoaded = false;
    const known = seen.get(source.id);
    if (known) releaseHistory(known);
    seen.delete(source.id);
    source.changes++;
    // An in-flight apply may still finish. Purge its rows before reuse.
    const invalidate = () => {
      source.key = undefined;
      source.status = undefined;
      source.control = undefined;
      source.stale = true;
    };
    if (source.flight) void source.flight.done.then(invalidate, invalidate);
    else invalidate();
  }

  function acceptPosition(source: Source, saved: HostedSourcePosition | null) {
    const known = seen.get(source.id);
    const head = known?.head;
    if (saved) {
      if (
        saved.connector !== source.connector ||
        saved.namespace !== source.namespace
      )
        throw new Error("Wrong source position");
      // A higher checkpoint becomes the new floor in remember(). A lower
      // one must agree with the checked tail, up to the snapshot boundary.
      if (
        saved.logHash &&
        known?.control?.version === saved.controlVersion &&
        head &&
        saved.logPosition <= head.position &&
        saved.logPosition > (head.base ?? 0)
      ) {
        const hash = checkedHash(known, saved.logPosition);
        if (!hash) {
          // An evicted reference is unknown, not a mismatch. Force the
          // next load to compare the saved hash against the wire segment.
          listRow(known, saved.logPosition, saved.logHash.toLowerCase());
        } else if (hash !== saved.logHash.toLowerCase()) {
          resetPosition(source);
          throw refusal([{ ...sourceOf(source), ...failed("rolled_back") }]);
        }
      }
      remember(saved);
    }
    source.positionLoaded = true;
    source.reloadThrough = undefined;
    // Requeue a reconciled head even if the warm copy needs no more work.
    if (
      saved &&
      known?.control?.version === saved.controlVersion &&
      known.unlisted === undefined &&
      !known.listed.size &&
      head?.refs &&
      head.hash &&
      head.position > saved.logPosition
    )
      report(source, {
        ...sourceOf(source),
        controlVersion: saved.controlVersion,
        logPosition: head.position,
        logHash: head.hash,
      });
  }

  /** Check all positions before any source can contribute to a partial answer.
   * Start only a small number of lookups, even on a wildcard grant. */
  async function checkPositions(
    wanted: readonly Source[],
    late: Promise<"late">,
  ) {
    const load = options.loadPosition;
    if (!load) return;
    const queue = wanted.values();
    let stopped = false;
    const caller = options.requestSignal?.();
    async function worker() {
      for (const source of queue) {
        while (!source.positionLoaded) {
          if (stopped) return;
          caller?.throwIfAborted();
          if (source.positionLoaded === false && source.flight) {
            await source.flight.done;
            continue;
          }
          // Invalidation makes the result obsolete, but the callback still
          // owns this source until it settles. All joiners then share one retry.
          if (!source.lookup) {
            const lookup: NonNullable<Source["lookup"]> = {
              stale: false,
              done: load!(sourceOf(source))
                .then(
                  (saved) => {
                    if (!lookup.stale) acceptPosition(source, saved);
                  },
                  (error: unknown) => {
                    // A joiner can retry under its own live grant if the
                    // initiating request lost its authority.
                    if (!lookup.stale && !caller?.aborted) throw error;
                  },
                )
                .finally(() => {
                  source.lookup = undefined;
                  prune(source);
                }),
            };
            source.lookup = lookup;
          }
          await source.lookup.done;
        }
      }
    }
    try {
      if (
        (await Promise.race([
          Promise.all(
            Array.from({ length: Math.min(wanted.length, 4) }, worker),
          ),
          late,
        ])) === "late"
      )
        throw changedError();
    } finally {
      stopped = true;
    }
  }

  function namesOf(
    connectors: readonly string[] | "all",
    listing: Listing,
  ): readonly string[] {
    const named =
      connectors === "all"
        ? [...listing.rows.keys(), ...seen.keys()]
            .map((id) => parseScope(id)!.connector)
            // No pattern names this server's own records, such as its access log.
            .filter((connector) => !isReservedSystemConnector(connector))
        : connectors;
    return [...new Set(named)];
  }

  /** The source that serves a connection, or the one it moved to. */
  function currentSource(connector: string, namespace: string): Source {
    const id = controlScope(connector, namespace);
    const current = moves?.current(id) ?? id;
    return sourceFor(connector, parseScope(current)!.ns);
  }

  /** The sources of the connectors, with one entry for a connector not listed. */
  function sourcesOf(
    connectors: readonly string[] | "all",
    listing: Listing,
    floors: readonly HostedSourcePosition[],
  ): readonly Source[] {
    return namesOf(connectors, listing).flatMap((connector) => {
      const own = new Set<Source>();
      for (const [id, rows] of listing.rows) {
        const parsed = parseScope(id)!;
        if (
          parsed.connector === connector &&
          (rows.some(({ scope }) => scope === id) || showsStreams(rows))
        )
          own.add(currentSource(connector, parsed.ns));
      }
      // The Gateway showed these once, so none of them is absent.
      for (const id of seen.keys()) {
        const parsed = parseScope(id)!;
        if (parsed.connector === connector)
          own.add(currentSource(connector, parsed.ns));
      }
      // Nor is one that the caller read.
      for (const floor of floors)
        if (floor.connector === connector)
          own.add(currentSource(connector, floor.namespace));
      return own.size > 0 ? [...own] : [sourceFor(connector, "")];
    });
  }

  function forGrant(grant: HostedGrant): HostedGrantReader {
    const { connectors: given } = grant;
    const named = given === "all" ? undefined : new Set(given);
    // "all" is every source of the owner's, and not this server's own records:
    // only a grant that names those reads them.
    const granted = {
      has: (name: string) =>
        named?.has(name) ?? !isReservedSystemConnector(name),
    };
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
    // The same tables a device reads: a moved source has its own.
    const readMode = moves
      ? async (id: string, stream?: string) =>
          (await connectionUsesReplication(deps, id))
            ? acceptedRecordMode(reader, id, stream)
            : false
      : undefined;
    const revisionOf = moves
      ? (ids: readonly string[]) => localAcceptedRevision(deps, ids)
      : undefined;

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
      return readWith(grant, given, async (view) => {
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
          const { connector, namespace } = currentSource(
            target!.connector,
            target!.namespace,
          );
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
      async sources(named) {
        const connectors = named ?? given;
        const asked = connectors === "all" ? [] : [...new Set(connectors)];
        const statuses = await readWith(
          grant,
          connectors === "all"
            ? connectors
            : asked.filter((name) => granted.has(name)),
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
        const query = createLinkedRecordQuery(
          reader,
          link,
          readMode,
          revisionOf && ((id) => revisionOf([id])),
        );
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
                return openOn([currentSource(connector, namespace)]);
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
        const changes = createGrantHistory(reader, link, readMode, revisionOf);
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
    invalidatePosition({ connector, namespace, controlVersion }, reason) {
      const source = sources.get(controlScope(connector, namespace));
      if (!source) return;
      if (reason === "conflict") resetPosition(source);
      else {
        source.reloadThrough = Math.max(
          source.reloadThrough ?? 0,
          controlVersion ?? seen.get(source.id)?.control?.version ?? 0,
        );
        if (source.lookup) source.lookup.stale = true;
        if (source.positionLoaded) source.positionLoaded = undefined;
      }
    },
    isNewest: isNewestOf,
    isStillHeld,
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
