import type {
  AccountStorageModeValue,
  OwnedAccountStorageMode,
} from "../../api/account-storage-mode.js";
import { failedLoad, type ScopeLoad } from "../scope-load.js";
import type { UploadWorkerDeps } from "../workers/upload.js";
import type { DownloadWorkerDeps } from "../workers/download.js";
import type { SyncStatus, SyncError, SyncBlockedReason } from "../types.js";
import { uploadAll } from "../workers/upload.js";
import { createUploadStateTracker } from "../upload-state.js";
import {
  createMemoryUploadAttemptStore,
  createUploadAttemptLedger,
  type UploadAttemptStore,
} from "../upload-attempts.js";
import { requeueLostDataPoints } from "../workers/lost-data-points.js";
import {
  downloadAll,
  downloadScopes,
  unlessAborted,
} from "../workers/download.js";
import { createFileRoom, type FileLimits } from "../workers/file-room.js";
import {
  deleteScope,
  DeleteCleanupFailedError,
  retryPendingBlobDeletions,
  type DeleteScopeOptions,
  type DeleteScopeResult,
} from "../workers/delete.js";
import { createDownloadRetryMemory } from "../retry-memory.js";
import { createTombstoneResubmitTracker } from "../tombstone-resubmits.js";
import { changePushBackoffMs } from "./change-push.js";
import type {
  ChangeCursor,
  DeltaApplyResult,
  RegistryChangeDelta,
} from "../../stream-sync/ports.js";
import type {
  DeleteDataPort,
  PendingBlobDeletionStore,
  TombstoneFinalityPort,
} from "../../ports/index.js";
import type { LegacyWriteSeal } from "../../storage/legacy-write-seal.js";
import {
  createBackgroundWaitBudget,
  type BackgroundWaitBudget,
} from "../../localdb/save-work-admission.js";

/**
 * A cheap read of "did anything in the owner's registry change?": one request,
 * whatever the number of rows. The marker is opaque and only compared for
 * equality; `null` is an empty registry; `undefined` is "cannot tell" (the
 * gateway sent nothing to compare). A read that throws is a failed probe.
 *
 * The marker is a HINT, not a proof of "nothing changed". It fingerprints one
 * row, so a change that leaves that row alone (two rows stamped in the same
 * millisecond, a lower row changed under an unchanged top row) is invisible to
 * it. A manager therefore uses it only to start a cycle early. It never uses
 * it to skip a cycle. A failed or "cannot tell" probe never starts a cycle by
 * itself (see `requestPull`). What may skip the timer's cycle is the push's
 * position, which the gateway makes exact (see {@link ChangePush}).
 */
export interface ChangeProbe {
  /**
   * One read. `lifecycle` is the manager's: it aborts on a pause and on a stop,
   * and the read must then end at once (reject, abort its request, clear its
   * timers) whether or not the registry honours the signal.
   */
  read(lifecycle: AbortSignal): Promise<string | null | undefined>;
  /**
   * Period of the timed probe in milliseconds. Signals (`requestPull`) probe
   * at once and do not wait for it. See D4-SYNC-TRIGGERS for how the host
   * derives it from the cost of one idle cycle.
   */
  intervalMs: number;
  /**
   * A server push that tells the manager when to pull. A healthy push with a
   * known position replaces timed probes. The timer's cycle also skips when
   * that position is the one the last clean cycle started under.
   */
  push?: ChangePush;
}

/**
 * A server push that says where the registry is. Its position is the gateway's
 * cursor for the owner: it changes whenever anything a client can see changed,
 * and when the gateway's database was replaced. The manager holds a position as
 * the gateway sent it and compares it for equality only. A poke can still be lost, doubled or late, and the marker the probe
 * compares fingerprints one row, so neither decides alone.
 *
 * A poke runs a cycle at once. It does not go through the marker comparison,
 * and it does not wait for the probe: a probe that never answers cannot hold
 * it up. A failed attempt is not a poke.
 *
 * A healthy push with a known position covers registry changes, so timed
 * probes are skipped. The timer's cycle also skips once the position matches
 * the last clean cycle, since that cycle read the registry after the position
 * arrived. If the position moves, or a cycle leaves work owed, the cycle
 * timer runs. If push becomes unhealthy or supplies no position, probes run
 * too.
 *
 * Every answer of the held request carries the current position, even an
 * empty answer at the end of its wait. A moved position also says `changed`,
 * so the next answer recovers a lost wake and `onChange` starts a cycle at
 * once. If only `onPosition` arrives, the next cycle timer handles the move.
 *
 * A clean cycle threw nothing, was not blocked and left no work behind (see
 * `connectionsOwingWork`). A legacy (unswitched) cycle is never clean: its retries
 * run on the clock, and no position announces them. While the push is healthy
 * and the last cycle was clean, an idle device costs one held request per
 * period. That holds only for what the gateway's position covers: the data
 * rows and the server registration the cycle reads.
 */
export interface ChangePush {
  /**
   * Start a subscription; the returned function ends it. `onPosition(p)` is
   * the registry's position as of an answer; it comes before the `onChange` of
   * the same answer. `onChange` means the registry's cursor moved since the
   * last answer, or the first answer after a failure came back: run a cycle.
   * Its `delta`, when the gateway sent one, is what changed after the `since`
   * the request carried. Both are called on a successful answer only; a
   * failed attempt calls nothing. `onHealth(true)`: the channel answered
   * lately, so positions can be trusted; `onHealth(false)`: it failed or went
   * quiet, so do not rely on one. `since()` is read as each held request is
   * sent: the position the manager holds the registry up to once its work in
   * flight ends, if any. A pass that has started or is queued counts: the
   * request asks for what follows the position that pass settles at, so a
   * change that lands during it comes back as a delta.
   */
  subscribe(handlers: {
    onChange(delta: RegistryChangeDelta | undefined): void;
    onHealth(healthy: boolean): void;
    onPosition(position: ChangeCursor): void;
    since(): ChangeCursor | undefined;
  }): () => void;
}

export interface SyncManagerOptions {
  /** Personal Server hosts always supply their owner-bound Account mode. */
  accountStorageMode?: Pick<OwnedAccountStorageMode, "read">;
  localSync?: {
    hasPendingPublication?(budget?: BackgroundWaitBudget): Promise<boolean>;
    cycle(
      scope?: { readonly connections: readonly string[] },
      budget?: BackgroundWaitBudget,
    ): Promise<unknown>;
    /**
     * Apply a change delta without the cycle's registry reads, when it can
     * (`applyRegistryDelta`).
     */
    captureDeltaEpochs?(): Promise<ReadonlyMap<string, number>>;
    applyDelta(
      delta: RegistryChangeDelta,
      epochs?: ReadonlyMap<string, number>,
      budget?: BackgroundWaitBudget,
    ): Promise<DeltaApplyResult>;
  };

  /** Polling interval in milliseconds (default: 60_000 = 1 minute) */
  pollInterval?: number;
  /**
   * Starts a cycle when the registry changed, between the timer's cycles. The
   * timer's cycle is never gated on the marker: a probe that fails or misses a
   * change (see {@link ChangeProbe}) costs at most one poll interval. Only a
   * healthy push whose position has not moved lets the timer skip.
   */
  changeProbe?: ChangeProbe;
  /** Max upload batch size per cycle (default: 50) */
  uploadBatchSize?: number;
  /** Debounce for immediate sync after local ingest (default: 500ms) */
  notifyDebounceMs?: number;
  /**
   * Optional runtime gate. Returning blocked skips upload/download without an
   * error. With `requestedScopesOnly` it is given a signal, which aborts once
   * nobody waits for the answer.
   */
  canSync?: (
    signal?: AbortSignal,
  ) => Promise<SyncCanRunResult> | SyncCanRunResult;
  /**
   * Remote deletion (gateway tombstone + storage blobs). Without it
   * `deleteScope` is local-only and reports `durable: false`.
   */
  deleteData?: DeleteDataPort | null;
  /**
   * Durable host storage for upload-attempt markers. With it, an upload that
   * kills the process is counted across restarts and host rebuilds, and the
   * entry is quarantined after repeated crashes. Without it the markers live
   * in memory and protect nothing across a restart.
   */
  uploadAttemptStore?: UploadAttemptStore;
  /** Durable retry marker for blob deletions that failed after the tombstone. */
  pendingBlobDeletions?: PendingBlobDeletionStore;
  /**
   * Holds each storage blob delete until the tombstone that covers the key is
   * finalized at the gateway (see `DeleteScopeDeps.tombstoneFinality`).
   */
  tombstoneFinality?: TombstoneFinalityPort;
  /** Select download-only operation for runtimes that cannot sign uploads. */
  transferMode?: "upload-download" | "download-only";
  /** Exact owner scopes to hydrate before the first full download cycle. */
  hydrateScopes?: string[];
  /**
   * Download only what `hydrateScopes` names, here and per call, and never the
   * whole account. Each call looks its scopes up again, so there is no timed
   * cycle: one cycle runs at start, and later ones only when asked for.
   */
  requestedScopesOnly?: boolean;
  /** Most time one call may take with `requestedScopesOnly`. Default 20 s. */
  requestedScopesLimitMs?: number;
  /**
   * Limits on the files `requestedScopesOnly` downloads, for a host that holds
   * them in memory. Needs an adapter with `downloadBounded`. Default none.
   */
  requestedFileLimits?: FileLimits;
  /**
   * A host's whole-file publisher hook (default absent). When `write` is
   * true, each upload cycle runs the publisher after the legacy upload. When
   * it is false or absent, nothing changes. No server config key sets it.
   */
  streamSync?: {
    readonly write: boolean;
    readonly publisher: { cycle(): Promise<unknown> };
  } | null;
}

/** Both apply only with `requestedScopesOnly`. */
export interface HydrateScopesOptions {
  /** Download at most this many scopes (see `DownloadScopesOptions.limit`). */
  limit?: number;
  /** The caller's: once aborted, the work ends and stores nothing. */
  signal?: AbortSignal;
  /** How long `canSync` may take, if less than the load itself may. */
  checkWithinMs?: number;
  /**
   * Aborts when the caller has read what it loaded. Until then, or until
   * `signal` aborts, its files make no room for others. See
   * `SyncManagerOptions.requestedFileLimits`.
   */
  heldUntil?: AbortSignal;
}

/**
 * How many loaded names a server without a full copy reports. Anyone with a
 * grant may ask for names that do not exist. The names this server was started
 * with are always kept, above the limit too: the host chose them, and its start
 * probe waits until all of them are reported.
 */
const MAX_HYDRATED_SCOPES = 256;

export type SyncCanRunResult =
  { ok: true } | { ok: false; reason: string; message: string };

export interface SyncManager {
  /** Start the background sync loop */
  start(): void;

  /** Stop the background sync loop gracefully */
  stop(): Promise<void>;

  /** Trigger an immediate sync cycle (skips wait) */
  trigger(): Promise<void>;

  /**
   * A signal that remote state may have changed: a tab or window came back, the
   * network returned, a probe period passed. With a `changeProbe`, one cheap
   * registry read decides: a cycle runs only when the registry moved since the
   * last cycle this method ran. Without one, it requests a cycle. Requests
   * coalesce (one probe in flight, one cycle running, one follow-up for any
   * number of requests during it) and never reset the timer. Does nothing
   * while stopped. Rejects when the cycle it ran rejects.
   */
  requestPull(): Promise<void>;

  /** Get current sync status */
  getStatus(): SyncStatus;

  /**
   * Calls `listener` with the new `getStatus()` value after each change of it:
   * a cycle starting or ending, a pass finishing, an error, a blocked or
   * unblocked state, scopes hydrated, the pending count moving, the manager
   * starting or stopping. A change is found by comparing the whole status with
   * the last one delivered at each of those points, so a point that changed
   * nothing is silent, and a subscriber is never told twice for one value.
   *
   * Listeners run after the state change, one at a time and never nested: a
   * change made while they run (for instance by a `trigger` they call) is
   * delivered after they return, once, and only if the value still differs. A
   * listener that throws is logged and skipped. `getStatus` only reads, so a
   * listener that calls it cannot cause an event. No timer is involved.
   *
   * A subscription belongs to the subscriber, not to a run: it works before
   * `start`, and `stop` leaves it registered (the stop itself is delivered as
   * `running: false`), so a manager that starts again is heard again. With no
   * subscriber the manager reads nothing extra; the first subscriber's value is
   * the baseline and is not delivered. Returns the unsubscribe.
   *
   * Do not call `trigger` on every event. Each cycle changes `lastSync`, so
   * each cycle ends with an event that would start the next one, and nothing
   * here bounds that loop: delivery is never nested and coalesces events, but
   * it does not stop a listener that always triggers. Trigger only on a change
   * the listener acts on, such as the first `lastSync`.
   *
   * Disposal: the manager does not close with its host. Unsubscribe before the
   * storage or the stream database the status reads is closed (in Lite,
   * before `closeStreamSync`), because a stop, or a cycle that is still ending,
   * can deliver one more event after the host has begun to close.
   */
  subscribeStatus(listener: (status: SyncStatus) => void): () => void;

  /**
   * Load the named owner scopes as they are now, without advancing the registry
   * cursor, and say what each one came to. Does not reject for a scope that
   * fails. When the server may not sync, or the account's mode does not allow
   * it, nothing is looked up and every scope is `failed`.
   */
  hydrateScopes(
    scopes: string[],
    options?: HydrateScopesOptions,
  ): Promise<ScopeLoad[]>;

  /**
   * Owner retry: lift the quarantine of uploads that crashed the process, for
   * one scope or all. The next cycle attempts them again.
   */
  retryQuarantinedUploads(scope?: string): Promise<void>;

  /** Signal that new data has been ingested (next cycle picks it up) */
  notifyNewData(): void;

  /**
   * A run or an import committed its rows: the data is complete, and nothing
   * more is coming that a wait could gather. Starts the cycle now; a cycle in
   * flight runs once more after it. `notifyNewData` instead waits out the
   * debounce, for callers that signal one record at a time.
   */
  notifyRecordsCommitted(): void;

  /**
   * The host says no one is looking (a hidden Web tab). The manager holds no
   * request and no timer until `resume`: it aborts the held push request and
   * clears the push's cooldown, the failure retry, the poll, the probe and the
   * ingest-debounce timers, and forgets the push's health and the failure
   * streak. A cycle already running finishes. Work that came in meanwhile (a
   * follow-up it owes, a local ingest) is remembered, not run. Pulls and
   * signals do nothing while paused; `trigger` still runs. Does nothing when
   * stopped or already paused.
   */
  pause(): void;

  /**
   * The host says someone is looking again. Restarts the timers and starts
   * exactly one push subscription, and runs one cycle if work was owed while
   * paused. A signal that follows (`requestPull`) still does its own probe.
   * Does nothing when stopped or not paused.
   */
  resume(): void;

  /**
   * Durable scope deletion: gateway tombstone, then storage blobs, then the
   * local copy (see workers/delete.ts for why that order is the only safe
   * one). Resolves with a per-step result; a gateway failure leaves the
   * local copy in place and is reported as `steps.gateway.status = "failed"`.
   *
   * `within` is the legacy-write seal's `commit`. When given, the delete runs
   * inside it (and a refusal rejects with `LegacyWriteRefusedError` before
   * anything is sent or removed). It is entered AFTER this manager's mutation
   * queue: a sync cycle holds the queue and asks the seal, so the seal must be
   * the innermost lock or a waiting On deadlocks the two.
   */
  deleteScope(
    scope: string,
    within?: LegacyWriteSeal["commit"],
    /**
     * `fence` sends the tombstone only over the head the caller read: a head
     * that moved is refused (a failed gateway step), not tombstoned.
     */
    options?: Pick<DeleteScopeOptions, "fence">,
  ): Promise<DeleteScopeResult>;

  /** Whether the sync manager is currently running */
  readonly running: boolean;
}

const MAX_ERRORS = 10;
const DEFAULT_POLL_INTERVAL_MS = 60_000;

/**
 * The longest delay a host timer holds: it keeps the delay in a signed 32-bit
 * integer of milliseconds, and runs a longer one after 1 ms.
 */
const MAX_TIMER_DELAY_MS = 2 ** 31 - 1;

/**
 * A repeating period the host timer runs as written. The timer counts whole
 * milliseconds and runs a delay below 1 after 1 ms, so a period that is not
 * finite or is below 1 would turn the fallback into a busy loop or never run;
 * it takes the default. A period beyond the timer's limit is the longest
 * period the timer holds: the caller asked for a long wait, not a short one.
 */
function timerPeriod(requested: number | undefined): number {
  if (
    typeof requested !== "number" ||
    Number.isNaN(requested) ||
    requested < 1 ||
    requested === Number.POSITIVE_INFINITY
  ) {
    return DEFAULT_POLL_INTERVAL_MS;
  }
  return Math.min(Math.floor(requested), MAX_TIMER_DELAY_MS);
}

/** What one connection of a cycle's report left owed, and why. */
interface OwedConnection {
  /** `null` when the report does not name the connection. */
  readonly connectionId: string | null;
  readonly why: string;
}

/**
 * The connections a stream-sync cycle's report says it left work on, that
 * nothing in the registry announces. The cycle reports per connection and does
 * not throw: a connection that failed, or a stream whose publish backs off or
 * waits on a condition, is tried again only by a later cycle. A position
 * cannot stand in for that cycle, so the pass is not settled and the timer
 * keeps running, for these connections alone (see `owedScope`). A connection
 * whose log this build cannot read (`status: "update_required"`) owes nothing:
 * a later cycle of this build reads the same format and refuses again, so
 * only an update changes it, and the status shows it until then. A report of
 * another shape says nothing and leaves nothing owed.
 */
function connectionsOwingWork(report: unknown): OwedConnection[] {
  const connections = (report as { connections?: unknown } | null | undefined)
    ?.connections;
  if (!Array.isArray(connections)) return [];
  const owed: OwedConnection[] = [];
  for (const connection of connections as unknown[]) {
    const { connectionId, error, published, status } = (connection ?? {}) as {
      connectionId?: unknown;
      error?: unknown;
      published?: unknown;
      status?: unknown;
    };
    if (status === "update_required") continue;
    const id = typeof connectionId === "string" ? connectionId : null;
    if (error !== null && error !== undefined) {
      owed.push({ connectionId: id, why: `error: ${String(error)}` });
      continue;
    }
    if (!Array.isArray(published)) continue;
    const waiting = (
      published as ({ stream?: unknown; outcome?: unknown } | null)[]
    ).filter(
      (result) =>
        result?.outcome === "backoff" || result?.outcome === "deferred",
    );
    if (waiting.length > 0)
      owed.push({
        connectionId: id,
        why: waiting
          .map((result) => `${String(result?.stream)}: ${result?.outcome}`)
          .join(", "),
      });
  }
  return owed;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function createSyncManager(
  uploadDeps: UploadWorkerDeps,
  downloadDeps: DownloadWorkerDeps,
  options?: SyncManagerOptions,
): SyncManager {
  const requestedScopesOnly = options?.requestedScopesOnly === true;
  const pollInterval = timerPeriod(options?.pollInterval);
  const uploadBatchSize = options?.uploadBatchSize ?? 50;
  const notifyDebounceMs = options?.notifyDebounceMs ?? 500;
  const transferMode = options?.transferMode ?? "upload-download";
  const startupHydrateScopes = [...new Set(options?.hydrateScopes ?? [])];

  let intervalId: ReturnType<typeof setInterval> | null = null;
  let notifyTimerId: ReturnType<typeof setTimeout> | null = null;
  let isRunning = false;
  let lastSync: string | null = null;
  let lastProcessedTimestamp: string | null = null;
  let blocked: SyncBlockedReason | null = null;
  let errors: SyncError[] = [];
  let cycleInFlight: Promise<void> | null = null;
  // The dirty follow-up flag: a request arrived that the running cycle may not
  // have seen. It is owed one more cycle and is dropped only by running one (or
  // by a stop). A pass clears it on entry, so it never re-arms itself.
  let rerunRequested = false;
  // What the running cycle owes beyond `rerunRequested`, for a request that
  // arrived with change deltas. The next pass takes the queued deltas in
  // order; a request without one requires a full pass instead.
  let queuedDeltas: {
    delta: RegistryChangeDelta;
    epochs?: ReadonlyMap<string, number>;
  }[] = [];
  let deltaBarred = false;
  let queuedPollBudget: BackgroundWaitBudget | undefined;
  // The position the cycle in flight will settle at if it ends clean: the
  // position its pass started under. The held request asks from it (see
  // `since` in `startChangePush`), so a change that lands during the pass
  // comes back with a delta. Read only while a cycle is in flight, and set by
  // each cycle before its pass starts.
  let inFlightTarget: ChangeCursor | undefined;
  // Failed cycles in a row, and the pending retry of the follow-up they owe.
  // `retryTimer` set means cooling down: a pushed change only marks the flag.
  let cycleFailures = 0;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;
  // Pulls: one probe-and-cycle in flight; `pullRequested` is its dirty flag.
  let pullInFlight: Promise<void> | null = null;
  let pullInFlightRun = 0;
  let pullSeq = 0;
  let pullRequested = false;
  // True when a person-driven signal (focus, online) joined the pull in flight.
  let pullSignalled = false;
  // One value per start() and per stop(). A pull remembers the value it began
  // under and does nothing once it differs: a probe answering after stop(), or
  // from before a stop and start, can start no cycle and set no baseline.
  let lifecycle = 0;
  // Ends with the lifecycle value it belongs to: a pause or a stop aborts every
  // request and timer the run before it still holds (the probe's read).
  let lifecycleEnd = new AbortController();
  const nextLifecycle = (why: string): void => {
    lifecycle += 1;
    lifecycleEnd.abort(new Error(`sync manager ${why}`));
    lifecycleEnd = new AbortController();
  };
  // Failed probes in a row, and the earliest time the timed probe tries again.
  let probeFailures = 0;
  let nextTimedProbeAt = 0;
  // The change push (`ChangeProbe.push`): whether it can be trusted now, and
  // how to end the subscription of this run.
  let pushHealthy = false;
  let stopPush: (() => void) | null = null;
  let pushGeneration = 0;
  let refreshDeltaQueue = false;
  // Positions (see `ChangePush`). `knownPosition` is the push's latest answer.
  // `syncedPosition` is the position the last cleanly finished pass started
  // under; it is undefined while a pass runs or when the last one did not
  // finish clean.
  let knownPosition: ChangeCursor | undefined;
  let syncedPosition: ChangeCursor | undefined;
  // What the last pass that ran to its end left owed, and the position it
  // started under. Null while a pass runs or when the last one did not end
  // clean. A retry limited to `connections` is sound only while the push still
  // reports that position: see `owedScope`.
  let lastPass: {
    readonly position: ChangeCursor;
    readonly connections: readonly string[];
  } | null = null;
  // The owed work last reported, so the log says it when it changes, not on
  // every pass.
  let owedReported = "";

  // A format this build cannot read needs an update, not repeated polling.
  // This position suppresses that repeat but is never offered as `since`.
  let refusedPosition: ChangeCursor | undefined;
  // The host paused the manager (no one is looking): no request, no timer.
  // `owedWhilePaused` remembers a local ingest that arrived meanwhile.
  let paused = false;
  let owedWhilePaused = false;
  // The registry marker as of the last cycle a pull ran and finished cleanly.
  // Only `pullIfChanged` moves it, and only to a marker read BEFORE its cycle
  // started, so every change up to it was in the registry when that cycle read.
  // A cycle that does not read its own marker first (a pushed change) leaves it
  // alone: the next probe then runs one conservative follow-up.
  let pulledMarker: string | null | undefined;
  let errorSeq = 0;
  // Status subscribers (`subscribeStatus`). `statusSeen` is the serialized
  // value last delivered or taken as the baseline; null while no one listens.
  const statusListeners = new Set<(status: SyncStatus) => void>();
  let statusSeen: string | null = null;
  let statusDelivering = false;
  let probeIntervalId: ReturnType<typeof setInterval> | null = null;
  let needsFullReconcile = true;
  // Once per boot, then only the scopes whose lookup failed, on every cycle until they recover.
  let lostDataPointRetryScopes: string[] | null = null;
  let needsStartupHydration = startupHydrateScopes.length > 0;
  const hydratedScopes = new Set<string>();
  // One retry memory per manager (= per boot session): a blob that 404s is
  // attempted once per session, not once per cycle; transient storage errors
  // back off exponentially instead of re-firing on every cycle.
  // With only requested scopes, people ask again: never give up on an outage.
  const downloadRetryMemory = createDownloadRetryMemory(
    requestedScopesOnly
      ? {
          maxTransientAttempts: Infinity,
          backoffBaseMs: 5_000,
          backoffMaxMs: 60_000,
        }
      : {},
  );
  // Re-submissions of deletes whose tombstone failed (bounded per boot).
  const tombstoneResubmits = createTombstoneResubmitTracker();
  // The pending blob deletions as the last drain left them (see SyncStatus).
  let blobDeletions: SyncStatus["blobDeletions"];
  // Entries too large to upload and failing uploads that back off (per boot).
  const uploadState = uploadDeps.uploadState ?? createUploadStateTracker();
  const dataPointFeed = downloadDeps.dataPointFeed ?? uploadDeps.dataPointFeed;
  const scopeDeletions =
    uploadDeps.scopeDeletions ?? downloadDeps.scopeDeletions;
  const namelessAttempts =
    !uploadDeps.uploadAttempts && !options?.uploadAttemptStore;
  // The upload worker queues guarded cleanup for ciphertext it had to
  // abandon mid-race; it shares the manager's marker store.
  const uploadAttempts =
    uploadDeps.uploadAttempts ??
    createUploadAttemptLedger(
      options?.uploadAttemptStore ?? createMemoryUploadAttemptStore(),
      uploadDeps.serverOwner,
      {
        onDegraded: (message) =>
          pushError({
            fileId: null,
            scope: null,
            message,
            timestamp: new Date().toISOString(),
          }),
      },
    );
  const workerUploadDeps: UploadWorkerDeps = {
    ...uploadDeps,
    uploadState,
    uploadAttempts,
    pendingBlobDeletions:
      uploadDeps.pendingBlobDeletions ?? options?.pendingBlobDeletions,
  };
  const workerDownloadDeps: DownloadWorkerDeps = {
    ...downloadDeps,
    // A mode-aware manager handles On through its cycle above. Its legacy
    // worker is reached only for Off and must not invoke the database hook.
    localSync: options?.accountStorageMode ? undefined : downloadDeps.localSync,
    pendingBlobDeletions:
      downloadDeps.pendingBlobDeletions ?? options?.pendingBlobDeletions,
  };

  // Sync cycles and durable deletes mutate the same local index and the same
  // registry rows. Run them one at a time (FIFO): a delete cannot start while
  // an upload of the same scope is between "blob uploaded" and "row marked
  // synced", and a cycle cannot start until a delete has finished all three
  // steps. A rejected operation never blocks the ones queued behind it.
  let mutationQueue: Promise<unknown> = Promise.resolve();
  function exclusive<T>(operation: () => Promise<T>): Promise<T> {
    const run = mutationQueue.then(operation, operation);
    mutationQueue = run.catch(() => undefined);
    return run;
  }

  // With only requested scopes there is nothing to upload or delete, so loads
  // wait only for another load of the same scope, and each has a deadline.
  const newestSeen = new Map<string, number>();
  const scopeTurns = new Map<string, Promise<unknown>>();
  const fileRoom =
    options?.requestedFileLimits &&
    createFileRoom(options.requestedFileLimits, downloadDeps.storage);
  let stopLoads = new AbortController();
  async function inScopeTurn<T>(
    scope: string,
    signal: AbortSignal,
    work: () => Promise<T>,
  ): Promise<T> {
    const before = scopeTurns.get(scope);
    const turn = (async () => {
      await before;
      signal.throwIfAborted();
      return work();
    })();
    const ended = turn.then(
      () => undefined,
      () => undefined,
    );
    scopeTurns.set(scope, ended);
    void ended.then(() => {
      if (scopeTurns.get(scope) === ended) scopeTurns.delete(scope);
    });
    return unlessAborted(turn, signal);
  }
  const loadDeadline = (caller?: AbortSignal) =>
    AbortSignal.any([
      stopLoads.signal,
      AbortSignal.timeout(options?.requestedScopesLimitMs ?? 20_000),
      ...(caller ? [caller] : []),
    ]);

  function rememberHydrated(scope: string): void {
    if (requestedScopesOnly) {
      hydratedScopes.delete(scope);
      if (hydratedScopes.size >= MAX_HYDRATED_SCOPES)
        for (const name of hydratedScopes)
          if (!startupHydrateScopes.includes(name)) {
            hydratedScopes.delete(name);
            break;
          }
    }
    hydratedScopes.add(scope);
  }

  function hydrateScopesNow(
    scopes: string[],
    signal = requestedScopesOnly ? loadDeadline() : undefined,
    { limit, heldUntil, signal: caller }: HydrateScopesOptions = {},
  ): Promise<ScopeLoad[]> {
    const done =
      heldUntil && caller ? AbortSignal.any([heldUntil, caller]) : heldUntil;
    return downloadScopes(workerDownloadDeps, scopes, {
      retryMemory: downloadRetryMemory,
      limit,
      ...(signal && {
        current: {
          newestSeen,
          inTurn: inScopeTurn,
          signal,
          files: fileRoom?.forCall(signal, done),
        },
      }),
      onLoad(load) {
        if (load.state === "failed") {
          hydratedScopes.delete(load.scope);
          downloadDeps.logger.warn(
            load,
            "A requested scope could not be loaded",
          );
        } else {
          // "Hydrated" means the remote scope was resolved, including an absent
          // data point or tombstone; it does not guarantee local bytes exist.
          rememberHydrated(load.scope);
          downloadDeps.logger.info(
            { scope: load.scope },
            "Hydrated requested scope",
          );
        }
        statusMayHaveChanged();
      },
    });
  }

  /**
   * Clear the block a pass starts with. A connection that needs an update
   * stays reported while the local cycle that can end it runs (and if that
   * cycle throws): only a cycle that reports without it clears it
   * (`runLocalCycle`). Any other block ends here.
   */
  function clearBlockBeforePass(mode: string | undefined): void {
    const localCycleFollows = mode === "switched" && options?.localSync;
    if (blocked?.reason === "update_required" && localCycleFollows) return;
    blocked = null;
  }

  /**
   * One cycle of the local stream database. A connection whose log this
   * build cannot read is reported by the cycle as `update_required`: it is
   * shown as the sync status's `blocked` reason, so every host that reads the
   * status shows it without code of its own. It ends with a cycle that does
   * not report one.
   */
  async function runLocalCycle(
    localSync: NonNullable<SyncManagerOptions["localSync"]>,
    scope?: { readonly connections: readonly string[] },
    budget?: BackgroundWaitBudget,
  ): Promise<unknown> {
    const report = (await localSync.cycle(scope, budget)) as {
      connections?: readonly { connectionId: string; status?: string }[];
    } | null;
    const waiting = (report?.connections ?? []).filter(
      (c) => c.status === "update_required",
    );
    if (waiting.length > 0) {
      blocked = {
        reason: "update_required",
        message:
          "A connection's log is in a format this version cannot read. Update to sync it.",
      };
      uploadDeps.logger.warn(
        { connections: waiting.map((c) => c.connectionId) },
        "Sync blocked: update required",
      );
    } else if (blocked?.reason === "update_required") blocked = null;
    statusMayHaveChanged();
    return report;
  }

  /**
   * The first pass of a cycle that a change delta started: apply the delta
   * instead of the cycle's registry reads (the server row, the owner listing,
   * and each connection's control row). `settle`: the pass ended clean; `owed`: the delta
   * is applied and deletion debt is left, as a full pass that left it would
   * end; `full`: a full pass must run (see `DeltaApplyResult`).
   *
   * Why it is the same as a full pass. The last clean pass started under
   * `heldUpTo`, so this device held the registry as of that position, and a
   * clean pass found its server registered. The gateway numbers changes in
   * commit order with no gap, and the delta lists every row whose latest
   * change is above `delta.since`, read in one snapshot at `delta.cursor`. When
   * `delta.since` is `heldUpTo`, no server change is in it, and every row in
   * it is applied, the device holds what the registry held at `delta.cursor`:
   * what a full pass that started under it would read. The manager settles
   * the pass at `delta.cursor` only when that is also the position the push
   * reported last (`startedUnder`), as for any pass. Only the switched
   * (stream database) pass has this path; a legacy pass reads per scope.
   */
  async function deltaPass(
    delta: RegistryChangeDelta,
    heldUpTo: ChangeCursor | undefined,
    startedUnder: ChangeCursor | undefined,
    epochs: ReadonlyMap<string, number> | undefined,
    budget: BackgroundWaitBudget,
  ): Promise<"settle" | "owed" | "full"> {
    const localSync = options?.localSync;
    if (
      !localSync ||
      delta.reset ||
      delta.since !== heldUpTo ||
      delta.cursor !== startedUnder ||
      blocked !== null ||
      options?.accountStorageMode?.read() !== "switched"
    )
      return "full";
    const started = Date.now();
    let result: DeltaApplyResult;
    try {
      result = await localSync.applyDelta(delta, epochs, budget);
    } catch (error) {
      // Whatever failed is the full pass's to meet and report.
      downloadDeps.logger.warn(
        { error: (error as Error).message },
        "Change delta apply failed; running a full cycle",
      );
      return "full";
    }
    if (result.outcome !== "applied") {
      if (
        result.reason === "a queued delta predates a delete" ||
        result.reason === "a connection the delta cannot finish here" ||
        result.reason === "a delete is pending"
      )
        refreshDeltaQueue = true;
      downloadDeps.logger.debug(
        { reason: result.reason },
        "Change delta needs a full cycle",
      );
      return "full";
    }
    lastSync = new Date().toISOString();
    statusMayHaveChanged();
    const debt = await drainPendingBlobDeletions("switched");
    // One line per wake a delta served: the receive side's hops after the
    // held request answered (its answer carried the delta, so no read sits
    // between them). `blobMs` is the segment GETs; the rest of `applyMs` is
    // the local apply and its commit, after which a read sees the rows.
    downloadDeps.logger.info(
      {
        since: delta.since,
        cursor: delta.cursor,
        rows: delta.rows.length,
        connections: result.connections,
        blobGets: result.blobGets,
        blobMs: result.blobMs,
        applyMs: result.applyMs,
        totalMs: Date.now() - started,
      },
      "Change delta applied",
    );
    return debt.owed ? "owed" : "settle";
  }

  /**
   * Say what a pass left owed, once per change: a pass that leaves the same
   * work every minute would otherwise log it every minute, and a pass that
   * clears it says so.
   */
  function reportOwed(owed: OwedConnection[], debtOwed: boolean): void {
    const signature = JSON.stringify([
      owed.map((entry) => [entry.connectionId, entry.why]),
      debtOwed,
    ]);
    if (signature === owedReported) return;
    const hadOwed = owedReported !== "";
    owedReported = owed.length === 0 && !debtOwed ? "" : signature;
    if (owedReported === "") {
      if (hadOwed) uploadDeps.logger.info("Sync pass owes nothing");
      return;
    }
    uploadDeps.logger.info(
      {
        connections: owed.map((entry) => ({
          connectionId: entry.connectionId,
          why: entry.why,
        })),
        blobDeletionDebt: debtOwed,
      },
      "Sync pass left work owed",
    );
  }

  async function runCycle(
    delta?: RegistryChangeDelta,
    retry?: {
      readonly connections: readonly string[];
      readonly position: ChangeCursor;
    },
    deltaEpochs?: ReadonlyMap<string, number>,
    pollBudget?: BackgroundWaitBudget,
  ): Promise<void> {
    if (
      pollBudget &&
      (!queuedPollBudget || pollBudget.waitedMs > queuedPollBudget.waitedMs)
    )
      queuedPollBudget = pollBudget;

    // Prevent concurrent cycles
    if (cycleInFlight) {
      // The follow-up is owed. Its delta, if the request had one, waits for
      // it: the request asked from the position the pass in flight settles at
      // (`inFlightTarget`), which is what the follow-up holds when that pass
      // ends clean. When it does not, `deltaPass` sees another position and the
      // follow-up is a full pass, as it is for a request without a delta.
      rerunRequested = true;
      if (delta === undefined) {
        deltaBarred = true;
        queuedDeltas = [];
      } else if (!deltaBarred)
        queuedDeltas.push({ delta, epochs: deltaEpochs });
      return cycleInFlight;
    }

    // Capture before scheduling so a poll arriving while this pass is queued
    // contributes its budget to the follow-up, never to the pass ahead of it.
    const initialBudget = queuedPollBudget;
    queuedPollBudget = undefined;
    // One cycle's passes: repeats while a request arrived during a pass.
    const passes = async () => {
      let first = true;
      do {
        // Reaching another pass means the previous one succeeded: the failure
        // streak ends at that boundary, not when the whole cycle returns, or a
        // failure in a pass that follows a success would back off as a repeat.
        if (!first) cycleFailures = 0;
        const passDeltas = first
          ? delta
            ? [{ delta, epochs: deltaEpochs }]
            : []
          : queuedDeltas;
        const budget =
          (first ? initialBudget : queuedPollBudget) ??
          createBackgroundWaitBudget();
        if (!first) queuedPollBudget = undefined;
        first = false;
        rerunRequested = false;
        queuedDeltas = [];
        deltaBarred = false;
        // Sample before anything is read: every change up to this position is
        // in the registry when the pass reads. Nothing is settled until it
        // ends clean.
        const run = lifecycle;
        const startedUnder = knownPosition;
        const errorsBefore = errorSeq;
        const heldUpTo = syncedPosition;
        inFlightTarget = startedUnder;
        syncedPosition = undefined;
        lastPass = null;
        // A retry is limited to what was owed only if nothing in the registry
        // moved between the decision and this pass; a follow-up pass (a request
        // arrived) reads everything.
        const scope =
          retry && startedUnder === retry.position
            ? { connections: retry.connections }
            : undefined;
        retry = undefined;
        refusedPosition = undefined;
        const settle = () => {
          // The update-required block is a diagnostic of a refusal no retry
          // changes (`connectionsOwingWork`); any other block means no cycle ran.
          if (
            run !== lifecycle ||
            (blocked !== null && blocked.reason !== "update_required") ||
            errorSeq !== errorsBefore
          )
            return;
          if (blocked?.reason === "update_required")
            refusedPosition = startedUnder;
          else syncedPosition = startedUnder;
        };
        let byDelta: "settle" | "owed" | "full" =
          passDeltas.length === 0 ? "full" : "settle";
        let held = heldUpTo;
        for (let i = 0; i < passDeltas.length && byDelta !== "full"; i++) {
          const { delta: d, epochs } = passDeltas[i]!;
          const target = i === passDeltas.length - 1 ? startedUnder : d.cursor;
          const result = await deltaPass(d, held, target, epochs, budget);
          if (result === "full") byDelta = "full";
          else if (result === "owed") byDelta = "owed";
          held = d.cursor;
        }
        if (byDelta !== "full") {
          if (byDelta === "settle") settle();
          continue;
        }
        const canRun = await ((requestedScopesOnly
          ? options?.canSync?.(stopLoads.signal)
          : options?.canSync?.()) ?? { ok: true });
        if (!canRun.ok) {
          blocked = { reason: canRun.reason, message: canRun.message };
          uploadDeps.logger.warn(blocked, "Sync cycle blocked");
          continue;
        }
        // canSync can yield while Account changes. Sample only after it returns.
        const mode = options?.accountStorageMode?.read();
        clearBlockBeforePass(mode);
        statusMayHaveChanged();
        if (options?.accountStorageMode && mode !== undefined) {
          if (mode !== "unswitched") {
            if (mode === "switched" && options.localSync) {
              // Nothing owed on a connection and a scope with none: no cycle.
              const report =
                scope && scope.connections.length === 0
                  ? { connections: [] }
                  : await runLocalCycle(options.localSync, scope, budget);
              lastSync = new Date().toISOString();
              statusMayHaveChanged();
              // Deletion debt is owed work like a backed-off publish: a blob
              // waits on a tombstone's finality, a version-row change no
              // position announces. Nothing is settled while any is left.
              const debt = await drainPendingBlobDeletions("switched");
              if (run !== lifecycle) continue;
              const owed = connectionsOwingWork(report);
              reportOwed(owed, debt.owed);
              if (owed.length === 0 && !debt.owed) {
                settle();
                if (refreshDeltaQueue) {
                  refreshDeltaQueue = false;
                  stopChangePush();
                  startChangePush();
                }
              }
              // Only a pass that named every owed connection can be retried
              // for those alone; any other outcome retries in full.
              if (
                startedUnder !== undefined &&
                errorSeq === errorsBefore &&
                owed.every((entry) => entry.connectionId !== null)
              )
                lastPass = {
                  position: startedUnder,
                  connections: owed.map((entry) => entry.connectionId!),
                };
            } else {
              blocked = {
                reason:
                  mode === "unknown"
                    ? "account_mode_unknown"
                    : "stream_sync_unavailable",
                message: "Waiting for the account or its stream database",
              };
            }
            continue;
          }
        }

        if (needsStartupHydration) {
          try {
            const loads = await hydrateScopesNow(startupHydrateScopes);
            needsStartupHydration = loads.some(
              (load) => load.state === "failed",
            );
          } catch (err) {
            downloadDeps.logger.warn(
              { error: errorMessage(err) },
              "Scope hydration failed; continuing with full sync",
            );
          }
        }

        if (requestedScopesOnly) {
          lastSync = new Date().toISOString();
          statusMayHaveChanged();
          continue;
        }

        // Finish blob deletions whose tombstone landed but whose storage
        // DELETE did not. Cheap when nothing is pending; never blocks sync.
        if (transferMode === "upload-download") {
          if (
            // null: no full pass has completed yet (first cycle, or it threw).
            lostDataPointRetryScopes === null ||
            lostDataPointRetryScopes.length > 0
          ) {
            // A registration the gateway accepted and later dropped (failed
            // settle) still reads as synced locally. Full pass once per boot;
            // later cycles retry only scopes whose lookup failed.
            try {
              const { failed } = await requeueLostDataPoints(
                uploadDeps,
                lostDataPointRetryScopes ?? undefined,
              );
              lostDataPointRetryScopes = failed;
            } catch (err) {
              uploadDeps.logger.warn(
                { error: (err as Error).message },
                "Lost data point check failed; continuing with sync",
              );
            }
          }
          await runUploadCycle();
          statusMayHaveChanged(); // uploads moved, the pending count with them
        }

        try {
          // Download new remote files
          const fullReconcile = needsFullReconcile;
          const downloadResults = await downloadAll(workerDownloadDeps, {
            fullReconcile,
            retryMemory: downloadRetryMemory,
          });
          needsFullReconcile = false;
          downloadDeps.logger.debug(
            { downloaded: downloadResults.length, fullReconcile },
            "Download cycle complete",
          );
        } catch (err) {
          const syncError: SyncError = {
            fileId: null,
            scope: null,
            message: `Download cycle failed: ${errorMessage(err)}`,
            timestamp: new Date().toISOString(),
          };
          pushError(syncError);
          downloadDeps.logger.error(
            { error: errorMessage(err) },
            "Download cycle failed",
          );
        }

        // Update cached cursor value
        try {
          lastProcessedTimestamp = await downloadDeps.cursor.read();
        } catch {
          // Non-critical: status will show stale value
        }

        lastSync = new Date().toISOString();
        statusMayHaveChanged(); // the cursor and lastSync, at the pass boundary
        // No `settle()`: this pass retries on the clock (a deletion waiting on
        // chain finality, a download in backoff, an upload cap) and no
        // registry position announces that, so the timer keeps running.
      } while (rerunRequested && isRunning && !paused);
      // A request after the last dirty check must start a new cycle: there
      // is no pass left to pick it up, even while this promise is settling.
      cycleFailures = 0;
      cycleInFlight = null;
    };

    // Set before the pass starts, not by it: the next held request can be sent
    // before the pass runs, and it must ask from where the pass will settle.
    inFlightTarget = knownPosition;
    // A failed cycle ends its exclusive operation at once: callers get its
    // error and queued mutations run. A follow-up it still owes (the dirty
    // flag) waits out a cooldown first: see `scheduleRetry`.
    const cycle = exclusive(passes);
    cycleInFlight = cycle;
    statusMayHaveChanged(); // syncing: true

    try {
      await cycle;
    } catch (error) {
      cycleFailed();
      throw error;
    } finally {
      // The successful cycle may already have handed off to a new one.
      if (cycleInFlight === cycle) cycleInFlight = null;
      statusMayHaveChanged(); // syncing: false, and whatever the cycle moved
    }
  }

  /**
   * A cycle failed. If a request arrived while it ran, one follow-up is owed:
   * run it after a cooldown from the push's back-off schedule (1 s doubling to
   * 30 s over consecutive failures), never at once. Pushes cannot shorten or
   * restart the cooldown: while it runs they only mark the dirty flag, and the
   * one timer runs the follow-up. Without a request nothing retries; the timed
   * cycle is the fallback.
   */
  function cycleFailed(): void {
    const failures = cycleFailures;
    cycleFailures += 1;
    if (!rerunRequested || !isRunning || paused || retryTimer !== null) return;
    retryTimer = setTimeout(() => {
      retryTimer = null;
      if (!isRunning || paused || !rerunRequested) return;
      runCycle().catch(() => {
        // Errors already captured in ring buffer
      });
    }, changePushBackoffMs(failures));
  }

  function clearRetryTimer(): void {
    if (retryTimer !== null) clearTimeout(retryTimer);
    retryTimer = null;
  }

  function deleteScopeDeps() {
    return {
      storage: uploadDeps.storage,
      serverOwner: uploadDeps.serverOwner,
      deleteData: options?.deleteData,
      pendingBlobDeletions: options?.pendingBlobDeletions,
      tombstoneFinality: options?.tombstoneFinality,
      scopeDeletions,
      dataPointFeed,
      logger: uploadDeps.logger,
    };
  }

  /**
   * Durable additions delete their ledger scope through `manager.deleteScope`,
   * which queues behind the running mutation. Inside a cycle that must not be
   * awaited, so it is started and left to run after the cycle.
   */
  function deleteAdditionsAfter(scope: string): void {
    const additions = uploadDeps.additions;
    if (!additions) return;
    // Start only once the running cycle has left the mutation queue: the
    // PS-Lite additions session holds its Web Lock across the ledger delete,
    // and this cycle's uploads need that lock too.
    void mutationQueue
      .then(() => additions.deleteScope(scope))
      .catch((err: unknown) => {
        uploadDeps.logger.warn(
          { scope, error: (err as Error).message },
          "Could not delete the additions ledger of a re-deleted scope",
        );
      });
  }

  /**
   * Finish the storage deletes whose covering tombstone has become final.
   * Both modes call it inside the exclusive pass.
   *
   * `legacy` may re-send a rolled-back tombstone through `deleteScope`, which
   * writes to legacy storage and is sealed once the account has switched.
   * `switched` never does: it only waits for finality and then deletes the
   * blob, and parks a rolled-back scope as a visible failure until the user
   * deletes it again. Either way, a manager that knows the account mode fails
   * closed without a finality port: the worker's permissive no-port release
   * would free a slot a rolled-back tombstone can still hand to another
   * writer, and the mode can change while the drain awaits.
   *
   * Returns whether work is owed that a later pass can do: markers waiting on
   * finality, a failed key, or a retry that threw. Parked and unavailable
   * markers stay queued and show in the status, but are not runnable work.
   */
  async function drainPendingBlobDeletions(
    mode: "legacy" | "switched",
  ): Promise<{ owed: boolean }> {
    try {
      const result = await retryPendingBlobDeletions({
        deleteData: options?.deleteData,
        pendingBlobDeletions: options?.pendingBlobDeletions,
        tombstoneFinality: options?.tombstoneFinality,
        dataPointFeed,
        serverOwner: uploadDeps.serverOwner,
        storage: uploadDeps.storage,
        logger: uploadDeps.logger,
        // The account can switch at any await below, and the legacy write seal
        // does not guard a blob delete. Only a manager that has no account
        // mode at all is fixed to legacy, so only it may release without
        // finality.
        requireFinality: options?.accountStorageMode !== undefined,
        ...(options?.tombstoneFinality && options.deleteData
          ? {
              tombstoneResubmits,
              ...(mode === "legacy"
                ? {
                    // Already inside the mutation queue: call the worker directly.
                    async resubmitDeletion(
                      scope: string,
                      deleteOptions: DeleteScopeOptions,
                    ) {
                      const result = await deleteScope(
                        deleteScopeDeps(),
                        scope,
                        deleteOptions,
                      );
                      if (result.durable) deleteAdditionsAfter(scope);
                      return result;
                    },
                  }
                : {}),
              onDeletionAbandoned(state) {
                pushError({
                  fileId: null,
                  scope: state.scope,
                  message:
                    state.reason === "attempts-exhausted"
                      ? `Deletion of ${state.scope} did not complete: the gateway tombstone failed ${state.attempts + 1} times and the data is live again. Delete it again to retry.`
                      : `Deletion of ${state.scope} did not complete: the gateway tombstone failed and the data is live again. Delete it again to retry.`,
                  timestamp: new Date().toISOString(),
                });
              },
            }
          : {}),
      });
      blobDeletions =
        result.remaining > 0
          ? {
              remaining: result.remaining,
              waiting: result.waiting,
              unavailable: result.unavailable,
            }
          : undefined;
      statusMayHaveChanged();
      return { owed: result.waiting > 0 || result.failed.length > 0 };
    } catch (err) {
      uploadDeps.logger.warn(
        { error: (err as Error).message },
        "Pending blob deletion retry failed",
      );
      return { owed: true };
    }
  }

  async function runUploadCycle(): Promise<void> {
    await drainPendingBlobDeletions("legacy");

    try {
      const uploadResults = await uploadAll(workerUploadDeps, {
        batchSize: uploadBatchSize,
        onError(entry, error) {
          // One notification for the whole upload cycle, from the caller.
          pushError(
            {
              fileId: entry.fileId,
              scope: entry.scope,
              message: `Upload failed for ${entry.path}: ${error.message}`,
              timestamp: new Date().toISOString(),
            },
            false,
          );
        },
      });
      uploadDeps.logger.debug(
        { uploaded: uploadResults.length },
        "Upload cycle complete",
      );
    } catch (err) {
      const syncError: SyncError = {
        fileId: null,
        scope: null,
        message: `Upload cycle failed: ${(err as Error).message}`,
        timestamp: new Date().toISOString(),
      };
      pushError(syncError);
      uploadDeps.logger.error(
        { error: (err as Error).message },
        "Upload cycle failed",
      );
    }

    if (options?.streamSync?.write) {
      try {
        await options.streamSync.publisher.cycle();
      } catch (err) {
        pushError({
          fileId: null,
          scope: null,
          message: `Stream sync publish failed: ${(err as Error).message}`,
          timestamp: new Date().toISOString(),
        });
        uploadDeps.logger.warn(
          { error: (err as Error).message },
          "Stream sync publish failed",
        );
      }
    }
  }

  /**
   * After a failed probe the timed probe waits probe period x 2^failures, capped
   * at the poll interval, so an offline device probes about once a minute and
   * the timer's own cycle stays the fallback. Both numbers are the host's.
   */
  function noteProbeFailure(probe: ChangeProbe): void {
    probeFailures += 1;
    const wait = Math.min(
      probe.intervalMs * 2 ** probeFailures,
      Math.max(pollInterval, probe.intervalMs),
    );
    nextTimedProbeAt = Date.now() + wait;
  }

  async function pullIfChanged(
    probe: ChangeProbe,
    run: number,
    fromSignal: boolean,
    ended: AbortSignal,
  ): Promise<void> {
    let marker: string | null | undefined;
    try {
      marker = await probe.read(ended);
    } catch (err) {
      if (run === lifecycle) noteProbeFailure(probe);
      uploadDeps.logger.debug(
        { error: (err as Error).message },
        "Registry change probe failed; the timer cycle is the fallback",
      );
      return;
    }
    // stop() does not wait for a probe; an answer from an earlier run is void.
    if (run !== lifecycle || !isRunning) return;
    probeFailures = 0;
    nextTimedProbeAt = 0;
    if (marker === undefined && !fromSignal) return; // cannot tell: the timer decides
    if (marker !== undefined && marker === pulledMarker) return;
    const errorsBefore = errorSeq;
    // A cycle already running may have read the registry before the change:
    // `runCycle` makes a joiner wait for a follow-up that starts after this call.
    await runCycle();
    if (
      run === lifecycle &&
      marker !== undefined &&
      blocked === null &&
      errorSeq === errorsBefore
    ) {
      pulledMarker = marker;
    }
  }

  function pull(fromSignal: boolean): Promise<void> {
    if (!isRunning || paused) return Promise.resolve();
    // No probe: a pull is a cycle request, and `runCycle` coalesces those.
    const probe = options?.changeProbe;
    if (!probe) return runCycle();
    const run = lifecycle;
    const ended = lifecycleEnd.signal;
    if (pullInFlight && pullInFlightRun === run) {
      pullRequested = true;
      pullSignalled ||= fromSignal;
      return pullInFlight;
    }
    pullSignalled = fromSignal;
    const seq = ++pullSeq;
    const current = (async () => {
      try {
        do {
          pullRequested = false;
          const signalled = pullSignalled;
          pullSignalled = false;
          await pullIfChanged(probe, run, signalled, ended);
          // A tick that joined a read that then failed waits out the back-off;
          // only a signal (focus, online) is read again at once.
        } while (
          pullRequested &&
          isRunning &&
          run === lifecycle &&
          (pullSignalled || Date.now() >= nextTimedProbeAt)
        );
      } finally {
        // Only the newest pull clears the slot; an older run's may end later.
        if (pullSeq === seq) pullInFlight = null;
      }
    })();
    pullInFlight = current;
    pullInFlightRun = run;
    return current;
  }

  function requestPull(): Promise<void> {
    return pull(true);
  }

  function scheduleNotifiedCycle(delayMs: number = notifyDebounceMs): void {
    if (!isRunning) return;
    if (paused) {
      owedWhilePaused = true;
      return;
    }
    const start = () => {
      notifyTimerId = null;
      if (!isRunning) return;
      runCycle().catch(() => {
        // Errors already captured in ring buffer
      });
    };
    if (delayMs === 0) {
      // The cycle starts now and takes whatever a pending timer was waiting for.
      if (notifyTimerId !== null) clearTimeout(notifyTimerId);
      start();
      return;
    }
    if (notifyTimerId !== null) return;
    notifyTimerId = setTimeout(start, delayMs);
  }

  /**
   * Record an error for the status. `notify: false` leaves the notification to
   * the caller, which owes one at the end of its batch: the upload worker
   * reports one error per failed file, and a status read per file would cost
   * a count each.
   */
  function pushError(error: SyncError, notify = true): void {
    errorSeq += 1;
    errors.push(error);
    if (errors.length > MAX_ERRORS) {
      errors = errors.slice(-MAX_ERRORS);
    }
    if (notify) statusMayHaveChanged();
  }

  /**
   * Log a failure of delivery. Anything can be thrown (`null`, a string), and
   * the logger can throw too; neither may leave delivery, or a caller such as
   * `start` would stop before its first cycle.
   */
  function reportQuietly(message: string, thrown: unknown): void {
    try {
      uploadDeps.logger.warn(
        { error: thrown instanceof Error ? thrown.message : String(thrown) },
        message,
      );
    } catch {
      // A failing logger has no one left to tell.
    }
  }

  /**
   * Called at every point where a field of `getStatus()` can change. Reads the
   * status only when someone listens, and tells them only if it differs from
   * what they last had. Not reentrant: a change a listener causes is picked up
   * by the loop below after the listeners return.
   */
  function statusMayHaveChanged(): void {
    if (statusListeners.size === 0) {
      statusSeen = null; // unknown from here: the next subscriber re-baselines
      return;
    }
    if (statusDelivering) return;
    statusDelivering = true;
    try {
      for (;;) {
        let status: SyncStatus;
        let seen: string;
        try {
          status = manager.getStatus();
          seen = JSON.stringify(status);
        } catch (error) {
          reportQuietly("sync status could not be read for subscribers", error);
          return;
        }
        if (seen === statusSeen) return;
        const first = statusSeen === null;
        statusSeen = seen;
        if (first) return; // the baseline, not a change
        for (const listener of [...statusListeners]) {
          try {
            listener(status);
          } catch (error) {
            reportQuietly("a sync status listener threw", error);
          }
        }
      }
    } finally {
      statusDelivering = false;
    }
  }

  /**
   * True when a full timer cycle would only repeat what the last
   * clean cycle read: the push answers (healthy), nothing runs now, and its
   * position is the one that cycle started under. Each answer of the held
   * request carries the current position, so a change whose wake was lost
   * shows as a position that differs, at the next answer.
   */
  function pushCovers(): boolean {
    return (
      options?.changeProbe?.push !== undefined &&
      pushHealthy &&
      cycleInFlight === null &&
      knownPosition !== undefined &&
      (knownPosition === syncedPosition || knownPosition === refusedPosition)
    );
  }

  /**
   * True when the push alone announces every registry change: it is healthy and
   * its answers carry a position. The gateway wakes the held request on every
   * write, so a marker read finds nothing the held request does not announce
   * sooner. This holds whether or not the last pass settled: owed work (a
   * deferred publish, a deletion waiting on finality) is retried by the timer
   * cycle, and no marker read speeds that up. Without a position (a gateway
   * that sends none) the push cannot vouch and the probe keeps running.
   */
  function pushAnnouncesChanges(): boolean {
    return (
      options?.changeProbe?.push !== undefined &&
      pushHealthy &&
      knownPosition !== undefined
    );
  }

  /**
   * What the timer retries when the push does not cover a full cycle. The
   * push announces every registry change (`pushAnnouncesChanges`), and the last
   * pass that ran to its end read the registry at the position the push still
   * reports, so nothing but the work that pass left owed can have changed: the
   * retry reads those connections alone. Any other state (no push, a moved
   * position, a pass that did not end, a block, a connection the report did not
   * name) retries in full, as before.
   */
  function owedScope():
    | {
        readonly connections: readonly string[];
        readonly position: ChangeCursor;
      }
    | undefined {
    if (
      !pushAnnouncesChanges() ||
      cycleInFlight !== null ||
      blocked !== null ||
      lastPass === null ||
      lastPass.position !== knownPosition
    )
      return undefined;
    return lastPass;
  }

  function startInterval(): void {
    if (intervalId !== null || requestedScopesOnly) return;
    intervalId = setInterval(() => {
      const run = lifecycle;
      void (async () => {
        const budget = createBackgroundWaitBudget();
        let pending = false;
        try {
          pending = await (options?.localSync?.hasPendingPublication?.(
            budget,
          ) ?? false);
        } catch {
          // A failed local read cannot prove the cycle is safe to skip.
          pending = true;
        }
        if (run !== lifecycle || !isRunning || paused) return;
        if (!pending && pushCovers()) return;
        await runCycle(
          undefined,
          pending ? undefined : owedScope(),
          undefined,
          budget,
        );
      })().catch(() => {
        // Errors already captured in ring buffer
      });
    }, pollInterval);
  }

  function clearIntervalTimer(): void {
    if (intervalId !== null) {
      clearInterval(intervalId);
      intervalId = null;
    }
  }

  function startProbeInterval(): void {
    const probe = options?.changeProbe;
    if (!probe || probeIntervalId !== null) return;
    probeIntervalId = setInterval(() => {
      if (Date.now() < nextTimedProbeAt) return; // backing off after failures
      // The held request announces every change: a marker read adds requests
      // and no news (see `pushAnnouncesChanges`).
      if (pushAnnouncesChanges()) return;
      pull(false).catch(() => {
        // Errors already captured in ring buffer
      });
    }, probe.intervalMs);
  }

  function startChangePush(): void {
    const push = options?.changeProbe?.push;
    if (!push || stopPush !== null) return;
    const run = lifecycle;
    const generation = ++pushGeneration;
    const subscribe = (epochs?: ReadonlyMap<string, number>) => {
      // A cycle the push asks for. It does not wait for the optional probe or
      // join a timed probe read in flight, so a probe that never answers cannot
      // hold it up; `runCycle` still runs one cycle at a time. It reads no marker
      // and publishes none: see `pulledMarker`.
      const cycleNow = (delta?: RegistryChangeDelta) => {
        if (retryTimer !== null) {
          // Cooling down after a failed cycle: the request is owed, and the
          // retry timer runs it. A push neither skips nor restarts the wait.
          rerunRequested = true;
          return;
        }
        runCycle(delta, undefined, epochs).catch(() => {
          // Errors already captured in ring buffer
        });
      };
      stopPush = push.subscribe({
        onChange(delta) {
          if (run !== lifecycle || generation !== pushGeneration || !isRunning)
            return;
          // A reset always owes a listing: the gateway sends one when it cannot
          // say what changed, a replaced database included. A delta that reaches
          // the position the last clean pass started under is already held.
          // Positions have no order here, so only that equal one is skipped.
          if (delta && !delta.reset && delta.cursor === syncedPosition) return;
          cycleNow(delta);
        },
        // The position this device holds the registry up to once its work in
        // flight ends: the target of the pass running, or of the follow-up a
        // request queued (it starts under the latest position the push gave).
        // Between cycles that is the last clean pass's. A pass that does not
        // end clean leaves no position (`syncedPosition` is cleared when a pass
        // starts), so after it the request asks from none.
        since: () =>
          options?.accountStorageMode?.read() !== "switched"
            ? undefined
            : cycleInFlight === null
              ? syncedPosition
              : rerunRequested
                ? knownPosition
                : inFlightTarget,
        onHealth(healthy) {
          if (run !== lifecycle || generation !== pushGeneration) return;
          const wasHealthy = pushHealthy;
          pushHealthy = healthy;
          // While the push was silent its position could not vouch for the
          // registry, and a change committed in that time is not in any
          // position. Read once now rather than wait for the timer, which may
          // have skipped its last tick on the strength of that position.
          if (wasHealthy && !healthy && isRunning) cycleNow();
        },
        // The push answers one request at a time, so the latest answer is the
        // newest the gateway gave; there is no order to check, and none to
        // check it with.
        onPosition(position) {
          if (run !== lifecycle || generation !== pushGeneration || !isRunning)
            return;
          knownPosition = position;
        },
      });
    };
    const capture = options?.localSync?.captureDeltaEpochs;
    if (!capture) {
      subscribe();
      return;
    }
    let cancelled = false;
    stopPush = () => {
      cancelled = true;
    };
    void capture().then(
      (epochs) => {
        if (!cancelled && run === lifecycle && generation === pushGeneration)
          subscribe(epochs);
      },
      () => {
        if (!cancelled && run === lifecycle && generation === pushGeneration)
          subscribe();
      },
    );
  }

  function stopChangePush(): void {
    pushGeneration++;
    stopPush?.();
    stopPush = null;
    pushHealthy = false;
    knownPosition = undefined;
  }

  function clearProbeInterval(): void {
    if (probeIntervalId !== null) {
      clearInterval(probeIntervalId);
      probeIntervalId = null;
    }
  }

  function clearNotifyTimer(): void {
    if (notifyTimerId !== null) {
      clearTimeout(notifyTimerId);
      notifyTimerId = null;
    }
  }

  const manager: SyncManager = {
    get running() {
      return isRunning;
    },

    start() {
      if (isRunning) return; // Idempotent
      isRunning = true;
      if (stopLoads.signal.aborted) stopLoads = new AbortController();
      paused = false;
      owedWhilePaused = false;
      nextLifecycle("started");
      pulledMarker = undefined;
      cycleFailures = 0;
      probeFailures = 0;
      nextTimedProbeAt = 0;
      knownPosition = undefined;
      syncedPosition = undefined;
      refusedPosition = undefined;
      statusMayHaveChanged(); // running: true

      // Crash recovery: run one cycle immediately on start
      runCycle().catch(() => {
        // Errors already captured in ring buffer
      });

      startInterval();
      startProbeInterval();
      startChangePush();
    },

    async stop() {
      // Opens the stop's repair window before anything awaits, so a stop that
      // nothing awaits still holds its repair duty.
      const closing = uploadAttempts
        .close(namelessAttempts ? Infinity : undefined)
        .catch((err: unknown) => err);
      clearIntervalTimer();
      clearProbeInterval();
      stopChangePush();
      clearNotifyTimer();
      clearRetryTimer();
      rerunRequested = false;
      queuedDeltas = [];
      deltaBarred = false;
      queuedPollBudget = undefined;
      isRunning = false;
      paused = false;
      owedWhilePaused = false;
      stopLoads.abort(new Error("Sync stopped"));
      // Cancel pulls: a probe that answers later finds a new lifecycle value.
      nextLifecycle("stopped");
      statusMayHaveChanged(); // running: false

      // Wait for any in-flight cycle to complete
      if (cycleInFlight) {
        await cycleInFlight;
      }
      // Aborted above. A turn may outlive its call: it is past its last check
      // and stores a file, which must end before the storage closes.
      await Promise.all(scopeTurns.values());
      // Hand the upload markers to the next manager over this store, once no
      // attempt is still running (a running one keeps its entry excluded).
      // Without a stable store namespace a rebuilt manager gets a fresh,
      // unrelated lock, so only a fully drained stop keeps two managers over
      // the same persistence from overlapping.
      const err = await closing;
      if (err !== undefined) {
        // The ledger keeps the store and retries the repair itself; say so.
        pushError({
          fileId: null,
          scope: null,
          message: `Upload crash protection could not be saved on stop: ${(err as Error).message}`,
          timestamp: new Date().toISOString(),
        });
        uploadDeps.logger.error(
          { error: (err as Error).message },
          "Upload attempt store could not be repaired on stop",
        );
      }
    },

    async trigger() {
      // Clear existing timers, run immediately, restart interval
      clearIntervalTimer();
      clearNotifyTimer();
      try {
        await runCycle();
      } finally {
        // A rejected cycle must not leave the manager without its poll timer.
        if (isRunning && !paused) {
          startInterval();
        }
      }
    },

    pause() {
      if (!isRunning || paused) return;
      paused = true;
      // Stale answers (a probe, a poke) of the run before the hide are void.
      nextLifecycle("paused");
      // A debounced ingest still waiting for its timer is owed, not dropped.
      if (notifyTimerId !== null) owedWhilePaused = true;
      clearIntervalTimer();
      clearProbeInterval();
      clearNotifyTimer();
      clearRetryTimer();
      stopChangePush(); // aborts the held request and the push's own timers
      cycleFailures = 0;
      probeFailures = 0;
      nextTimedProbeAt = 0;
    },

    resume() {
      if (!isRunning || !paused) return;
      paused = false;
      startInterval();
      startProbeInterval();
      startChangePush();
      // A follow-up the last cycle owed, or an ingest, waited for this.
      const owed = owedWhilePaused || rerunRequested;
      owedWhilePaused = false;
      if (owed) {
        runCycle().catch(() => {
          // Errors already captured in ring buffer
        });
      }
    },

    requestPull,

    getStatus(): SyncStatus {
      const pendingFiles =
        options?.accountStorageMode &&
        options.accountStorageMode.read() !== "unswitched"
          ? 0
          : (uploadDeps.storage.countUnsynced?.() ??
            uploadDeps.storage.findUnsynced().length);

      return {
        enabled: true,
        running: isRunning,
        syncing: cycleInFlight !== null,
        blocked,
        lastSync,
        lastProcessedTimestamp,
        pendingFiles,
        hydratedScopes: [...hydratedScopes],
        errors: [...errors],
        changeProbeMs: options?.changeProbe?.intervalMs ?? 0,
        deletions: tombstoneResubmits.snapshot(),
        ...(blobDeletions ? { blobDeletions: { ...blobDeletions } } : {}),
        uploads: uploadState.snapshot(),
      };
    },

    subscribeStatus(listener) {
      statusListeners.add(listener);
      // The first subscriber's value is the baseline, not an event.
      if (statusListeners.size === 1) statusMayHaveChanged();
      return () => {
        statusListeners.delete(listener);
        if (statusListeners.size === 0) statusSeen = null;
      };
    },

    async hydrateScopes(scopes, asked) {
      // Asked before the queue: an outage answers at once instead of once per
      // waiting caller, and the mode check is no older than this call.
      const deadline = requestedScopesOnly
        ? loadDeadline(asked?.signal)
        : undefined;
      const checked = Promise.resolve<SyncCanRunResult>(
        (deadline ? options?.canSync?.(deadline) : options?.canSync?.()) ?? {
          ok: true,
        },
      );
      const canRun = deadline
        ? await unlessAborted(
            checked,
            asked?.checkWithinMs === undefined
              ? deadline
              : AbortSignal.any([
                  deadline,
                  AbortSignal.timeout(
                    Math.max(0, Math.ceil(asked.checkWithinMs)),
                  ),
                ]),
          ).catch((): SyncCanRunResult => ({
            ok: false,
            reason: "registration_check_failed",
            message: "The server's registration could not be checked in time",
          }))
        : await checked;
      if (!canRun.ok) {
        // A caller that left says nothing about the registration.
        if (!asked?.signal?.aborted) {
          blocked = { reason: canRun.reason, message: canRun.message };
          downloadDeps.logger.warn(blocked, "Scope hydration blocked");
          statusMayHaveChanged();
        }
        return scopes.map((scope) => failedLoad(scope, "gateway_unavailable"));
      }
      const refusedBy = (
        mode: AccountStorageModeValue | undefined,
      ): ScopeLoad[] | null => {
        if (
          mode === undefined ||
          mode === "unswitched" ||
          (mode === "switched" && options?.localSync)
        )
          return null;
        if (mode === "switched") fileRoom?.forgetRefusals();
        const reason =
          mode === "switched"
            ? "stream_sync_unavailable"
            : "account_mode_unknown";
        blocked = {
          reason,
          message: "Waiting for the account or its stream database",
        };
        statusMayHaveChanged();
        return scopes.map((scope) => failedLoad(scope, reason));
      };
      const modeNow = options?.accountStorageMode?.read();
      const refused = refusedBy(modeNow);
      if (refused) return refused;
      if (deadline && modeNow !== "switched") {
        clearBlockBeforePass(modeNow);
        statusMayHaveChanged();
        return hydrateScopesNow(scopes, deadline, asked);
      }
      return exclusive(async () => {
        // The mode may have moved while this waited its turn.
        const mode = options?.accountStorageMode?.read();
        const refusedNow = refusedBy(mode);
        if (refusedNow) return refusedNow;
        clearBlockBeforePass(mode);
        statusMayHaveChanged();
        if (mode === "switched") {
          await runLocalCycle(options!.localSync!);
          return scopes.map((scope) => ({ scope, state: "loaded" as const }));
        }
        return hydrateScopesNow(scopes);
      });
    },

    notifyNewData() {
      uploadDeps.logger.debug("New data notification received");
      statusMayHaveChanged(); // the new data is pending until a cycle takes it
      scheduleNotifiedCycle();
    },

    notifyRecordsCommitted() {
      uploadDeps.logger.debug("Records committed notification received");
      statusMayHaveChanged();
      scheduleNotifiedCycle(0);
    },

    async retryQuarantinedUploads(scope) {
      if (!(await uploadAttempts.recover())) return;
      try {
        for (const path of await uploadAttempts.release(scope))
          uploadState.clear(path);
      } finally {
        // The tracker's snapshot is part of the status, and a release that
        // fails part way has still cleared the paths before it.
        statusMayHaveChanged();
      }
    },

    async deleteScope(
      scope: string,
      within?: LegacyWriteSeal["commit"],
      deleteOptions?: Pick<DeleteScopeOptions, "fence">,
    ) {
      const result = await exclusive(async () => {
        // A delete the user asks for starts a fresh set of re-submissions.
        tombstoneResubmits.reset(scope);
        const outcome = within
          ? await within((hold) =>
              deleteScope(deleteScopeDeps(), scope, {
                ...deleteOptions,
                hold,
              }),
            )
          : await deleteScope(deleteScopeDeps(), scope, deleteOptions);
        // Upload state follows the rows. A failed delete removed nothing, so
        // its entries keep their budget and status; entries the delete did
        // remove are forgotten by comparing with what is still unsynced.
        uploadState.reconcile(uploadDeps.storage.findUnsynced());
        statusMayHaveChanged();
        return outcome;
      });
      if (result.durable && uploadDeps.additions) {
        try {
          await uploadDeps.additions.deleteScope(scope);
        } catch (error) {
          // The delete itself is done: hand its result to the caller.
          throw new DeleteCleanupFailedError(result, error);
        }
      }
      return result;
    },
  };

  return manager;
}
