import {
  LegacyWriteRefusedError,
  legacyWriteRefusedErrorFor,
} from "../../api/legacy-write-gate.js";
import { isSystemScope } from "../../policy/reserved-scopes.js";
import { isReplicaScope } from "../../replication/namespace.js";
import { isPhysicalScope } from "../../stream-sync/scope-routing.js";
import {
  StorageAuthRevokedError,
  type StorageAdapter,
} from "../../storage/adapters/interface.js";
import {
  DataFileEnvelopeSchema,
  decryptWithPassword,
  type DataFileEnvelope,
  type DataPointRecord,
  type GatewayClient,
  type Keyring,
} from "@opendatalabs/vana-sdk/browser";
import { openpgpReadKey } from "../../keys/owner-keyring.js";
import type { SyncCursor } from "../cursor.js";
import type { Logger } from "../../logger/index.js";
import type {
  DataPointFeedPort,
  DataPointFeedRecord,
  DataStoragePort,
  PendingBlobDeletion,
  PendingBlobDeletionStore,
  VersionCommit,
} from "../../ports/index.js";
import { feedFromGatewayClient } from "../data-point-feed.js";
import {
  deletionTimestamp,
  isEntryCoveredByTombstone,
  tombstoneVersion,
  type ScopeDeletionTracker,
} from "../scope-deletions.js";
import { buildDataBlocksAsync } from "../../storage/blocks/build.js";
import {
  classifySyncFailure,
  inferPayloadKind,
  isKeyUnavailableError,
  type SyncFailureStage,
  type SyncPayloadKind,
} from "../issues.js";
import { downloadRetryKey, type DownloadRetryMemory } from "../retry-memory.js";
import {
  failedLoad,
  isScopePattern,
  loadPlaces,
  scopePatternCovers,
  type ScopeLoad,
  type ScopeLoadFailure,
} from "../scope-load.js";
import { readStoredLineage } from "../../lineage/lineage.js";
import { isPermanentRejection, type PdppImporter } from "../pdpp-import.js";
import { recordStoredVersion } from "../../additions/ledger-store.js";
import type { IndexEntry } from "../../storage/index/types.js";
import {
  decryptUncompressed,
  FileRefusedError,
  type CallFiles,
  type FileInRoom,
} from "./file-room.js";

/**
 * Minimal diagnostics hook — keeps core free of lite-specific imports.
 *
 * Note: the `id` params are the DPv2 data-point id (the stable identifier for a
 * synced item under the DataPoint model). The param name is kept generic-ish
 * for the lite diagnostics consumers that predate the file→DataPoint rename.
 */
export interface DownloadDiagnosticsHook {
  onDownloadStart(id: string): void;
  onDownloadEnd(id: string, scope: string): void;
  onDownloadError(id: string, detail: string): void;
  onDecryptStart(id: string, scope: string): void;
  onDecryptEnd(id: string, scope: string): void;
  onDecryptError(id: string, scope: string, detail: string): void;
  onIndexStart(id: string, scope: string): void;
  onIndexEnd(id: string, scope: string): void;
  onIndexError(id: string, scope: string, detail: string): void;
  onManifestBuildStart(id: string, scope: string): void;
  onManifestBuildEnd(id: string, scope: string): void;
  onManifestBuildError(id: string, scope: string, detail: string): void;
  onRepair(scope: string, detail: string): void;
}

export interface DownloadWorkerDeps {
  storage: DataStoragePort;
  storageAdapter: StorageAdapter;
  gateway: GatewayClient;
  cursor: SyncCursor;
  /**
   * The owner's keys. A framed object opens with the DRK it names, an
   * unframed one with the capsule signature (blob-marker reader rule).
   */
  keyring: Keyring;
  serverOwner: string;
  logger: Logger;
  /** Optional diagnostics hook — omit to disable instrumentation. */
  diagnostics?: DownloadDiagnosticsHook;
  /**
   * Deletion-aware registry listing (`includeDeleted=true`). When present,
   * tombstoned points reach this replica and their local copies are removed
   * instead of re-pulled. Falls back to the SDK client listing, which only
   * sees deletions the gateway volunteers without being asked.
   */
  dataPointFeed?: DataPointFeedPort;
  /**
   * Read-side deletion memory. Every listed row is recorded here (deleted or
   * live) and a listing with no further pages marks the memory complete, so
   * reads can refuse tombstoned scopes without their own gateway lookups.
   */
  scopeDeletions?: ScopeDeletionTracker;
  /**
   * Exact-key cleanup queue. An unsynced local entry a tombstone covers may
   * have had its ciphertext uploaded under a version key the registry never
   * recorded (crashed before registering); reconciling drops the entry and
   * queues that exact key so the sync cycle's rate-limited pass removes it.
   */
  pendingBlobDeletions?: PendingBlobDeletionStore;
  /**
   * Called after a downloaded data point is written and indexed locally
   * (a new local version of `scope`). The derivative compute layer marks
   * questions that read the scope stale. Best-effort: a throwing hook is
   * logged and never fails the download.
   */
  onDataPointIndexed?: (event: {
    scope: string;
    dataPointId: string;
    version: number;
    collectedAt: string;
    /** The record's stamped `$lineage.sources`, when it is a derivative. */
    lineageSources?: string[];
  }) => void;
  /**
   * Import a decrypted envelope into the PDPP record store, when the
   * deployment mounted one.
   *
   * Runs AFTER the legacy write and index above, and never in place of them:
   * PDPP is an additional read surface over the same synced data, not a
   * replacement for the storage every existing reader depends on. A failing
   * import is logged and swallowed for the same reason — the data point is
   * already durably stored and indexed by the time this runs, so throwing
   * would block the sync cursor and stall the legacy path over a defect in
   * the newer one.
   */
  pdppImporter?: PdppImporter;
  localSync?: { apply(): Promise<void> };
}

export interface DeletionReconcileResult {
  scope: string;
  deletedAt: string;
  /** Local versions removed because the tombstone covers them. */
  removed: number;
  /** Local unsynced versions ingested after the deletion and kept. */
  kept: number;
}

export interface DownloadResult {
  dataPointId: string;
  scope: string;
  collectedAt: string;
  path: string;
}

export interface DownloadAllOptions {
  /**
   * Ignore the stored incremental cursor and reconcile from the beginning of
   * the owner's data-point registry. This repairs browser caches whose cursor
   * advanced while local IndexedDB/OPFS lost or failed to index some records.
   */
  fullReconcile?: boolean;
  /**
   * Cross-cycle failure memory. Records are re-listed every cycle (the cursor
   * only advances past fully-successful pages), so without this a failing
   * blob is re-downloaded once per cycle — a 404 forever. The sync manager
   * owns one instance per boot session.
   */
  retryMemory?: DownloadRetryMemory;
}

export interface DownloadScopesOptions extends Pick<
  DownloadAllOptions,
  "retryMemory"
> {
  /** Called as each scope's outcome is known. */
  onLoad?: (load: ScopeLoad) => void;
  /**
   * Load at most this many scopes, chosen by `takePlaces`. The others are
   * `failed` with `over_limit`.
   */
  limit?: number;
  /**
   * For a server whose local files are only a cache: a `loaded` scope names the
   * one local file that is the registry's current version, and a registry that
   * went back to an older version is a failure.
   */
  current?: CurrentVersionOptions;
}

export interface CurrentVersionOptions {
  /** The newest version seen of each data point. Kept between loads. */
  newestSeen: Map<string, number>;
  /** Run `work` when no other load of `scope` runs. Rejects on `signal`. */
  inTurn<T>(
    scope: string,
    signal: AbortSignal,
    work: () => Promise<T>,
  ): Promise<T>;
  /** The deadline of the whole load: waiting, listing, download and body. */
  signal: AbortSignal;
  /** The room this call has for files. Absent: no limit. */
  files?: CallFiles;
}

/** How long one load waits for the Gateway to say what the scopes hold. */
const LOOKUP_LIMIT_MS = 5_000;
const LOOKUPS_AT_ONCE = 10;
/** So that one stalled file does not use up the deadline of the others. */
const CURRENT_LOADS_AT_ONCE = 4;

/**
 * Load the named owner scopes without changing the incremental cursor. Only
 * these are downloaded; `downloadAll` is the complete registry reconciliation.
 *
 * Answers with one outcome per scope and does not reject: a scope that cannot
 * be loaded is `failed`, and the others still load. A pattern (`chatgpt.*`) is
 * listed first and answers for each scope it covers.
 */
export async function downloadScopes(
  deps: DownloadWorkerDeps,
  scopes: string[],
  options: DownloadScopesOptions = {},
): Promise<ScopeLoad[]> {
  if (deps.localSync) {
    await deps.localSync.apply();
    return [];
  }
  const { current, limit = Infinity } = options;
  const found = new Map(
    (await lookUpScopes(deps, scopes, current?.signal)).map((lookup) => [
      "load" in lookup ? lookup.load.scope : lookup.scope,
      lookup,
    ]),
  );
  const loadOne = async (scope: string): Promise<ScopeLoad> => {
    const lookup = found.get(scope)!;
    if ("load" in lookup) return lookup.load;
    return current
      ? loadCurrentVersion(deps, lookup, options, current)
      : loadDataPoint(deps, scope, lookup.dataPoint, options);
  };
  return loadPlaces([...found.keys()], limit, async (some) => {
    const loads: ScopeLoad[] = [];
    let next = 0;
    const loadRest = async () => {
      while (next < some.length) {
        const index = next++;
        const load = await loadOne(some[index]!);
        loads[index] = load;
        options.onLoad?.(load);
      }
    };
    await Promise.all(
      Array.from({ length: current ? CURRENT_LOADS_AT_ONCE : 1 }, loadRest),
    );
    return loads;
  });
}

/** `loadDataPoint`, for the registry's current version and no other. */
async function loadCurrentVersion(
  deps: DownloadWorkerDeps,
  lookup: Extract<ScopeLookup, { dataPoint: unknown }>,
  options: DownloadScopesOptions,
  current: CurrentVersionOptions,
): Promise<ScopeLoad> {
  const { scope } = lookup;
  const { newestSeen, inTurn, signal } = current;
  const isOlder = ({ id, expectedVersion }: DataPointFeedRecord) => {
    const stored = deps.storage.findByDataPointId(id)?.version ?? 0;
    const newest = Math.max(newestSeen.get(id) ?? 0, stored);
    const version = Number(expectedVersion);
    if (!(version >= newest)) return true;
    newestSeen.set(id, version);
    return false;
  };
  try {
    return await inTurn(scope, signal, async () => {
      let { dataPoint } = lookup;
      if (dataPoint && isOlder(dataPoint)) {
        // Another load may have seen a newer version since this one looked.
        const [again] = await lookUpScopes(deps, [scope], signal);
        if (!again || "load" in again)
          return again?.load ?? failedLoad(scope, "gateway_unavailable");
        dataPoint = again.dataPoint;
        if (dataPoint && isOlder(dataPoint)) {
          deps.logger.warn(
            { scope, version: dataPoint.expectedVersion },
            "The registry answered with an older version than before",
          );
          return failedLoad(scope, "gateway_unavailable");
        }
      }
      const inRoom = dataPoint && (await current.files?.begin(dataPoint));
      try {
        const load = await loadDataPoint(
          deps,
          scope,
          dataPoint,
          options,
          inRoom ?? undefined,
        );
        const file = dataPoint && deps.storage.findByDataPointId(dataPoint.id);
        const isCurrent =
          file?.version === Number(dataPoint?.expectedVersion) &&
          file.dataPointId === dataPoint?.id;
        if (isCurrent) inRoom?.keep(() => dropLocalFile(deps.storage, file));
        if (load.state !== "loaded") return load;
        // The room removes local files, and the next load has it again.
        if (inRoom && !isCurrent)
          return failedLoad(scope, "storage_unavailable");
        // A file that names another scope is stored under that one.
        return isCurrent && file.scope === scope
          ? { ...load, file }
          : failedLoad(scope, "unreadable");
      } finally {
        inRoom?.end();
      }
    });
  } catch (err) {
    if (!signal.aborted) throw err;
    return failedLoad(scope, "storage_unavailable");
  }
}

/** Remove one downloaded version, unless another took its place. */
async function dropLocalFile(
  storage: DataStoragePort,
  file: IndexEntry,
): Promise<void> {
  const { scope, collectedAt } = file;
  const now = storage.findEntry({ scope, at: collectedAt });
  if (now?.id === file.id && now.version === file.version)
    await storage.deleteVersion(scope, collectedAt, file);
}

type ScopeLookup =
  | { scope: string; dataPoint: DataPointFeedRecord | null }
  | { load: ScopeLoad };

async function lookUpScopes(
  deps: DownloadWorkerDeps,
  scopes: string[],
  deadline?: AbortSignal,
): Promise<ScopeLookup[]> {
  const feed = deps.dataPointFeed ?? feedFromGatewayClient(deps.gateway);
  const limit = AbortSignal.timeout(LOOKUP_LIMIT_MS);
  const signal = deadline ? AbortSignal.any([deadline, limit]) : limit;
  let onAbort = () => {};
  const expired = new Promise<never>((_, reject) => {
    onAbort = () => reject(new Error("The registry lookup timed out"));
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
  });
  expired.catch(() => undefined);

  const patterns = scopes.filter(isScopePattern);
  /** The points under any of the patterns, by name. */
  const listAll = async () => {
    const found: Array<{ scope: string; dataPoint: DataPointFeedRecord }> = [];
    let cursor: string | null = null;
    do {
      const page = await feed.listDataPointsByOwner(deps.serverOwner, cursor, {
        includeDeleted: true,
        signal,
      });
      signal.throwIfAborted();
      for (const dataPoint of page.dataPoints) {
        const { scope } = dataPoint;
        if (
          patterns.some((pattern) => scopePatternCovers(pattern, scope)) &&
          !isSystemScope(scope) &&
          !isPhysicalScope(scope) &&
          !isReplicaScope(scope) &&
          // A deletion matters only for a copy this server may still hold.
          (deletionTimestamp(dataPoint) === null ||
            deps.storage.findEntry({ scope }))
        )
          found.push({ scope, dataPoint });
      }
      cursor = page.cursor;
    } while (cursor);
    return found.sort((x, y) => (x.scope < y.scope ? -1 : 1));
  };
  let listing: ReturnType<typeof listAll> | undefined;
  const listed = async (pattern: string): Promise<ScopeLookup[]> => {
    const all = await (listing ??= listAll());
    const found = all.filter(({ scope }) => scopePatternCovers(pattern, scope));
    return found.length > 0
      ? found
      : [{ load: { scope: pattern, state: "absent" } }];
  };

  const lookUp = async (scope: string): Promise<ScopeLookup[]> => {
    try {
      if (isScopePattern(scope))
        return await Promise.race([listed(scope), expired]);
      if (isPhysicalScope(scope)) return [{ load: { scope, state: "absent" } }];
      const dataPoint = await Promise.race([
        feed.getDataPoint({ ownerAddress: deps.serverOwner, scope, signal }),
        expired,
      ]);
      return [{ scope, dataPoint }];
    } catch (err) {
      deps.logger.warn(
        { scope, error: (err as Error).message },
        "Could not look up a requested scope",
      );
      return [{ load: failedLoad(scope, "gateway_unavailable") }];
    }
  };

  try {
    // Keyed by scope: an exact grant and a pattern may name the same one.
    const found = new Map<string, ScopeLookup>();
    const wanted = [...new Set(scopes)];
    for (let i = 0; i < wanted.length; i += LOOKUPS_AT_ONCE) {
      const batch = wanted.slice(i, i + LOOKUPS_AT_ONCE);
      for (const lookup of (await Promise.all(batch.map(lookUp))).flat())
        found.set("load" in lookup ? lookup.load.scope : lookup.scope, lookup);
    }
    return [...found.values()];
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

async function loadDataPoint(
  deps: DownloadWorkerDeps,
  scope: string,
  dataPoint: DataPointFeedRecord | null,
  options: DownloadScopesOptions,
  inRoom?: FileInRoom,
): Promise<ScopeLoad> {
  if (!dataPoint) return { scope, state: "absent" };

  const retryKey = downloadRetryKey(dataPoint);
  const { signal, files } = options.current ?? {};
  try {
    signal?.throwIfAborted();
    const deletedAt = deletionTimestamp(dataPoint);
    if (deletedAt !== null) {
      files?.forget(dataPoint.id);
      deps.scopeDeletions?.markDeleted(scope, {
        deletedAt,
        version: tombstoneVersion(dataPoint),
      });
      await reconcileDeletedDataPoint(deps, dataPoint, deletedAt);
      return { scope, state: "deleted" };
    }

    deps.scopeDeletions?.markLive(scope);
    const failure = options.retryMemory?.blockedBy(retryKey);
    if (failure) return failedLoad(scope, loadFailureOf(failure));
    const refusal = files?.refusalOf(dataPoint);
    if (refusal) return failedLoad(scope, refusal);
    assertLegacyStorageOpen(deps.storage);
    await downloadOne(deps, dataPoint, options.current, inRoom);
    options.retryMemory?.recordSuccess(retryKey);
    return { scope, state: "loaded" };
  } catch (err) {
    // The account switched meanwhile: neither a corrupt record nor a
    // retry-budget failure.
    if (err instanceof LegacyWriteRefusedError)
      return failedLoad(scope, "account_mode_unknown");
    // The caller left or the server stops: that says nothing about the file.
    if (signal?.aborted && (signal.reason as Error)?.name !== "TimeoutError")
      return failedLoad(scope, "storage_unavailable");
    if (err instanceof FileRefusedError) {
      const { reason } = err;
      // No later try of this version can go better.
      if (reason === "too_large" || reason === "invalid_data")
        files?.refuse(dataPoint, reason);
      return failedLoad(scope, reason);
    }
    // The keyring lacks the object's key: retry once it holds it, without
    // spending the record's retry budget.
    if (isKeyUnavailableError(err)) return failedLoad(scope, "key_mismatch");
    if (err instanceof StorageAuthRevokedError)
      return failedLoad(scope, "storage_unavailable");
    const metadata = getSyncFailureMetadata(err);
    const { issue } = classifySyncFailure({
      error: err,
      fileId: dataPoint.id,
      syncRunId: "scope-hydration",
      stage: metadata.stage,
      scope: metadata.scope ?? dataPoint.scope,
      payloadKind: metadata.payloadKind,
      encryptedSizeBytes: metadata.encryptedSizeBytes,
    });
    options.retryMemory?.recordFailure(retryKey, issue.retryable, issue.stage);
    deps.logger.warn(
      {
        dataPointId: dataPoint.id,
        scope: issue.scope,
        stage: issue.stage,
        payloadKind: issue.payloadKind,
        encryptedSizeBytes: issue.encryptedSizeBytes,
        errorClass: issue.errorClass,
        message: issue.message,
      },
      issue.retryable
        ? "Could not load a requested scope"
        : "Quarantined corrupt synced data point",
    );
    return failedLoad(scope, loadFailureOf(issue));
  }
}

/** Rejects once `signal` aborts, also for work that does not listen to it. */
export async function unlessAborted<T>(
  work: Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  let onAbort = () => {};
  try {
    return await Promise.race([
      work,
      new Promise<never>((_, reject) => {
        onAbort = () => reject(signal.reason as Error);
        if (signal.aborted) onAbort();
        else signal.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

function loadFailureOf(failure: {
  stage?: string;
  retryable: boolean;
}): ScopeLoadFailure {
  if (failure.retryable) return "storage_unavailable";
  return failure.stage === "download" ? "object_missing" : "unreadable";
}

/**
 * Skip the fetch and decrypt of a version the storage will refuse. The seal at
 * the write is what decides; this only avoids the wasted work, and never
 * permits anything.
 */
function assertLegacyStorageOpen(
  storage: Pick<DataStoragePort, "legacyWriteSeal">,
): void {
  const verdict = storage.legacyWriteSeal?.verdict();
  if (verdict === undefined || verdict === "allow") return;
  throw legacyWriteRefusedErrorFor(verdict);
}

interface SyncFailureMetadata {
  stage?: SyncFailureStage;
  scope?: string;
  payloadKind?: SyncPayloadKind;
  encryptedSizeBytes?: number;
}

type MissingBlockRepairResult =
  "already-ready" | "repaired" | "missing-envelope" | "not-repaired";

interface LocalMissingBlockRepairSummary {
  repaired: number;
  missingEnvelopeEntries: number;
}

/**
 * Context threaded into the block-sidecar helpers. Under the DataPoint model a
 * synced item is identified by its data-point id; schemaId (if known) feeds the
 * bounded-block manifest builder.
 */
interface RecordContext {
  dataPointId: string;
  schemaId: string | null;
}

/**
 * Download and process a single DPv2 data point from the storage backend:
 * 1. Check dedup: skip if this version (or a newer one) of the data point is
 *    already in the local index. DPv2 ids are per (owner, scope), so the id
 *    alone would dedup every later version of a scope away.
 * 2. Reconstruct the blob URL from (scope, expectedVersion) — DataPointRecords
 *    carry no URL, so we rebuild the version-keyed `{scope}/{version}` key the
 *    upload worker wrote under and resolve it via storageAdapter.urlForKey
 * 3. Download the OpenPGP encrypted binary from storage
 * 4. Derive scope key from master key → hex-encode as OpenPGP password
 *    (scope comes straight off the record — no schema lookup needed)
 * 5. Decrypt with OpenPGP password-based decryption → plaintext JSON
 * 6. Parse as DataFileEnvelope (validate)
 * 7. Write to local filesystem + bounded block sidecars
 * 8. Insert into local index (with dataPointId + version)
 */
export async function downloadOne(
  deps: DownloadWorkerDeps,
  record: DataPointRecord,
  current?: Pick<CurrentVersionOptions, "signal">,
  inRoom?: FileInRoom,
): Promise<DownloadResult | null> {
  if (isReplicaScope(record.scope)) return null;
  // Ruling Q7: stream-sync rows are not legacy data points; their reads are
  // routed by the stream-sync importer, never by the SDK scope helpers.
  if (isPhysicalScope(record.scope)) return null;
  const { storage, storageAdapter, keyring, logger, diagnostics } = deps;
  const ctx: RecordContext = { dataPointId: record.id, schemaId: null };

  // 1. Check dedup: skip if this version (or a newer one) is already indexed.
  // The id is shared by every version of the scope, so an older local
  // version must not hide a newer registered one.
  const expectedVersion = Number(record.expectedVersion);
  const existing = storage.findByDataPointId(record.id);
  current?.signal.throwIfAborted();
  if (existing && !(existing.version < expectedVersion)) {
    const repairResult = await repairMissingBlockSidecars(
      storage,
      logger,
      { dataPointId: record.id, schemaId: existing.schemaId },
      existing,
      diagnostics,
    );
    if (repairResult === "missing-envelope") {
      logger.warn(
        {
          dataPointId: record.id,
          scope: existing.scope,
          collectedAt: existing.collectedAt,
        },
        "Local index entry was missing its envelope; re-downloading data point",
      );
    } else {
      // Already indexed by a previous cycle. The legacy path is done, but the
      // PDPP import may not be: it runs after indexing, so it can have failed,
      // or PDPP may not have been mounted yet when this point first arrived.
      // Because the local index is itself the dedup key, returning here
      // without retrying is what strands such an envelope permanently — no
      // later sync would ever look at it again.
      await retryPdppImportFromLocal(deps, existing);
      logger.debug(
        { dataPointId: record.id },
        "Data point already in index, skipping",
      );
      return null;
    }
  }

  // 2. Reconstruct the version-keyed storage URL.
  const storageKey = `${record.scope}/${record.expectedVersion}`;
  const url = storageAdapter.urlForKey(storageKey);

  // 3. Download OpenPGP encrypted binary from storage backend. A download
  // failure throws and blocks the cursor (correct: a transient error retries
  // next cycle rather than risk a silent gap). Stamp the stage so the
  // classifier can tell a deterministic 404 (quarantine, never retry) from a
  // transient storage error — without it the failure infers stage "unknown"
  // and every 404 is retried forever.
  diagnostics?.onDownloadStart(record.id);
  let encrypted: Uint8Array;
  try {
    encrypted = current
      ? await unlessAborted(
          inRoom
            ? inRoom.download(storageAdapter, url, current.signal)
            : storageAdapter.download(url, current.signal),
          current.signal,
        )
      : await storageAdapter.download(url);
  } catch (err) {
    const detail = (err as Error).message;
    diagnostics?.onDownloadError(record.id, detail);
    if (err instanceof FileRefusedError) throw err;
    throw withSyncFailureMetadata(err, {
      stage: "download",
      scope: record.scope,
    });
  }
  diagnostics?.onDownloadEnd(record.id, record.scope);

  // 4-5. Pick the key the object names (frame → DRK, unframed → capsule
  // signature; scope off the record) and decrypt the OpenPGP message. A key
  // the keyring lacks throws a retryable key error, handled by the callers.
  diagnostics?.onDecryptStart(record.id, record.scope);
  let plaintext: Uint8Array;
  try {
    const read = openpgpReadKey(keyring, record.scope, encrypted);
    plaintext = inRoom
      ? await decryptUncompressed(read.inner, read.password)
      : await decryptWithPassword(read.inner, read.password);
  } catch (err) {
    if (err instanceof FileRefusedError) {
      diagnostics?.onDecryptError(record.id, record.scope, err.message);
      throw err;
    }
    const payloadKind = inferPayloadKind(encrypted);
    const encryptedSizeBytes = encrypted.byteLength;
    const detail = [
      (err as Error).message,
      `payloadKind=${payloadKind}`,
      `encryptedSizeBytes=${encryptedSizeBytes}`,
    ].join("; ");
    diagnostics?.onDecryptError(record.id, record.scope, detail);
    throw withSyncFailureMetadata(err, {
      scope: record.scope,
      payloadKind,
      encryptedSizeBytes,
    });
  } finally {
    // Decrypt returns an independent plaintext buffer. Clear the encrypted
    // payload immediately instead of retaining a second large record until
    // the rest of indexing completes or the next garbage collection.
    encrypted.fill(0);
  }

  // 6. Parse as DataFileEnvelope (validate)
  let envelope: DataFileEnvelope & {
    producer?: unknown;
    producer_provenance?: unknown;
  };
  try {
    const raw = JSON.parse(new TextDecoder().decode(plaintext));
    envelope = DataFileEnvelopeSchema.passthrough().parse(raw);
  } catch (err) {
    const detail = (err as Error).message;
    diagnostics?.onDecryptError(record.id, record.scope, detail);
    throw err;
  }
  ctx.schemaId = envelope.schemaId ?? null;
  diagnostics?.onDecryptEnd(record.id, envelope.scope);

  const existingByVersion = storage.findEntry({
    scope: envelope.scope,
    at: envelope.collectedAt,
  });
  current?.signal.throwIfAborted();
  // Another version's file at the same time would refuse this one's bytes.
  if (
    current &&
    existingByVersion?.collectedAt === envelope.collectedAt &&
    existingByVersion.version !== expectedVersion
  )
    await storage.deleteVersion(
      envelope.scope,
      envelope.collectedAt,
      existingByVersion,
    );
  current?.signal.throwIfAborted();
  if (
    !storage.commitVersion &&
    existingByVersion !== undefined &&
    existingByVersion.collectedAt === envelope.collectedAt
  ) {
    if (existingByVersion.dataPointId !== record.id) {
      await storage.updateDataPointId(existingByVersion.path, record.id);
    }
    // Adopt the registered version, or the dedup above keeps seeing an
    // older local version and downloads this blob again every cycle.
    if (
      existingByVersion.version !== expectedVersion &&
      Number.isSafeInteger(expectedVersion)
    ) {
      await storage.updateEntryVersion(existingByVersion.path, expectedVersion);
    }
    const repairResult = await repairMissingBlockSidecars(
      storage,
      logger,
      {
        dataPointId: record.id,
        schemaId: existingByVersion.schemaId ?? ctx.schemaId,
      },
      existingByVersion,
      diagnostics,
    );
    if (repairResult !== "missing-envelope") {
      // Same version already stored locally. The envelope is decrypted and in
      // hand, so offer it to the importer directly — no local re-read needed.
      // Same stranding risk as the dataPointId dedup above.
      await importIntoPdpp(deps, envelope, record.id);
      logger.debug(
        {
          dataPointId: record.id,
          scope: envelope.scope,
          collectedAt: envelope.collectedAt,
        },
        "Data version already exists locally, skipping",
      );
      return null;
    }
    logger.warn(
      {
        dataPointId: record.id,
        scope: envelope.scope,
        collectedAt: envelope.collectedAt,
      },
      "Local version entry was missing its envelope; rewriting downloaded file",
    );
  }

  // 7. Write to local storage + bounded block sidecars
  diagnostics?.onIndexStart(record.id, envelope.scope);
  let relativePath: string;
  let sizeBytes: number;
  let indexedInline = false;
  const replicaMetadata: Extract<
    VersionCommit,
    { kind: "replica" }
  >["metadata"] = {
    schemaId: ctx.schemaId,
    dataPointId: record.id,
    version: expectedVersion,
    ...(envelope.producer === "pdpp-projector" ||
    envelope.producer === "pdpp-import-projection"
      ? { producer: envelope.producer }
      : {}),
    ...(envelope.producer_provenance &&
    typeof envelope.producer_provenance === "object"
      ? { producerProvenance: JSON.stringify(envelope.producer_provenance) }
      : {}),
  };
  try {
    if (storage.commitVersion) {
      // Publication, collision-byte validation and metadata adoption share the
      // writer gate with owner imports. A timestamp lookup is not a reservation.
      const committed = await storage.commitVersion({
        kind: "replica",
        envelope,
        metadata: replicaMetadata,
        ...(current && { signal: current.signal }),
      });
      if (committed.kind !== "stored") {
        throw new Error(
          "Replica commit unexpectedly returned an import receipt",
        );
      }
      ({ relativePath, sizeBytes } = committed.writeResult);
    } else if (storage.writeEnvelopeAndIndex) {
      // The blob and its row are one step under the path lock, so an erase of
      // this path cannot land between them. The sidecars follow the row.
      const indexed = await storage.writeEnvelopeAndIndex(envelope, {
        fileId: null,
        scope: envelope.scope,
        collectedAt: envelope.collectedAt,
        ...replicaMetadata,
      });
      ({ path: relativePath, sizeBytes } = indexed);
      indexedInline = true;
    } else {
      ({ relativePath, sizeBytes } = await storage.writeEnvelope(envelope));
    }
    await writeBlockSidecars(
      storage,
      envelope,
      logger,
      ctx,
      relativePath,
      diagnostics,
    );
  } catch (err) {
    // A refusal is the seal doing its job, not an indexing fault.
    if (!(err instanceof LegacyWriteRefusedError)) {
      diagnostics?.onIndexError(
        record.id,
        envelope.scope,
        (err as Error).message,
      );
    }
    throw err;
  }

  // 8. Insert into local index (with dataPointId + version), unless step 7
  // already indexed the row with its blob
  try {
    if (!storage.commitVersion && !indexedInline) {
      await storage.insertEntry({
        fileId: null,
        path: relativePath,
        scope: envelope.scope,
        collectedAt: envelope.collectedAt,
        sizeBytes,
        ...replicaMetadata,
      });
    }
  } catch (err) {
    // A refusal is the seal doing its job, not an indexing fault.
    if (!(err instanceof LegacyWriteRefusedError)) {
      diagnostics?.onIndexError(
        record.id,
        envelope.scope,
        (err as Error).message,
      );
    }
    throw err;
  }
  diagnostics?.onIndexEnd(record.id, envelope.scope);
  if (
    storage.commitVersion &&
    existingByVersion?.collectedAt === envelope.collectedAt
  ) {
    // Preserve the existing-version skip contract after the atomic port has
    // verified the bytes and safely adopted the registered metadata.
    await importIntoPdpp(deps, envelope, record.id);
    return null;
  }

  // Fold the stored version into the scope's first-seen sidecar. Best-effort
  // and after indexing: a failure leaves the sidecar to be rebuilt later.
  await recordStoredVersion(storage, {
    scope: envelope.scope,
    collectedAt: envelope.collectedAt,
    data: envelope.data,
  });

  logger.info(
    { dataPointId: record.id, scope: envelope.scope, path: relativePath },
    "Downloaded and indexed data point",
  );

  await importIntoPdpp(deps, envelope, record.id);

  if (deps.onDataPointIndexed) {
    try {
      let lineageSources: string[] | undefined;
      try {
        lineageSources = readStoredLineage(
          envelope.data as Record<string, unknown> | undefined,
        )?.sources;
      } catch {
        // A malformed $lineage is the upload worker's problem; the hook
        // still learns about the new version.
      }
      deps.onDataPointIndexed({
        scope: envelope.scope,
        dataPointId: record.id,
        version: expectedVersion,
        collectedAt: envelope.collectedAt,
        lineageSources,
      });
    } catch (err) {
      logger.warn(
        { scope: envelope.scope, error: (err as Error).message },
        "onDataPointIndexed hook failed; data point already indexed",
      );
    }
  }

  return {
    dataPointId: record.id,
    scope: envelope.scope,
    collectedAt: envelope.collectedAt,
    path: relativePath,
  };
}

/**
 * Poll Gateway for the owner's data points since the stored cursor, download
 * each, and advance the cursor only when the page fully succeeds.
 */
export async function downloadAll(
  deps: DownloadWorkerDeps,
  options: DownloadAllOptions = {},
): Promise<DownloadResult[]> {
  if (deps.localSync) {
    await deps.localSync.apply();
    return [];
  }
  const { gateway, cursor, serverOwner, logger } = deps;
  const syncRunId = createSyncRunId();

  const repairSummary = await repairLocalMissingBlockSidecars(deps);

  // 1. Read cursor (opaque pagination cursor persisted across runs)
  const lastCursor =
    options.fullReconcile || repairSummary.missingEnvelopeEntries > 0
      ? null
      : await cursor.read();
  if (options.fullReconcile) {
    logger.info(
      "Running full registry reconciliation to repair any missing local scope records",
    );
  }
  if (repairSummary.missingEnvelopeEntries > 0) {
    logger.warn(
      { missingEnvelopeEntries: repairSummary.missingEnvelopeEntries },
      "Resetting this sync listing to repair stale local index entries",
    );
  }
  if (options.fullReconcile || repairSummary.missingEnvelopeEntries > 0) {
    // An EXPLICIT listing restart (full reconcile, or the repair path above)
    // exists to re-fetch — give transient failures a fresh attempt budget so
    // it can; 404s stay dead. Note `lastCursor === null` alone is NOT a
    // reset signal: single-page listings never advance the cursor, so null
    // is their steady state and clearing on it would erase the backoff
    // memory every cycle.
    options.retryMemory?.onListingReset();
  }

  // 2. Poll gateway for the owner's data points, tombstones included: a
  // deletion made on another replica must reach this one or its local copy
  // would be re-uploaded and resurrect the point.
  const feed = deps.dataPointFeed ?? feedFromGatewayClient(gateway);
  const listed = await feed.listDataPointsByOwner(serverOwner, lastCursor, {
    includeDeleted: true,
  });
  const nextCursor = listed.cursor;
  // Stream-sync rows go to the stream-sync read side only; no legacy step
  // (deletion memory, tombstone reconcile, download) can handle their names.
  const dataPoints = listed.dataPoints.filter(
    (dataPoint) => !isPhysicalScope(dataPoint.scope),
  );
  let failed = false;

  // Feed the read-side deletion memory before any per-record work so a
  // tombstone is refused by reads even if its local reconcile below fails.
  // Only a listing with no further pages proves the memory complete: a
  // multi-page backlog leaves it "stale" and reads fall back to lookups. A
  // listing from no cursor covered the whole registry (`full`), which is
  // what re-validates remembered tombstones; an incremental pass does not.
  if (deps.scopeDeletions) {
    for (const dataPoint of dataPoints) {
      const deletedAt = deletionTimestamp(dataPoint);
      if (deletedAt !== null) {
        deps.scopeDeletions.markDeleted(dataPoint.scope, {
          deletedAt,
          version: tombstoneVersion(dataPoint),
        });
      } else {
        deps.scopeDeletions.markLive(dataPoint.scope);
      }
    }
    if (nextCursor === null) {
      deps.scopeDeletions.noteFeedSynced(undefined, {
        full: lastCursor === null,
      });
    }
  }

  const results: DownloadResult[] = [];

  // 3. Process each data point record
  for (const dataPoint of dataPoints) {
    if (isReplicaScope(dataPoint.scope)) continue;
    if (isPhysicalScope(dataPoint.scope)) continue;
    const deletedAt = deletionTimestamp(dataPoint);
    if (deletedAt !== null) {
      // Tombstone: never download; drop what the deletion covers locally.
      // A failure here blocks the cursor so the tombstone is re-listed and
      // the reconcile retried next cycle.
      try {
        await reconcileDeletedDataPoint(deps, dataPoint, deletedAt);
      } catch (err) {
        logger.error(
          {
            dataPointId: dataPoint.id,
            scope: dataPoint.scope,
            error: (err as Error).message,
          },
          "Failed to reconcile deleted data point locally",
        );
        failed = true;
      }
      continue;
    }
    const retryKey = downloadRetryKey(dataPoint);
    const decision = options.retryMemory?.decide(retryKey) ?? "attempt";
    if (decision === "give-up") {
      // Non-retryable failure (e.g. blob 404) or exhausted transient
      // retries — skip without blocking the cursor so one dead record
      // can't wedge the rest of the listing. A new registered version
      // (different retry key) starts fresh.
      logger.debug(
        { dataPointId: dataPoint.id, scope: dataPoint.scope },
        "Skipping data point after exhausted download retries",
      );
      continue;
    }
    if (decision === "backoff") {
      // Waiting out the backoff window. Block the cursor so the record is
      // still listed when the window expires.
      failed = true;
      continue;
    }
    try {
      assertLegacyStorageOpen(deps.storage);
      const result = await downloadOne(deps, dataPoint);
      options.retryMemory?.recordSuccess(retryKey);
      if (result) {
        results.push(result);
      }
    } catch (err) {
      if (err instanceof LegacyWriteRefusedError) {
        // Legacy storage is closed (the account switched, or its mode is not
        // known yet). Every later record would be refused the same way, so
        // stop. Hold the cursor: an unknown mode retries, and a switched
        // account never lists this legacy registry again. Not a record
        // failure: it spends no retry budget and quarantines nothing.
        logger.info(
          { verdict: err.verdict },
          "Legacy download paused: legacy storage is not accepting writes",
        );
        failed = true;
        break;
      }
      if (err instanceof StorageAuthRevokedError) {
        // External storage credentials were revoked (e.g. Google Drive OAuth).
        // Every later record would fail the same way, so pause this pass and
        // hold the cursor without spending per-record retry budget or
        // quarantining anything; reconnecting recovers immediately on the next
        // sync trigger.
        logger.warn(
          { provider: err.provider, error: err.message },
          "Download paused: external storage authorization revoked",
        );
        failed = true;
        break;
      }
      if (isKeyUnavailableError(err)) {
        // The object names a DRK this keyring lacks, or it is a legacy object
        // and no capsule signature is held (DRK Minimum spec 5). The data
        // point is not corrupt: hold the cursor and retry once the key
        // arrives (stanza, capsule capture). Spends no retry budget and
        // quarantines nothing. Other records still download.
        logger.warn(
          {
            dataPointId: dataPoint.id,
            scope: dataPoint.scope,
            errorClass: (err as Error).name,
            payloadKind: getSyncFailureMetadata(err).payloadKind,
          },
          "Data point waits for a key the keyring does not hold",
        );
        failed = true;
        continue;
      }
      const metadata = getSyncFailureMetadata(err);
      const classified = classifySyncFailure({
        error: err,
        fileId: dataPoint.id,
        syncRunId,
        stage: metadata.stage,
        scope: metadata.scope ?? dataPoint.scope,
        payloadKind: metadata.payloadKind,
        encryptedSizeBytes: metadata.encryptedSizeBytes,
      });
      options.retryMemory?.recordFailure(retryKey, classified.issue.retryable);
      if (!classified.issue.retryable) {
        logger.warn(
          {
            dataPointId: dataPoint.id,
            scope: classified.issue.scope,
            stage: classified.issue.stage,
            payloadKind: classified.issue.payloadKind,
            encryptedSizeBytes: classified.issue.encryptedSizeBytes,
            errorClass: classified.issue.errorClass,
            message: classified.issue.message,
          },
          "Quarantined corrupt synced data point",
        );
        continue;
      }
      logger.error(
        {
          dataPointId: dataPoint.id,
          scope: dataPoint.scope,
          error: (err as Error).message,
        },
        "Failed to download data point",
      );
      failed = true;
    }
  }

  // 4. Advance cursor only when every record in the page was handled.
  if (nextCursor !== null && !failed) {
    await cursor.write(nextCursor);
  } else if (failed) {
    logger.warn(
      { nextCursor },
      "Download cursor not advanced because one or more data points failed",
    );
  }

  return results;
}

/**
 * Apply a gateway tombstone to the local index: remove every local version
 * the tombstone covers (synced rows at or below its version, and unsynced
 * rows ingested without knowledge of it), keep unsynced rows ingested on top
 * of it (a legitimate re-add that the upload worker registers after the
 * tombstone version). See `isEntryCoveredByTombstone`.
 */
export async function reconcileDeletedDataPoint(
  deps: Pick<DownloadWorkerDeps, "storage" | "logger" | "pendingBlobDeletions">,
  record: Pick<DataPointFeedRecord, "id" | "scope" | "expectedVersion">,
  deletedAt: string,
): Promise<DeletionReconcileResult> {
  const tombstone = { version: tombstoneVersion(record) };
  const tombstoned =
    tombstone.version === null ? null : BigInt(tombstone.version);
  // Unsynced covered entries above the tombstone version: the deleting
  // replica's exact-key pass only enumerates registry versions, so any
  // ciphertext this replica uploaded under a higher, never-registered key is
  // ours to clean up.
  const orphanKeys: PendingBlobDeletion[] = [];
  const { storage, logger } = deps;
  const PAGE_SIZE = 500;
  const stale: Array<{ scope: string; collectedAt: string }> = [];
  let kept = 0;
  for (let offset = 0; ; offset += PAGE_SIZE) {
    const entries = storage.listVersions(record.scope, {
      limit: PAGE_SIZE,
      offset,
    });
    for (const entry of entries) {
      if (isEntryCoveredByTombstone(entry, tombstone)) {
        stale.push({ scope: entry.scope, collectedAt: entry.collectedAt });
        if (
          entry.dataPointId === null &&
          (tombstoned === null || BigInt(entry.version) > tombstoned)
        ) {
          orphanKeys.push({
            scope: entry.scope,
            version: String(entry.version),
          });
        }
      } else {
        kept += 1;
      }
    }
    if (entries.length < PAGE_SIZE) break;
  }

  let removed = 0;
  for (const version of stale) {
    if (await storage.deleteVersion(version.scope, version.collectedAt)) {
      removed += 1;
    }
  }
  if (orphanKeys.length > 0 && deps.pendingBlobDeletions) {
    await deps.pendingBlobDeletions.add(orphanKeys);
  }
  // The first-seen sidecar was derived from versions that no longer exist.
  // Dropping it lets the next write or additions read rebuild it from what
  // this replica retains (a re-add above the tombstone included).
  if (removed > 0 || kept === 0) {
    try {
      await storage.deleteFirstSeenLedger?.(record.scope);
    } catch {
      // Derived data; a stale sidecar is rebuilt on the next scope delete.
    }
  }

  if (removed > 0 || kept > 0) {
    logger.info(
      { dataPointId: record.id, scope: record.scope, deletedAt, removed, kept },
      "Reconciled gateway deletion against local index",
    );
  }
  return { scope: record.scope, deletedAt, removed, kept };
}

export async function repairLocalMissingBlockSidecars(
  deps: Pick<DownloadWorkerDeps, "storage" | "logger" | "diagnostics">,
): Promise<LocalMissingBlockRepairSummary> {
  const { storage, logger, diagnostics } = deps;
  if (!storage.writeBlockManifest || !storage.hasScopeBlocks) {
    return { repaired: 0, missingEnvelopeEntries: 0 };
  }

  let repaired = 0;
  let missingEnvelopeEntries = 0;
  let offset = 0;
  const limit = 100;

  while (true) {
    const page = storage.listScopes({ limit, offset });
    let deletedEntryInPage = false;
    for (const scopeSummary of page.scopes) {
      const entry = storage.findEntry({
        scope: scopeSummary.scope,
        at: scopeSummary.latestCollectedAt,
      });
      if (!entry) continue;

      const repairResult = await repairMissingBlockSidecars(
        storage,
        logger,
        {
          dataPointId: entry.dataPointId ?? entry.path,
          schemaId: entry.schemaId,
        },
        entry,
        diagnostics,
      );
      if (repairResult === "repaired") repaired += 1;
      if (repairResult === "missing-envelope") {
        missingEnvelopeEntries += 1;
        deletedEntryInPage = true;
      }
    }

    if (!deletedEntryInPage) {
      offset += page.scopes.length;
    }
    if (offset >= page.total || page.scopes.length === 0) break;
  }

  if (repaired > 0) {
    logger.info(
      { repaired },
      "Repaired missing bounded block sidecars for local indexed data",
    );
  }
  if (missingEnvelopeEntries > 0) {
    logger.warn(
      { missingEnvelopeEntries },
      "Removed stale local index entries missing local envelopes",
    );
  }
  return { repaired, missingEnvelopeEntries };
}

/**
 * Offer a freshly indexed envelope to the PDPP importer.
 *
 * Deliberately total: every outcome is handled and none escapes. A rejection
 * is a WARNING rather than an error because it means the producer sent
 * something this deployment could not verify — actionable, but not a fault of
 * this sync cycle, and not a reason to re-download a blob that arrived
 * intact. `skipped` is the ordinary legacy case and stays silent.
 */
async function importIntoPdpp(
  deps: Pick<DownloadWorkerDeps, "pdppImporter" | "logger">,
  envelope: { scope: string; collectedAt: string; data: unknown },
  dataPointId: string,
): Promise<void> {
  if (!deps.pdppImporter) return;
  try {
    const outcome = await deps.pdppImporter.importEnvelope({
      scope: envelope.scope,
      collectedAt: envelope.collectedAt,
      data: envelope.data,
    });
    if (outcome.status === "rejected") {
      // Both are visible, but they mean different things and an operator
      // needs to tell them apart: a permanent verdict is about the producer's
      // bytes and will never change, while a transient one is about this
      // deployment and clears on a later cycle.
      const permanent = isPermanentRejection(outcome.rejection);
      deps.logger.warn(
        {
          dataPointId,
          scope: envelope.scope,
          code: outcome.rejection.code,
          message: outcome.rejection.message,
          permanent,
        },
        permanent
          ? "Synced data point was refused by the PDPP importer and will not be retried"
          : "PDPP import unavailable for this data point; a later sync will retry it",
      );
    }
  } catch (err) {
    // A throwing importer is infrastructure failing, not the envelope being
    // wrong, so this is retryable by construction — and the retry path above
    // is what makes that statement true rather than aspirational.
    deps.logger.warn(
      { dataPointId, scope: envelope.scope, error: (err as Error).message },
      "PDPP import threw; data point stays indexed and a later sync will retry it",
    );
  }
}

/**
 * Re-offer an already-indexed data point to the PDPP importer, reading the
 * envelope back from local storage.
 *
 * This exists because legacy indexing and PDPP import are two separate
 * writes with no shared transaction. Anything that interrupts between them —
 * a throwing importer, an unmounted PDPP, a store that is briefly unhealthy
 * — leaves an envelope that is indexed but not imported, and the index entry
 * then suppresses every future attempt.
 *
 * Reads the cached local envelope rather than re-downloading: the plaintext
 * is already on disk, so re-fetching and re-decrypting the blob would burn
 * network and CPU on every cycle for no new information. The importer's own
 * idempotency (compare-before-write) is what keeps a repeated offer from
 * producing a duplicate revision, so this cannot inflate `changes_since`.
 *
 * Best-effort throughout. The data point is durably stored and indexed
 * already; a failure here must never fail the sync cycle or block its cursor.
 */
async function retryPdppImportFromLocal(
  deps: Pick<DownloadWorkerDeps, "pdppImporter" | "logger" | "storage">,
  entry: { scope: string; collectedAt: string },
): Promise<void> {
  if (!deps.pdppImporter) return;
  // Nothing a re-read could change: already imported, verified unchanged,
  // permanently refused, or carrying no `$pdpp` at all. Without this gate the
  // retry would re-read and re-verify every legacy data point on every cycle,
  // forever, to reach the same answer.
  if (!deps.pdppImporter.needsRetry(entry.scope, entry.collectedAt)) return;

  let envelope: Awaited<ReturnType<DataStoragePort["readEnvelope"]>>;
  try {
    envelope = await deps.storage.readEnvelope(entry.scope, entry.collectedAt);
  } catch (err) {
    // No local payload to retry from. The sidecar repair path above already
    // handles a missing envelope by re-downloading, so this is not the place
    // to fix it — just don't pretend an import was attempted.
    deps.logger.debug(
      {
        scope: entry.scope,
        collectedAt: entry.collectedAt,
        error: (err as Error).message,
      },
      "Skipped PDPP import retry: no local envelope to read",
    );
    return;
  }

  await importIntoPdpp(deps, envelope, `${entry.scope}@${entry.collectedAt}`);
}

function createSyncRunId(): string {
  return typeof crypto !== "undefined" &&
    typeof crypto.randomUUID === "function"
    ? crypto.randomUUID()
    : `download-${Date.now().toString(36)}`;
}

function withSyncFailureMetadata(
  error: unknown,
  metadata: SyncFailureMetadata,
): unknown {
  if (error instanceof Error) {
    Object.assign(error, { syncFailureMetadata: metadata });
    return error;
  }
  return { error, syncFailureMetadata: metadata };
}

function getSyncFailureMetadata(error: unknown): SyncFailureMetadata {
  if (typeof error !== "object" || error === null) return {};
  const metadata = (error as { syncFailureMetadata?: unknown })
    .syncFailureMetadata;
  if (typeof metadata !== "object" || metadata === null) return {};
  return metadata as SyncFailureMetadata;
}

async function writeBlockSidecars(
  storage: DataStoragePort,
  envelope: {
    scope: string;
    collectedAt: string;
    data: unknown;
    version?: string;
  },
  logger: Logger,
  ctx: RecordContext,
  relativePath: string,
  diagnostics?: DownloadDiagnosticsHook,
): Promise<void> {
  if (!storage.writeBlockManifest) return;

  diagnostics?.onManifestBuildStart(ctx.dataPointId, envelope.scope);
  try {
    const built = await buildDataBlocksAsync({
      scope: envelope.scope,
      collectedAt: envelope.collectedAt,
      schemaId: ctx.schemaId ?? undefined,
      content: envelope,
    });
    await storage.writeBlockManifest(
      envelope.scope,
      envelope.collectedAt,
      built.manifest,
      built.blocks,
    );
    diagnostics?.onManifestBuildEnd(ctx.dataPointId, envelope.scope);
  } catch (error) {
    const classified = classifySyncFailure({
      error,
      fileId: ctx.dataPointId,
      syncRunId: "download",
      stage: "block_build",
      schemaId: ctx.schemaId ?? undefined,
      scope: envelope.scope,
    });
    diagnostics?.onManifestBuildError(
      ctx.dataPointId,
      envelope.scope,
      classified.issue.message,
    );
    logger.warn(
      {
        dataPointId: ctx.dataPointId,
        scope: envelope.scope,
        collectedAt: envelope.collectedAt,
        path: relativePath,
        stage: classified.issue.stage,
        errorClass: classified.issue.errorClass,
        message: classified.issue.message,
      },
      "Bounded block sidecar write failed after raw envelope write",
    );
  }
}

async function repairMissingBlockSidecars(
  storage: DataStoragePort,
  logger: Logger,
  ctx: RecordContext,
  entry: {
    id: number;
    scope: string;
    collectedAt: string;
    fileId: string | null;
    dataPointId: string | null;
    schemaId: string | null;
    path: string;
  },
  diagnostics?: DownloadDiagnosticsHook,
): Promise<MissingBlockRepairResult> {
  if (!storage.writeBlockManifest || !storage.hasScopeBlocks) {
    return "not-repaired";
  }

  let hasBlocks = false;
  try {
    hasBlocks = await storage.hasScopeBlocks(entry.scope, entry.collectedAt);
  } catch (error) {
    logger.warn(
      {
        dataPointId: ctx.dataPointId,
        scope: entry.scope,
        collectedAt: entry.collectedAt,
        error: (error as Error).message,
      },
      "Bounded block sidecar repair skipped after readiness check failed",
    );
    return "not-repaired";
  }
  if (hasBlocks) return "already-ready";

  diagnostics?.onRepair(
    entry.scope,
    "indexed entry missing block manifest; rebuilding from local envelope",
  );

  let envelope: Awaited<ReturnType<DataStoragePort["readEnvelope"]>>;
  try {
    envelope = await storage.readEnvelope(entry.scope, entry.collectedAt);
  } catch (error) {
    logger.warn(
      {
        dataPointId: ctx.dataPointId,
        scope: entry.scope,
        collectedAt: entry.collectedAt,
        error: (error as Error).message,
      },
      "Bounded block sidecar repair skipped because local envelope is unavailable",
    );
    // A failed read is not proof the envelope is gone, and one can be restored
    // before an erase runs. Storage rechecks absence and the row's identity
    // in the same step as the erase, and leaves the row on any fault. A row
    // that was never synced (no fileId, no dataPointId) could not be fetched
    // again, so it is kept.
    if (storage.deleteVersionIfEnvelopeMissing) {
      if (!entry.fileId && !entry.dataPointId) return "not-repaired";
      diagnostics?.onRepair(
        entry.scope,
        "index exists without local payload; removing stale local index entry",
      );
      let removed: boolean;
      try {
        removed = await storage.deleteVersionIfEnvelopeMissing(
          entry.scope,
          entry.collectedAt,
          { id: entry.id, path: entry.path },
        );
      } catch (removeError) {
        logger.warn(
          {
            dataPointId: ctx.dataPointId,
            scope: entry.scope,
            collectedAt: entry.collectedAt,
            error: (removeError as Error).message,
          },
          "Could not confirm the local envelope is missing; keeping index entry",
        );
        return "not-repaired";
      }
      logger.warn(
        {
          dataPointId: ctx.dataPointId,
          scope: entry.scope,
          collectedAt: entry.collectedAt,
          removed,
        },
        "Removed stale local index entry missing local envelope",
      );
      return removed ? "missing-envelope" : "not-repaired";
    }
    // Storage without the conditional erase: a gateway-file row can still be
    // removed by fileId; a DataPoint-only row is left in place.
    if (entry.fileId) {
      diagnostics?.onRepair(
        entry.scope,
        "index exists without local payload; removing stale local index entry",
      );
      const removed = await storage.deleteByFileId(entry.fileId);
      logger.warn(
        {
          dataPointId: ctx.dataPointId,
          scope: entry.scope,
          collectedAt: entry.collectedAt,
          removed,
        },
        "Removed stale local index entry missing local envelope",
      );
      return removed ? "missing-envelope" : "not-repaired";
    }
    return "not-repaired";
  }

  await writeBlockSidecars(
    storage,
    envelope,
    logger,
    {
      dataPointId: ctx.dataPointId,
      schemaId: entry.schemaId ?? ctx.schemaId,
    },
    entry.path,
    diagnostics,
  );

  try {
    return (await storage.hasScopeBlocks(entry.scope, entry.collectedAt))
      ? "repaired"
      : "not-repaired";
  } catch (error) {
    logger.warn(
      {
        dataPointId: ctx.dataPointId,
        scope: entry.scope,
        collectedAt: entry.collectedAt,
        error: (error as Error).message,
      },
      "Bounded block sidecar repair completed but readiness could not be verified",
    );
    return "not-repaired";
  }
}
