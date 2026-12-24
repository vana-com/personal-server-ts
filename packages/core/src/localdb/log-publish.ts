import { hasDeleteIntent } from "./source-delete-admission.js";
import { discoverReplicationSuccessor } from "./log-cutover.js";
import { completeCarry, owedCarryStreams } from "./log-cutover-publish.js";
import { GatewayPublicationRefusedError } from "./log-publication-refusal.js";
import {
  isRetired,
  isSuccessor,
  replicationForConnection,
} from "./log-cutover-state.js";
import type { SeedReplicationReport } from "./replication-host.js";
import {
  createSeedAttachmentInventory,
  orderedAttachmentReferences,
  sealLogAttachments,
} from "./log-attachments.js";
import {
  prepareRunCoverage,
  type AttemptRunCoverage,
} from "./exact-run-publication.js";
import { assertCertifiedBase } from "./log-finalized-view.js";
import { readAttemptFate } from "./log-attempt-fate.js";
import { suppressionCount } from "./log-owner-suppression.js";
import {
  attemptId,
  attemptObjects,
  attemptRefusal,
  clearAttempt,
  discardSuppressedUnsubmittedAttempt,
  submitRetainedAttempt,
  readAttempt,
  receiptMatchesAttempt,
  retainAttempt,
} from "./log-attempt.js";
import {
  logMember,
  type StreamLogAttempt,
  type StreamLogCutover,
  type StreamLogReplicationWriter,
  type StreamLogReplicationEvidence,
} from "./log-replication-evidence.js";
import { custodyLifetime, logCustody } from "./log-custody.js";
import { uploadInventoriedCiphertext } from "./log-custody-inventory.js";
import type { LifetimeCustodyPort } from "../stream-sync/lifetime-custody.js";
import {
  onDeletePublicationGraceExpired,
  withDeletePublicationFence,
} from "./delete-epoch.js";
import { AmbiguousRegistryReplyError } from "../stream-sync/ports.js";
import {
  ConnectionEvidence,
  type ValidatedOutcome,
} from "./log-observation.js";
import {
  declarationBoundaryStatement,
  readDeclarationBoundary,
} from "./log-declaration-chain.js";
import {
  holdPublicationClock,
  publicationClockReady,
} from "./log-publication-clock.js";
import {
  assertStreamLogDeclaration,
  ciphertextSha256,
  streamLogRunStamps,
  streamLogRunStampsDigest,
  snapshotPartDeclaration,
  streamLogMetadataHash,
  type StreamLogDeclaration,
} from "../stream-sync/log-metadata.js";
// The writer of the stream-sync log (stream-sync/src/log.ts).
//
// One round publishes one batch: the changes of every stream that has work,
// as ONE immutable segment object (one PUT) and ONE registry commit that
// advances the connection's log position, so request count does not grow with
// stream count. It is the only way a connection publishes.
//
//   SNAPSHOT (slot)   Decide, for each stream, what its publish is: apply the
//     retained runs' plan (`planStream`), select the changes since the stream's
//     watermark, read the changed records, and, for a stream whose newest
//     replacing run still applies, list the keys that run dropped. Build the
//     segment, encode, hash, encrypt. Read nothing from the registry unless the
//     connection's control row is not yet known to be active here.
//   TRANSFER (no slot)  Upload the attachments, then the segment.
//   COMMIT (slot)     Re-read the basis. Post one row for the log scope at
//     version position+1 with a condition on the control row, in one
//     all-or-nothing request. A new connection's first save also carries the
//     control row's creation (version 1): the segment's PUT needs no control
//     row (objects are content addressed and authorize nothing until a commit
//     names them), so the creation waits for the commit and costs no round
//     trip of its own. A lost log row applies the winner and starts the round
//     over; a lost control row reads the control row; a failed control
//     condition purges or defers. On success one local batch: replace
//     deletes, each touched stream's local head, watermarks, run evidence, the
//     log position, and compaction of `record_changes`.
//
// A batch is bounded by the part target: a round takes the changes of streams
// in order until the target is reached and leaves the rest for the next round,
// except that a stream whose replacing run applies goes whole (its omission
// completion and its changes are one unit) when the whole fits one segment.
// A larger one goes in rounds, and only the round with its completion says
// the stream is complete. A completion larger than what a round has left goes
// in pieces, each naming a range of the dropped keys in hash order. A single
// record larger than the target goes alone, its body out of line.
//
// Runs it cannot place (refused, fenced, from another lifetime) are cleaned up
// and the round starts over; runs it cannot order yet (deferred) hold only
// their own stream.
//
// Compaction rides the batch's own commit (log-compact.ts). The segment
// carrying a prepared or required fold names its snapshot and new `base`.

import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import {
  LOG_FORMAT,
  DEFAULT_PART_TARGET_BYTES,
  HEAD_LIMIT_BYTES,
  PART_LIMIT_BYTES,
  classifyControl,
  compactionRequired,
  CIPHERTEXT_REFERENCE_MAX_BYTES,
  controlHashes,
  controlScope,
  deriveKeyCheck,
  digestSegment,
  encodeSegment,
  segmentRemoves,
  deletionKeyMatchesHash,
  firstDeletionKeyMismatch,
  formatForOperations,
  keyFromRecordKey,
  keyPieceName,
  keyPiecesOf,
  logScope,
  parseScope,
  primaryKeyValues,
  streamScope,
  bodyPieceBlobName,
  verifySegment,
  type ControlHashes,
  type ControlRead,
  type KeyFieldType,
  type LogKey,
  type LogOmission,
  type LogOperation,
  type LogCompletion,
  type LogCursor,
  type LogDelete,
  type LogStreamMeta,
  type Segment,
  type SegmentRef,
  type SnapshotPointer,
  type WireOperation,
} from "@opendatalabs/personal-server-ts-stream-sync";
import {
  RegistryBatchLockLimitError,
  RegistryBatchRouteMissingError,
  RegistryScopeRetiredError,
  RegistryRefusedError,
  RegistryStampAheadError,
  type RegistryRequirementFailure,
  type SignedBatchRow,
} from "../stream-sync/ports.js";
import {
  PARTS_IN_FLIGHT,
  StorageDeferredError,
} from "../stream-sync/storage-retry.js";
import { sameHead, type PlanHead } from "../stream-sync/publish-plan.js";
import { keccakOf } from "../stream-sync/crypto-port.js";
import { putBodiesOutOfLine } from "./log-bodies.js";
import { connectionKeyPieces, spillLogKeys } from "./log-key-piece-writer.js";
import { seedFromRecords } from "./log-seed.js";
import { applyConnection } from "./device-apply.js";
import {
  listStreamBlobs,
  streamsWithLocalBlobs,
  spoolAttachments,
  uploadBlobs,
  type BlobDescriptor,
} from "./blobs.js";
import {
  batchBounds,
  checkBatchRoom,
  settleRequirementFailure,
  settleRow,
} from "./batch-commit.js";
import type { LocalSyncDeps } from "./deps.js";
import type { SqlStatement } from "./driver.js";
import { readFencedRuns } from "./fence.js";
import { tombstoneOmissions } from "./admit.js";
import {
  blobIfFits,
  PAGE_BYTES,
  readChunked,
  replyBytes,
  rowsWithin,
  SIZE_ROWS,
  textOf,
} from "./byte-pages.js";
import {
  changedKeyPages,
  hasChangedKeys,
  untypedDeletePages,
  type ChangedKey,
} from "./log-changed-keys.js";
import {
  captureCompaction,
  compactLog,
  invalidateCompaction,
  planCompaction,
} from "./log-compact.js";
import {
  openSpool,
  SpooledObjectGoneError,
  type SpooledObject,
} from "./log-spool.js";
import {
  beginPublishDiagnostic,
  logPublishPhases,
  openPhases,
  type PhaseClock,
} from "./log-publish-phases.js";
import { readLogState, writeLogState, type LogState } from "./log-apply.js";
import {
  appendAll,
  prepareOperations,
  rowsPerStatement,
  tombstoneStatements,
} from "./log-batch.js";
import {
  replaceDelete,
  seenBeforeParams,
  seenBeforeSql,
  SEEN_BEFORE,
  type KeyRange,
  withOrigin,
} from "./merge.js";
import {
  discardFencedRuns,
  discardForeignLifetimeRuns,
  excludeSeedsIfAny,
  lifetimeHolds,
  planStream,
  submitLogBatch,
  RegistryLogDeleteInterrupted,
  runPublicationStatements,
  retainedRuns,
  type ConnectionRow,
  type LocalStream,
  type PublishResult,
  type StreamPlan,
} from "./publish.js";
import { BODY_BYTES } from "./part-layout.js";
import { adoptDelete, connectionLifetime } from "./purge.js";
import {
  ELIGIBLE_CHANGE,
  PENDING_RUN,
  readPublicationWork,
  pendingChangeReasons,
  type PublicationWork,
} from "./publication-work.js";
import { readPublicationStatuses } from "./run-receipts.js";
import type { InterruptedPublication } from "./log-publish-interrupted.js";
import { insideQueue } from "./slot.js";
import { unwriteRefusedRun } from "./unwrite.js";

/**
 * A transfer page holds at most `PAGE_BYTES` of bodies when two or more rows
 * fit; a row larger than that is a page of its own (a body is encoded whole).
 * Every read of bodies is cut by the rows' real sizes (`byte-pages.ts`).
 */
export { PAGE_BYTES };

const MAX_ATTEMPTS = 5;
/** Keys a query binds: the delete lookup binds a connection, a stream and two positions beside them. */
const KEYS_PER_QUERY = rowsPerStatement(1, 4);

type StreamRow = LocalStream & {
  /** A carried fold's completeness (`rebaseCutoverPending`); `null` for any other stream. */
  carry_complete: number | null;
  stream: string;
  key_types: string | null;
  /**
   * The meta of the version this stream's head stands for: what the log last
   * said. A run's end writes the stream's own meta before its publish, so the
   * stream's columns are not it. NULL when the stream has no head.
   */
  published_complete: number | null;
  published_primary_key: string | null;
  published_profile_key: string | null;
  published_profile_version: string | null;
};

/**
 * The stream as the log last described it: the base a plan starts from. A
 * stream with no head was never described, so its own state is the base.
 */
function asPublished(row: StreamRow): LocalStream {
  if (row.head_version === 0) return row;
  if (row.published_primary_key === null || row.published_complete === null)
    throw new Error(
      `publish: stream ${row.stream} has head version ${row.head_version} and no meta for it`,
    );
  return {
    ...row,
    primary_key: row.published_primary_key,
    profile_key: row.published_profile_key,
    profile_version: row.published_profile_version,
    complete: row.published_complete,
  };
}

type Planned = {
  readonly stream: string;
  readonly local: LocalStream;
  readonly plan: StreamPlan;
  /** MAX(seq) of the stream's changes at the snapshot. */
  readonly watermark: number;
  /** What a successful commit acknowledges for the stream. */
  readonly ack: number;
  /** In this round's segment. */
  readonly included: boolean;
  /** Changes of the stream wait for a later round. */
  readonly rest: boolean;
  readonly operations: WireOperation[];
  readonly meta: LogStreamMeta | null;
  readonly runIds: readonly string[];
  /** The replace this round completes: its rows below the cutoff go. */
  readonly replace: { readonly o: number; readonly r: string } | null;
  /**
   * A replace whose rows this round carries but whose completion waits for a
   * later round. Its basis moves to the segment this round commits, which is
   * this device's own and so not a write the replace must yield to.
   */
  readonly replacing: { readonly o: number; readonly r: string } | null;
  /**
   * The keys of `replacing` that this round's piece of its completion names.
   * The commit drops them here as the last piece's commit drops the rest, so
   * the next round lists only the keys still to send.
   */
  readonly omitting: KeyRange | null;
  readonly omitted: readonly LogOmission[];
  readonly bytes: number;
  /**
   * The stream's unpublished cursor (`stream_state.cursor_unpublished`, as
   * stored) and the write that stored it (`cursor_write`), when this round's
   * segment carries it in the stream's meta.
   */
  readonly cursor: { readonly saved: string; readonly write: number } | null;
};

type Candidate = {
  readonly lifetime: object;
  readonly connector: string;
  readonly ns: string;
  readonly basis: string;
  readonly state: LogState;
  /** What the segment carries: after a compaction, `base` is the folded position and `refs` is empty. */
  readonly base: number;
  readonly refs: readonly SegmentRef[];
  readonly snapshot: SnapshotPointer | null;
  /**
   * Objects the segment names, to upload before it: snapshot parts and the
   * pieces of out-of-line bodies.
   */
  readonly objects: readonly SpooledObject[];
  /** Release the spooled objects after the candidate settles. */
  readonly discard: () => Promise<void>;
  readonly position: number;
  readonly generation: number;
  readonly dataHash: `0x${string}`;
  readonly blobName: string;
  readonly cipher: Uint8Array;
  readonly metadata: StreamLogDeclaration;
  readonly clearBytes: number;
  /** Whether the segment removes a key (`segmentRemoves`): the fact its ref carries. */
  readonly removes: boolean;
  readonly observedAt: number;
  readonly planned: readonly Planned[];
  readonly seedReport?: SeedReplicationReport;
  readonly runCoverage: readonly AttemptRunCoverage[];
  readonly attachments: readonly BlobDescriptor[];
  readonly controlDataHash: `0x${string}`;
  readonly prevHash: `0x${string}` | null;
  /** The first save of a new connection: the commit creates the control row. */
  readonly createControl: boolean;
};

type Snapshot =
  | {
      readonly kind: "done";
      readonly results: PublishResult[];
      /** Attachments to upload even though no segment is committed. */
      readonly attachments?: readonly BlobDescriptor[];
    }
  | { readonly kind: "retry" }
  | { readonly kind: "candidate"; readonly candidate: Candidate };

type Committed =
  | {
      readonly kind: "done";
      readonly results: PublishResult[];
      readonly more: boolean;
    }
  | { readonly kind: "retry"; readonly conflict: boolean }
  | { readonly kind: "interrupted"; readonly results: PublishResult[] };

/** Throws when a scoped caller's run lost its connection lifetime. */
export type CheckPublicationFence = () => Promise<unknown>;

/**
 * Publish a connection through the log. Every commit is a batch request:
 * throws `RegistryBatchRouteMissingError` when the registry serves none.
 */
export async function publishLog(
  deps: LocalSyncDeps,
  connectionId: string,
  assertLive?: CheckPublicationFence,
): Promise<readonly PublishResult[]> {
  if (await isRetired(deps.db, connectionId)) return [];
  const replication = await replicationForConnection(deps, connectionId);
  if (!replication && (await isSuccessor(deps.db, connectionId))) return [];
  if (
    deps.cutover &&
    !replication &&
    (await readAttempt(deps.db, connectionId))
  )
    return [];
  deps = { ...deps, replication };
  if (!deps.registry.postBatch)
    throw new RegistryBatchRouteMissingError("this registry has no batch port");
  // Seed-only work can need a timestamp before any run asks for one. Contact
  // the registry before entering the publish queue, including after restart.
  if (deps.stampClock.now() === null) {
    if (deps.registry.refreshStampClock)
      await deps.registry.refreshStampClock();
    else await deps.registry.read(connectionId);
  }

  const local = await readLogState(deps, connectionId);
  if (local.position > 0) {
    const [connection] = await deps.db.query<{ generation: number }>(
      "SELECT generation FROM connections WHERE connection_id=?",
      [connectionId],
    );
    if (
      connection &&
      !(await readDeclarationBoundary(
        deps,
        connectionId,
        connection.generation,
      ))
    )
      await applyConnection(deps, connectionId);
  }
  // One publish of a connection at a time. A publish releases the queue slot
  // while it uploads, and what it sends is chosen at its snapshot and leaves
  // the pending set only at its local commit. A second publish that took its
  // snapshot in between would choose the same changes: it would encode and
  // upload the same segment again and commit nothing. It waits for the first
  // instead, then publishes what is left, which is usually nothing; the
  // completion read covers the work pending when each caller arrived, even
  // if the preceding publish was the one that acknowledged it.
  const earlier = inFlight.get(deps.db)?.get(connectionId);
  const own = (async () => {
    // The earlier publish's own failure is its caller's; this one starts over.
    // Order the call's initial read after intake already queued by its caller.
    const work = await deps.queue.run(connectionId, "publish", () =>
      readPublicationWork(deps.db, connectionId),
    );
    if (earlier) await earlier.catch(() => null);
    const clock = openPhases(deps);
    const diagnose = beginPublishDiagnostic(deps.db);
    try {
      const interrupted = deps.replication
        ? await publishReplicated(
            deps,
            deps.replication,
            connectionId,
            clock,
            assertLive,
          )
        : await publishRounds(deps, connectionId, clock, assertLive);
      if (interrupted) return interrupted;
      return deps.queue.run(connectionId, "publish", () =>
        completedResults(insideQueue(deps, connectionId), connectionId, work),
      );
    } catch (error) {
      if (!(error instanceof RegistryScopeRetiredError)) throw error;
      await discoverReplicationSuccessor(deps, connectionId, error.lifetime);
      return [];
    } finally {
      logPublishPhases(deps, connectionId, clock, diagnose);
    }
  })();
  const chain = inFlightOf(deps.db);
  chain.set(connectionId, own);
  try {
    return await own;
  } finally {
    if (chain.get(connectionId) === own) chain.delete(connectionId);
  }
}

/** Publishes in flight, by database and connection (see `publishLog`). */
const inFlight = new WeakMap<
  object,
  Map<string, Promise<readonly PublishResult[]>>
>();
function inFlightOf(
  db: object,
): Map<string, Promise<readonly PublishResult[]>> {
  let chain = inFlight.get(db);
  if (!chain) inFlight.set(db, (chain = new Map()));
  return chain;
}

/** Optional compaction yields while any connection on the vault is publishing. */
export function logPublicationInFlight(deps: LocalSyncDeps): boolean {
  return (inFlight.get(deps.db)?.size ?? 0) > 0;
}

/** Attempt outcomes describe blocked work, never the caller's completion. */
const blockedOrder = [
  "deferred",
  "backoff",
  "discarded",
  "purged",
  "refused",
] as const;
async function recordBlocked(
  deps: LocalSyncDeps,
  id: string,
  results: readonly PublishResult[],
) {
  for (const result of results) {
    const rank = blockedOrder.indexOf(
      result.outcome as (typeof blockedOrder)[number],
    );
    if (rank < 0) continue;
    // Each row records its latest attempt. Severity orders rows at completion,
    // never attempts over time.
    await deps.db.batch([
      {
        sql: `UPDATE record_changes SET publish_blocked_reason=?
          WHERE connection_id=? AND stream=?
            AND seq > (SELECT publish_watermark FROM stream_state WHERE connection_id=? AND stream=?)
            AND ${ELIGIBLE_CHANGE}`,
        params: [result.outcome, id, result.stream, id, result.stream],
      },
      {
        sql: `UPDATE run_streams SET publish_blocked_reason=? WHERE stream=?
          AND run_id IN (SELECT r.run_id FROM runs r JOIN run_streams rs ON rs.run_id=r.run_id
            WHERE r.connection_id=? AND rs.stream=? AND ${PENDING_RUN})`,
        params: [result.outcome, result.stream, id, result.stream],
      },
    ]);
  }
}

/** Completion is read after all work, independently of the order of attempts. */
async function completedResults(
  deps: LocalSyncDeps,
  id: string,
  work: readonly PublicationWork[],
): Promise<PublishResult[]> {
  const [connection] = await deps.db.query<
    ConnectionRow & { control_state: string }
  >(
    "SELECT connector, ns, generation, control_state FROM connections WHERE connection_id=?",
    [id],
  );
  const deleting = connection
    ? await hasDeleteIntent(deps, connection.connector)
    : false;
  const log = await readLogState(deps, id);
  const remaining = await readPublicationWork(deps.db, id);
  const remainingByStream = new Map(remaining.map((row) => [row.stream, row]));
  const statuses = await readPublicationStatuses(
    deps.db,
    work.flatMap(({ runIds }) => runIds),
  );
  const changeReasonsByStream = await pendingChangeReasons(deps.db, id, work);
  const results: PublishResult[] = [];
  for (const item of work) {
    const rest = remainingByStream.get(item.stream);
    const streams = item.runIds.map((runId) =>
      statuses
        .get(runId)!
        .streams.find((stream) => stream.name === item.stream)!,
    );
    const changeReasons = changeReasonsByStream.get(item.stream) ?? [];
    const pending =
      changeReasons.length > 0 || streams.some((s) => s.state === "pending");
    const reasons = new Set([
      ...changeReasons,
      ...item.runIds
        .filter((_, i) => streams[i]!.state === "pending")
        .map((runId) => rest?.runReasons.get(runId)),
    ]);
    const blocked =
      [...blockedOrder].reverse().find((reason) => reasons.has(reason)) ??
      "deferred";
    const superseded = streams.some(
      (s) => s.state === "superseded" && !s.reason?.startsWith("replaced_by:"),
    );
    const runIds = item.runIds.filter(
      (_, i) => streams[i]!.publication !== undefined,
    );
    const evidence = streams
      .flatMap((s) => (s.publication ? [s.publication] : []))
      .sort((a, b) => b.version - a.version)[0];
    const hadWork = item.hadChanges || item.runIds.length > 0;
    const lifetimeEnded =
      item.lifetime !== connectionLifetime(deps.db, id) ||
      connection?.generation !== item.generation;
    const outcome = lifetimeEnded
      ? // A deleted connection adopted its tombstone: settled. A lifetime a
        // newer live generation replaced was not deleted: its work is owed
        // still, and the caller is told it is unconfirmed.
        connection?.control_state === "deleted"
        ? "purged"
        : "replaced"
      : deleting
        ? "deferred"
        : // A deleted connection owes nothing once its purge settled the work:
          // only a stream that still held work reports the purge.
          connection?.control_state === "deleted" && hadWork
          ? "purged"
          : pending
            ? blocked
            : superseded
              ? "discarded"
              : hadWork
                ? "published"
                : "noop";
    results.push({
      stream: item.stream,
      outcome,
      watermark: rest?.start ?? null,
      ...(outcome === "published" &&
        connection &&
        rest?.headDataHash && {
          publication: {
            connectionId: id,
            connector: connection.connector,
            ns: connection.ns,
            stream: item.stream,
            head: {
              version:
                evidence?.version ??
                log.refs.find((r) => r.dataHash === rest.headDataHash)
                  ?.position ??
                log.position,
              generation:
                evidence?.generation ??
                rest.headGeneration ??
                connection.generation,
              dataHash: evidence?.dataHash ?? rest.headDataHash,
            },
            watermark: evidence?.watermark ?? rest.start,
            runIds,
          },
        }),
    });
  }
  return results;
}

// Process-local lifecycle: uploading -> uploaded (commit unresolved) ->
// committed/refused. The uploaded state records whether a reply was ambiguous.
// A lifetime or basis change invalidates a candidate. An ambiguous commit must
// be reconciled before invalidation can release it; invalidated work never
// transfers or posts again. Only terminal, reconciled states leave the map.
type CandidateState =
  | { readonly kind: "uploading" }
  | { readonly kind: "uploaded"; readonly ambiguous: boolean }
  | { readonly kind: "committed" }
  | { readonly kind: "refused" }
  | { readonly kind: "invalidated"; readonly ambiguous: boolean };
type PendingCommit = { readonly candidate: Candidate; state: CandidateState };
type CandidateEvent =
  | "uploaded"
  | "ambiguous"
  | "committed"
  | "refused"
  | "invalidated"
  | "reconciled";
const pendingCommits = new WeakMap<object, Map<string, PendingCommit>>();
function pendingOf(db: object): Map<string, PendingCommit> {
  let pending = pendingCommits.get(db);
  if (!pending) pendingCommits.set(db, (pending = new Map()));
  return pending;
}
function isInvalidated(entry: PendingCommit): boolean {
  return entry.state.kind === "invalidated";
}
function hasAmbiguousCommit(entry: PendingCommit): boolean {
  return (
    (entry.state.kind === "uploaded" || entry.state.kind === "invalidated") &&
    entry.state.ambiguous
  );
}
function transition(entry: PendingCommit, event: CandidateEvent): void {
  const state = entry.state;
  if (event === "invalidated") {
    entry.state = { kind: "invalidated", ambiguous: hasAmbiguousCommit(entry) };
  } else if (event === "reconciled" && state.kind === "committed") {
    return;
  } else if (
    event === "reconciled" &&
    (state.kind === "uploaded" || state.kind === "invalidated")
  ) {
    entry.state = { kind: state.kind, ambiguous: false };
  } else if (event === "uploaded" && state.kind === "uploading") {
    entry.state = { kind: "uploaded", ambiguous: false };
  } else if (event === "ambiguous" && state.kind === "uploaded") {
    entry.state = { kind: "uploaded", ambiguous: true };
  } else if (
    event === "committed" &&
    (state.kind === "uploaded" || state.kind === "committed")
  ) {
    entry.state = { kind: "committed" };
  } else if (
    event === "refused" &&
    state.kind === "uploaded" &&
    !state.ambiguous
  ) {
    entry.state = { kind: "refused" };
  } else {
    throw new Error(
      `publish: invalid candidate transition ${state.kind} -> ${event}`,
    );
  }
}
async function releaseCandidate(
  pending: Map<string, PendingCommit>,
  id: string,
  entry: PendingCommit,
) {
  if (
    hasAmbiguousCommit(entry) ||
    entry.state.kind === "uploading" ||
    entry.state.kind === "uploaded"
  )
    throw new Error("publish: cannot release an unsettled candidate");
  pending.delete(id);
  await entry.candidate.discard();
}
async function invalidateExpiredCandidate(
  held: LocalSyncDeps,
  id: string,
  entry: PendingCommit,
) {
  const [row] = await held.db.query<{
    generation: number;
    control_state: string;
  }>(
    "SELECT generation, control_state FROM connections WHERE connection_id = ?",
    [id],
  );
  if (
    entry.candidate.lifetime !== connectionLifetime(held.db, id) ||
    !row ||
    row.generation !== entry.candidate.generation ||
    // A first save's control row is created by its commit, so its connection
    // is still absent here; it is active once another path (an apply after a
    // lost reply) has seen the row. Either way the candidate stands.
    !(entry.candidate.createControl
      ? row.control_state === "absent" || row.control_state === "active"
      : row.control_state === "active") ||
    (await hasDeleteIntent(held, entry.candidate.connector))
  )
    transition(entry, "invalidated");
}

/** Whether the candidate's lifetime ended, judged under the connection queue. */
async function expiredUnderQueue(
  deps: LocalSyncDeps,
  connectionId: string,
  entry: PendingCommit,
): Promise<boolean> {
  return deps.queue.run(connectionId, "publish", async () => {
    await invalidateExpiredCandidate(
      insideQueue(deps, connectionId),
      connectionId,
      entry,
    );
    return isInvalidated(entry);
  });
}

/**
 * Prepare and retain once under the connection's turn. Future passes look up
 * the exact slot before attempting any transfer or submission.
 */
interface CutoverAttemptReplacement {
  readonly attemptId: string;
  readonly suppressionCount: number;
}

async function retainReplicatedCandidate(
  held: LocalSyncDeps,
  id: string,
  candidate: Candidate,
  writer: StreamLogReplicationWriter,
  head: ControlRead,
  predecessor: StreamLogAttempt["predecessor"],
  assertLive?: CheckPublicationFence,
  seedBasis?: StreamLogCutover | null,
  replacement?: CutoverAttemptReplacement,
): Promise<StreamLogAttempt | null> {
  const scope = logScope(candidate.connector, candidate.ns);
  const control = controlScope(candidate.connector, candidate.ns);
  const zero = `0x${"0".repeat(64)}`;
  const spool = openSpool(held.db, id);
  try {
    const metadata = {
      ...candidate.metadata,
      v: 3 as const,
      cipherSha256: ciphertextSha256(candidate.cipher),
      sizeBytes: candidate.cipher.length,
    };
    const metadataHash = await streamLogMetadataHash(
      metadata,
      held.streamCrypto,
    );
    const row: SignedBatchRow = {
      scope,
      dataHash: candidate.dataHash,
      metadataHash,
      metadata,
      expectedVersion: String(candidate.position),
      signature: await held.signer.signAddData({
        ownerAddress: held.ownerAddress,
        scope,
        dataHash: candidate.dataHash,
        metadataHash,
        expectedVersion: BigInt(candidate.position),
      }),
      ...(candidate.position === 1
        ? { expectedHeadAbsent: true }
        : candidate.prevHash
          ? { expectedHeadDataHash: candidate.prevHash }
          : {}),
    };
    const keyCheck = await deriveKeyCheck(held.keys.namespaceHmac);
    const hashes = await controlHashes(keccakOf(held.streamCrypto), keyCheck);
    const creation = candidate.createControl
      ? [await controlCreation(held, control, hashes)]
      : [];
    const slot = {
      scope,
      position: candidate.position,
      generation: candidate.generation,
      owner: held.ownerAddress,
    };
    const cutover =
      seedBasis === undefined ? await writer.cutover?.(slot) : seedBasis;
    const attempt: StreamLogAttempt = {
      ...slot,
      ...(cutover && { cutover }),
      attemptId: attemptId(),
      predecessor,
      suppressionCount: await suppressionCount(held, id),
      control: {
        scope: control,
        position: head.found ? head.version : 0,
        dataHash: head.found ? head.dataHash : zero,
        metadataHash: head.found ? head.metadataHash : zero,
      },
      request: {
        ownerAddress: held.ownerAddress,
        rows: [...creation, row],
        requires: [],
      },
    };
    checkBatchRoom(batchBounds(held.registry), attempt.request);
    await spool.add(metadata.cipherSha256.slice(2), candidate.cipher);
    if (!held.replication?.custody)
      await spoolAttachments(held, candidate.attachments, ({ key }, bytes) =>
        spool.add(key, bytes),
      );
    const wireBody = await writer.prepareBody?.(attempt);
    const prepared =
      wireBody === undefined ? attempt : { ...attempt, wireBody };
    await assertLive?.();
    const completion = await candidateAcknowledgements(
      held,
      seedBasis ? control : id,
      candidate,
      "history",
    );
    const retain = async () => {
      await retainAttempt(
        held.db,
        id,
        prepared,
        [...candidate.objects, ...spool.objects()],
        completion,
        {
          runCoverage: candidate.runCoverage,
          seedReport: candidate.seedReport,
          ...(replacement && {
            replaceCutoverAttemptId: replacement.attemptId,
          }),
        },
      );
      return prepared;
    };
    if (!replacement) return await retain();
    // Until the new attempt and its object/completion closure are durable,
    // keep the stale attempt as the restart record. Suppression or a pending
    // delete can still supersede the replacement plan.
    return await withDeletePublicationFence(
      held.db,
      candidate.connector,
      async () => {
        await assertLive?.();
        if (
          !seedBasis ||
          prepared.suppressionCount !== replacement.suppressionCount ||
          (await suppressionCount(held, id)) !== replacement.suppressionCount ||
          (await hasDeleteIntent(held, candidate.connector)) ||
          (await readAttempt(held.db, id))?.attemptId !==
            replacement.attemptId ||
          (await attemptRefusal(held.db, id)) !== null ||
          !(await writer.canSubmit(prepared))
        )
          return null;
        return retain();
      },
    );
  } finally {
    await spool.discard();
  }
}

/** Seal a position-one seed with the ordinary planner. Cutover supplies a
 * verified legacy basis. Reconnect plans against a fresh, empty connection.
 */
export async function prepareSeedAttempt(
  held: LocalSyncDeps,
  id: string,
  ns: string,
  cutover?: StreamLogCutover,
  assertLive?: CheckPublicationFence,
  replacement?: CutoverAttemptReplacement,
): Promise<StreamLogAttempt | null> {
  const writer = held.replication?.writer;
  if (!writer) return null;
  if (held.stampClock.now() === null) {
    if (held.registry.refreshStampClock)
      await held.registry.refreshStampClock();
    else await held.registry.read(id);
  }
  const turn = await snapshotRound(held, id, openPhases(held), { ns });
  if (turn.kind !== "candidate") return null;
  try {
    return await retainReplicatedCandidate(
      held,
      id,
      turn.candidate,
      writer,
      { found: false },
      null,
      assertLive,
      cutover ?? null,
      replacement,
    );
  } finally {
    await turn.candidate.discard();
  }
}

/** Recreate the exact immutable object closure before attempting registration. */
export async function uploadSeedAttempt(
  deps: LocalSyncDeps,
  id: string,
  attempt: StreamLogAttempt,
  assertLive?: CheckPublicationFence,
): Promise<void> {
  const custody = logCustody(deps, attempt.scope);
  if (!custody) throw new Error("Replication lifetime custody is unavailable");
  const objects = await attemptObjects(deps.db, id);
  if (!objects.length)
    throw new Error("Replication seed lacks retained objects");
  await putSpooled(deps, attempt.scope, objects, false, assertLive, custody);
}

/** Drop a retained attempt that the signed head or a pending owner delete
 * supersedes. Nothing durable is lost: its rows are replanned from local state. */
async function dropAttempt(deps: LocalSyncDeps, id: string, attemptId: string) {
  const parsed = parseScope(id);
  if (parsed?.kind !== "control") return;
  await deps.queue.run(id, "publish", () =>
    withDeletePublicationFence(deps.db, parsed.connector, async () => {
      if ((await readAttempt(deps.db, id))?.attemptId === attemptId)
        await deps.db.batch(clearAttempt(id));
    }),
  );
}

async function publishReplicated(
  deps: LocalSyncDeps,
  replication: StreamLogReplicationEvidence,
  id: string,
  clock: PhaseClock,
  assertLive?: CheckPublicationFence,
  replanned = false,
): Promise<readonly PublishResult[] | undefined> {
  const applyAccepted = async () => {
    await assertLive?.();
    return applyConnection(
      assertLive ? { ...deps, replicationApplyFence: assertLive } : deps,
      id,
    );
  };
  const heldAttempt = await deps.queue.run(id, "publish", async () => {
    await assertLive?.();
    const held = insideQueue(deps, id);
    const parsed = parseScope(id);
    if (parsed?.kind !== "control") return null;
    const prior = await withDeletePublicationFence(
      held.db,
      parsed.connector,
      () => discardSuppressedUnsubmittedAttempt(held.db, id),
    );

    if (prior) return prior;
    if (deps.cutover && (await readLogState(deps, id)).position === 0)
      return null;
    if (!replication.writer || !(await publicationClockReady(held, id)))
      return null;
    const turn = await snapshotRound(held, id, clock);
    if (turn.kind !== "candidate") return null;
    const { candidate } = turn;
    const control = controlScope(candidate.connector, candidate.ns);
    try {
      const head = await held.registry.read(control);
      const predecessor = await assertCertifiedBase(
        held.db,
        id,
        candidate.generation,
        candidate.state,
      );
      if (
        candidate.createControl
          ? head.found
          : !head.found ||
            head.deleted ||
            head.version !== candidate.generation ||
            head.dataHash.toLowerCase() !== candidate.controlDataHash
      )
        return null;
      return await retainReplicatedCandidate(
        held,
        id,
        candidate,
        replication.writer,
        head,
        predecessor,
        assertLive,
      );
    } finally {
      await candidate.discard();
    }
  });
  if (!heldAttempt) return undefined;
  const selected = await replication.readSlot(
    heldAttempt,
    heldAttempt.attemptId,
  );
  if (selected.kind === "receipt") {
    const receipt = selected.receipt;
    if (
      !logMember(receipt, heldAttempt, replication.environment) ||
      !(await replication.verifyReceipt(receipt))
    )
      return undefined;
    if (
      receipt.disposition ||
      (!selected.retryable && receiptMatchesAttempt(receipt, heldAttempt))
    ) {
      await applyAccepted();
      return undefined;
    }
    if (!selected.retryable || !receiptMatchesAttempt(receipt, heldAttempt))
      return undefined;
  }
  const writer = replication.writer;
  if (!writer || selected.kind === "unknown") return undefined;
  // An empty slot read cannot fence an older request that is still in flight.
  // The Gateway's signed head can: once the head is past the attempt's
  // predecessor, the attempt can never be admitted, so it is dropped and the
  // next pass replans from local state. When the head has not moved and an
  // owner delete arrived after the attempt was planned, the delete goes first:
  // the retained attempt is dropped and the replan, which applies the
  // suppression, takes the slot. Either request can still win a race at the
  // Gateway. A stale winner is then applied with the suppression still in
  // force and the delete takes the next slot.
  // A retryable own receipt is an empty slot the Gateway released (its row
  // failed): the same rules apply, or a delete behind it waits forever.
  if (
    selected.kind === "absent" ||
    (selected.kind === "receipt" && selected.retryable)
  ) {
    const fate = await readAttemptFate(replication, heldAttempt);
    const deleted =
      (await suppressionCount(deps, id)) !== heldAttempt.suppressionCount;
    if (fate.kind === "moved" || (fate.kind === "unmoved" && deleted)) {
      await dropAttempt(deps, id, heldAttempt.attemptId);
      // One replan per pass; a head that keeps moving is the next pass's.
      return replanned
        ? undefined
        : publishReplicated(deps, replication, id, clock, assertLive, true);
    }
    if (fate.kind === "unknown" && deleted) {
      // Waiting is right while the Gateway is unreachable. It is also what a
      // device clock more than a minute off the Gateway's causes: the signed
      // head fails its freshness check. Say so, or the delete waits unseen.
      deps.logger.warn(
        { connectionId: id },
        "A pending owner delete is waiting for a verifiable Gateway head; check the Gateway and this device's clock",
      );
      return undefined;
    }
  }
  if ((await attemptRefusal(deps.db, id)) !== null) return undefined;
  if ((await suppressionCount(deps, id)) !== heldAttempt.suppressionCount)
    return undefined;
  const [connection] = await deps.db.query<{
    connector: string;
    generation: number;
  }>("SELECT connector,generation FROM connections WHERE connection_id=?", [
    id,
  ]);
  if (
    !connection ||
    connection.generation !== heldAttempt.generation ||
    (await hasDeleteIntent(deps, connection.connector)) ||
    !(await writer.canSubmit(heldAttempt))
  )
    return undefined;

  try {
    const objects = await attemptObjects(deps.db, id);
    if (objects.length === 0) return undefined;
    await assertLive?.();
    await clock.time("segment-put", () =>
      putSpooled(
        deps,
        heldAttempt.scope,
        objects,
        false,
        assertLive,
        logCustody(deps, heldAttempt.scope),
      ),
    );
    await clock.time("registry-commit", () =>
      withDeletePublicationFence(deps.db, connection.connector, async () => {
        await assertLive?.();
        if (
          (await hasDeleteIntent(deps, connection.connector)) ||
          (await suppressionCount(deps, id)) !== heldAttempt.suppressionCount ||
          !(await writer.canSubmit(heldAttempt))
        )
          return;
        const current = await readAttempt(deps.db, id);
        if (current?.attemptId !== heldAttempt.attemptId) return;
        await assertLive?.();
        const controller = new AbortController();
        let unwatch: (() => void) | undefined;
        const interrupted = new Promise<never>((_resolve, reject) => {
          unwatch = onDeletePublicationGraceExpired(
            deps.db,
            connection.connector,
            () => {
              const error = new RegistryLogDeleteInterrupted(
                "replication interrupted for a waiting delete",
              );
              controller.abort(error);
              reject(error);
            },
          );
        });
        try {
          await Promise.race([
            submitRetainedAttempt(deps.db, id, () =>
              writer.submit(heldAttempt, controller.signal),
            ),
            interrupted,
          ]);
        } finally {
          unwatch?.();
        }
      }),
    );
    // A successful submit is only a wake. Apply verifies the independent
    // acceptance before crediting a preview, or finality before moving floors.
    await applyAccepted();
  } catch (error) {
    // The Gateway says this request can never fit its lock budget. Keeping it
    // would resend it forever, so drop it and surface the refusal.
    // A 413 is dropped the same way: parked, it would never publish again,
    // even once the limit is raised. The refusal is rethrown below.
    if (
      error instanceof RegistryBatchLockLimitError ||
      (error instanceof GatewayPublicationRefusedError &&
        error.code === "request-too-large")
    )
      await dropAttempt(deps, id, heldAttempt.attemptId);
    if (!(
      error instanceof AmbiguousRegistryReplyError ||
      error instanceof StorageDeferredError ||
      error instanceof SpooledObjectGoneError
    ))
      throw error;
    if (error instanceof AmbiguousRegistryReplyError)
      deps.logger.warn(
        { connectionId: id, error: String(error) },
        "Replication submission is pending; the same request is retried",
      );
  }
  return undefined;
}

async function publishRounds(
  deps: LocalSyncDeps,
  connectionId: string,
  clock: PhaseClock,
  assertLive?: CheckPublicationFence,
): Promise<readonly PublishResult[] | undefined> {
  const record = (list: readonly PublishResult[]) =>
    recordBlocked(deps, connectionId, list);
  let attempts = 0;
  const pending = pendingOf(deps.db);
  for (;;) {
    if (!(await publicationClockReady(deps, connectionId))) {
      await record(await backoff(deps, connectionId));
      break;
    }
    let retained = pending.get(connectionId);
    if (retained) {
      const entry = retained;
      const recovered = await deps.queue.run(
        connectionId,
        "publish",
        async () => {
          if (assertLive) await assertLive();
          const held = insideQueue(deps, connectionId);
          await invalidateExpiredCandidate(held, connectionId, entry);
          if (hasAmbiguousCommit(entry) || entry.state.kind === "committed")
            return reconcileCandidate(held, connectionId, entry);
          if (
            !isInvalidated(entry) &&
            (await basisOf(
              held,
              connectionId,
              entry.candidate.planned,
              await readLogState(held, connectionId),
            )) !== entry.candidate.basis
          )
            transition(entry, "invalidated");
          return null;
        },
      );
      if (recovered) await record(recovered);
      if (
        entry.state.kind === "invalidated" ||
        entry.state.kind === "committed" ||
        entry.state.kind === "refused"
      ) {
        await releaseCandidate(pending, connectionId, entry);
        retained = undefined;
      }
    }
    const turn: Snapshot = retained
      ? { kind: "candidate", candidate: retained.candidate }
      : await clock.time("snapshot", () =>
          deps.queue.run(connectionId, "publish", async () => {
            if (assertLive) await assertLive();
            const held = insideQueue(deps, connectionId);
            return snapshotRound(held, connectionId, clock);
          }),
        );
    if (turn.kind === "done") {
      // Bytes that arrived after their records were published still go up.
      if (turn.attachments && turn.attachments.length > 0) {
        const attachments = turn.attachments;
        await clock.time("attachments", () => uploadBlobs(deps, attachments));
      }
      await record(turn.results);
      break;
    }
    if (turn.kind === "retry") {
      if (++attempts >= MAX_ATTEMPTS) {
        await record(await backoff(deps, connectionId));
        break;
      }
      continue;
    }
    const { candidate } = turn;
    const transfer: PendingCommit = retained ?? {
      candidate,
      state: { kind: "uploading" },
    };
    pending.set(connectionId, transfer);
    // TRANSFER: no slot. Objects are content addressed and authorize nothing
    // until the registry commit, so nothing orders one PUT before another:
    // the attachments, the snapshot parts and the segment that names them go
    // at once and the commit waits for all of them. The commit's one
    // dependency is the objects it names.
    const scope = logScope(candidate.connector, candidate.ns);
    try {
      if (transfer.state.kind === "uploading") {
        await allTransferred([
          candidate.attachments.length > 0
            ? clock.time("attachments", () =>
                uploadBlobs(deps, candidate.attachments),
              )
            : undefined,
          clock.time("segment-put", () =>
            allTransferred([
              putSpooled(
                deps,
                scope,
                candidate.objects,
                retained !== undefined || attempts > 0,
              ),
              putIfMissing(
                deps,
                `${scope}/${candidate.blobName}`,
                candidate.cipher,
                retained !== undefined || attempts > 0,
              ),
            ]),
          ),
        ]);
        transition(transfer, "uploaded");
      }
    } catch (error) {
      // Storage kept refusing past its retry budget. Nothing is wrong with the
      // data: nothing was committed, so the changes stay queued and the next
      // cycle sends them again.
      // A purge deletes the spool while uploads are blocked: the next read
      // finds nothing. If the candidate's lifetime ended, it is stale and the
      // next turn releases it; a spool missing under a live lifetime is a fault.
      if (
        error instanceof SpooledObjectGoneError &&
        (await expiredUnderQueue(deps, connectionId, transfer))
      )
        continue;
      if (!(error instanceof StorageDeferredError)) throw error;
      deps.logger.info(
        { connectionId, error: error.message },
        "stream sync: storage unavailable, publish left in the queue",
      );
      await record(await backoff(deps, connectionId));
      break;
    }

    let committed: Committed;
    try {
      committed = await clock.time("commit", () =>
        deps.queue.run(connectionId, "publish", () =>
          commitRound(
            insideQueue(deps, connectionId),
            connectionId,
            transfer,
            clock,
            assertLive,
          ),
        ),
      );
    } catch (error) {
      if (error instanceof RegistryStampAheadError) {
        await deps.queue.run(connectionId, "publish", async () => {
          const held = insideQueue(deps, connectionId);
          await reconcileBeforeRefusal(held, connectionId, transfer);
          await invalidateExpiredCandidate(held, connectionId, transfer);
          if (isInvalidated(transfer) || transfer.state.kind === "committed")
            return;
          await holdPublicationClock(
            held,
            connectionId,
            candidate.generation,
            candidate.metadata.maxRunStamp,
            error.registryTimeMs,
          );
        });
        // Retain the immutable candidate and all pending run stamps. Polling
        // retries after an authority sample; this loop yields immediately.
        await record(await backoff(deps, connectionId));
        break;
      }
      if (
        (error instanceof RegistryRefusedError ||
          error instanceof RegistryBatchRouteMissingError) &&
        transfer.state.kind === "uploaded" &&
        !hasAmbiguousCommit(transfer)
      ) {
        transition(transfer, "refused");
        await releaseCandidate(pending, connectionId, transfer);
      }
      throw error;
    }
    if (committed.kind === "interrupted") return committed.results;
    await releaseCandidate(pending, connectionId, transfer);
    if (committed.kind === "retry") {
      if (++attempts >= MAX_ATTEMPTS) {
        await record(await backoff(deps, connectionId));
        break;
      }
      continue;
    }
    await record(committed.results);
    attempts = 0;
    if (!committed.more) break;
  }
  return undefined;
}

/**
 * Probe retries only. Storage must publish complete objects atomically:
 * existence proves the whole immutable object is available.
 */
async function putIfMissing(
  deps: LocalSyncDeps,
  key: string,
  bytes: Uint8Array,
  checkExisting: boolean,
) {
  if (!checkExisting || !(await deps.blobs.exists(key)))
    await deps.blobs.put(key, bytes);
}

/**
 * Put the spooled objects, `PARTS_IN_FLIGHT` at a time. An object is read from
 * the spool when its put starts and is not held after it ends, so the memory
 * of the transfer is the pool's, whatever the size of the log. After a
 * failure no put starts, and the ones in flight end before this returns.
 */
async function putSpooled(
  deps: LocalSyncDeps,
  scope: string,
  objects: readonly SpooledObject[],
  checkExisting: boolean,
  assertLive?: CheckPublicationFence,
  custody?: LifetimeCustodyPort,
): Promise<void> {
  let next = 0;
  let failure: { readonly reason: unknown } | undefined;
  const worker = async () => {
    while (!failure && next < objects.length) {
      const object = objects[next++]!;
      try {
        const key = object.name.includes("/")
          ? object.name
          : `${scope}/${object.name}`;
        if (!custody && checkExisting && (await deps.blobs.exists(key)))
          continue;
        const bytes = await object.read();
        await assertLive?.();
        if (custody) {
          const digest = object.name.startsWith("k-")
            ? object.name.slice(2)
            : object.name;
          if (!/^[0-9a-f]{64}$/.test(digest))
            throw new Error(
              "Replication ciphertext object has no digest address",
            );
          await uploadInventoriedCiphertext(
            deps.db,
            custodyLifetime(scope),
            digest,
            () =>
              custody.create(
                { cipherSha256: `0x${digest}`, sizeBytes: object.bytes },
                bytes,
              ),
          );
        } else await deps.blobs.put(key, bytes);
      } catch (reason) {
        failure ??= { reason };
      }
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(PARTS_IN_FLIGHT, objects.length) }, worker),
  );
  if (failure) throw failure.reason;
}

// A failed transfer must not leave another PUT running into the next retry.
async function allTransferred(
  transfers: readonly (Promise<unknown> | undefined)[],
) {
  const results = await Promise.allSettled(transfers);
  const failed = results.find((r) => r.status === "rejected");
  if (failed) throw failed.reason;
}

async function backoff(
  deps: LocalSyncDeps,
  connectionId: string,
): Promise<PublishResult[]> {
  const streams = await deps.db.query<{ stream: string }>(
    "SELECT stream FROM stream_state WHERE connection_id = ? ORDER BY stream",
    [connectionId],
  );
  return streams.map(({ stream }) => ({
    stream,
    outcome: "backoff" as const,
    watermark: null,
  }));
}

const chunked = <T>(items: readonly T[], size: number): T[][] => {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size)
    out.push(items.slice(i, i + size));
  return out;
};

/**
 * What this process already warned about, by database and connection: a held
 * stream's warned state, so one held state warns once however many publish
 * passes meet it.
 */
const heldWarnings = new WeakMap<object, Map<string, Map<string, string>>>();
function warnedHolds(db: object, connectionId: string): Map<string, string> {
  let byConnection = heldWarnings.get(db);
  if (!byConnection) heldWarnings.set(db, (byConnection = new Map()));
  let streams = byConnection.get(connectionId);
  if (!streams) byConnection.set(connectionId, (streams = new Map()));
  return streams;
}

function groupByStream<T extends { stream: string }>(
  rows: readonly T[],
): Map<string, T[]> {
  const grouped = new Map<string, T[]>();
  for (const row of rows) {
    let group = grouped.get(row.stream);
    if (!group) grouped.set(row.stream, (group = []));
    group.push(row);
  }
  return grouped;
}

async function snapshotRound(
  held: LocalSyncDeps,
  connectionId: string,
  clock: PhaseClock,
  seed?: { readonly ns: string },
): Promise<Snapshot> {
  const [connection] = await held.db.query<
    ConnectionRow & { control_state: string }
  >(
    "SELECT connector, ns, generation, control_state FROM connections WHERE connection_id = ?",
    [connectionId],
  );
  if (!connection)
    throw new Error(`publish: unknown connection ${connectionId}`);
  const streams = await held.db.query<StreamRow>(
    `SELECT s.stream, s.primary_key, s.key_types, s.profile_key, s.profile_version, s.complete,
            (SELECT k.complete FROM log_carry_streams k
              WHERE k.connection_id = s.connection_id AND k.stream = s.stream) AS carry_complete,
            s.floor_version, s.floor_o, s.floor_r, s.last_delete_version,
            s.head_version, s.head_generation, s.head_data_hash, s.publish_watermark,
            v.complete AS published_complete, v.primary_key AS published_primary_key,
            v.profile_key AS published_profile_key,
            v.profile_version AS published_profile_version
       FROM stream_state s
       LEFT JOIN stream_versions v
         ON v.connection_id = s.connection_id AND v.stream = s.stream
        AND v.version = s.head_version
      WHERE s.connection_id = ? ORDER BY s.stream`,
    [connectionId],
  );
  const all = (outcome: PublishResult["outcome"]): Snapshot => ({
    kind: "done",
    results: streams.map(({ stream }) => ({
      stream,
      outcome,
      watermark: null,
    })),
  });
  if (await isRetired(held.db, connectionId)) return all("deferred");
  if (await hasDeleteIntent(held, connection.connector)) return all("deferred");
  if (streams.length === 0 && !seed) return { kind: "done", results: [] };
  const keyCheck = await deriveKeyCheck(held.keys.namespaceHmac);
  const hashes = await controlHashes(keccakOf(held.streamCrypto), keyCheck);

  // Control. A connection this device already holds as active is confirmed by
  // the commit's own condition; only an unknown one is read here. A first
  // save creates the row with its commit.
  const controlDataHash = hashes.activeData;
  let createControl = false;
  if (connection.control_state !== "active") {
    const { result: settled } = await clock.time("control", () =>
      establishControl(held, connectionId, connection, hashes),
    );
    if (settled === "create") createControl = true;
    else if (settled !== "active") return all(settled);
  }
  if (
    await discardForeignLifetimeRuns(held, connectionId, connection.generation)
  ) {
    await applyConnection(held, connectionId);
    return { kind: "retry" };
  }
  await held.db.batch([
    ...(createControl ? [] : [markControlActive(connectionId, connection)]),
    {
      sql: "UPDATE runs SET generation=? WHERE connection_id=? AND generation IS NULL AND state='ended'",
      params: [connection.generation, connectionId],
    },
  ]);

  const planStart = clock.now();
  const log = await readLogState(held, connectionId);
  // A connection with no log yet starts it with everything this device holds
  // (a device that applied a log first seeded when it did, `applyLog`).
  const seeded =
    log.position === 0
      ? await seedFromRecords(held, connectionId)
      : new Set<string>();
  // These reads are inside the connection slot, after control repair and
  // generation binding. Re-read the basis and delete fences at commit.
  const fenced = groupByStream(await readFencedRuns(held, connectionId));
  const runs = groupByStream(await retainedRuns(held, connectionId));
  const windows = new Map(
    (
      await held.db.query<{
        stream: string;
        watermark: number;
        has_changes: number;
        has_untyped_deletes: number;
      }>(
        `SELECT s.stream,
          COALESCE((SELECT MAX(seq) FROM record_changes
            WHERE connection_id=s.connection_id AND stream=s.stream), s.publish_watermark) AS watermark,
          EXISTS(SELECT 1 FROM record_changes
            WHERE connection_id=s.connection_id AND stream=s.stream
              AND seq>s.publish_watermark AND ${ELIGIBLE_CHANGE}) AS has_changes,
          EXISTS(SELECT 1 FROM record_changes
            WHERE connection_id=s.connection_id AND stream=s.stream
              AND seq>s.publish_watermark AND op='remove' AND explicit_delete=1
              AND pk_values IS NULL) AS has_untyped_deletes
        FROM stream_state s WHERE s.connection_id=?`,
        [connectionId],
      )
    ).map((row) => [row.stream, row]),
  );
  const inputs = [];
  for (const row of streams) {
    const { stream } = row;
    if (
      await discardFencedRuns(
        held,
        connectionId,
        stream,
        fenced.get(stream) ?? [],
      )
    ) {
      await applyConnection(held, connectionId);
      return { kind: "retry" };
    }
    const seedsPurged =
      connection.generation !== 1 &&
      (await excludeSeedsIfAny(held, connectionId, stream));
    // The plan's base is what the log last said, not what the run's end wrote.
    const published = asPublished(row);
    const plan = planStream(
      connection,
      stream,
      published,
      null,
      row.head_version,
      row.head_data_hash,
      runs.get(stream) ?? [],
    );
    if (plan.refused) {
      await unwriteRefusedRun(held, {
        connectionId,
        stream,
        runId: plan.refused.runId,
        reason: plan.refused.reason,
      });
      await applyConnection(held, connectionId);
      return { kind: "retry" };
    }
    let {
      watermark,
      has_changes: hasChanges,
      has_untyped_deletes: hasUntypedDeletes,
    } = windows.get(stream)!;
    // Purging stale seeds can add a change even though that change is not
    // eligible to publish. Include it in the acknowledgement watermark.
    if (seedsPurged) {
      hasUntypedDeletes = 1;
      const [wRow] = await held.db.query<{ w: number | null }>(
        "SELECT MAX(seq) AS w FROM record_changes WHERE connection_id = ? AND stream = ?",
        [connectionId, stream],
      );
      watermark = wRow?.w ?? row.publish_watermark;
      hasChanges = Number(
        await hasChangedKeys(
          held.db,
          connectionId,
          stream,
          row.publish_watermark,
          watermark,
        ),
      );
    }
    inputs.push({ row, plan, watermark, hasChanges, hasUntypedDeletes });
  }
  const omissionStreams = await streamsWithOmissions(
    held,
    connectionId,
    inputs.flatMap(({ row, plan }) =>
      plan.replaceBelow && !plan.deferred
        ? [{ stream: row.stream, cutoff: plan.replaceBelow }]
        : [],
    ),
  );
  const planned: Planned[] = [];
  const partTarget = held.partTargetBytes ?? DEFAULT_PART_TARGET_BYTES;
  // Reserve the protocol head allowance for signed references and stream metadata.
  const target = seed ? PART_LIMIT_BYTES - HEAD_LIMIT_BYTES : partTarget;
  const outputNs = seed?.ns ?? connection.ns;
  const scope = logScope(connection.connector, outputNs);
  // The sealed objects this round uploads wait on disk, not in the candidate:
  // the pieces of a body larger than the part target are sealed into the spool
  // as the planner selects the record, and the round keeps its reference. A
  // process that ended mid-round left rows nothing refers to; they are gone
  // when the file opens (`log-scratch.ts`).
  const spool = openSpool(held.db, connectionId);
  const keyPieces = held.replication
    ? connectionKeyPieces(held, scope)
    : undefined;
  const keySize = keyPieces?.encodedSize ?? inlineKeySize;
  const keyTypesByStream = new Map(
    inputs.map(({ row }) => [row.stream, row.key_types]),
  );
  const primaryKeys = new Map(
    inputs.map(({ row }) => [
      row.stream,
      JSON.parse(row.primary_key) as string[],
    ]),
  );
  let discardPrepared: (() => Promise<void>) | undefined;
  const discard = async () => {
    try {
      await discardPrepared?.();
    } finally {
      await spool.discard();
    }
  };
  let handedOver = false;
  try {
    let budget = 0;
    let first = true;
    /**
     * The operation as the segment will carry it. An upsert whose body is larger
     * than the part target goes out of line at once (`log-bodies.ts`): its pieces
     * are sealed into the spool, and the round holds the reference, not the body.
     * Its size was counted before (`opSize`), so the round's budget is unchanged.
     */
    const spill = async (op: LogOperation): Promise<WireOperation> => {
      if (op.kind !== "upsert") return op;
      const key = keyPieces
        ? (primaryKeyValues(op.value, primaryKeys.get(op.stream)!) as LogKey)
        : undefined;
      const keyRef =
        key && keyPieces?.needsPieces(key)
          ? await keyPieces.write(key, spool.add)
          : undefined;
      if (!keyRef && JSON.stringify(op.value).length <= partTarget) return op;
      const out = await putBodiesOutOfLine(
        held,
        scope,
        [op],
        partTarget,
        !!keyRef,
      );
      for (const piece of out.pieces) await spool.add(piece.name, piece.cipher);
      const wire = out.ops[0]!;
      return wire.kind === "upsert-ref" && keyRef ? { ...wire, keyRef } : wire;
    };
    // Streams this pass holds back, and streams it did not examine for it.
    const heldNow = new Set<string>();
    const unexamined = new Set<string>();
    eachStream: for (const {
      row,
      plan,
      watermark,
      hasChanges,
      hasUntypedDeletes,
    } of inputs) {
      const { stream } = row;
      const published = asPublished(row);
      const base: Planned = {
        stream,
        local: row,
        plan,
        watermark,
        ack: watermark,
        included: false,
        rest: false,
        operations: [],
        meta: null,
        runIds: plan.steps.map((step) => step.runId),
        replace: null,
        replacing: null,
        omitting: null,
        omitted: [],
        bytes: 0,
        cursor: null,
      };
      if (plan.deferred) {
        unexamined.add(stream);
        planned.push({ ...base, ack: row.publish_watermark });
        continue;
      }
      // The stream's local head stands for the log's last segment that touched
      // it (see `applySegmentOperations`): a replacing run applies only if no
      // segment touched the stream since the run began.
      const replace = plan.replaceBelow ?? null;
      const omitted =
        replace && omissionStreams.has(stream)
          ? await omittedBy(
              held,
              connectionId,
              stream,
              plan.finalHead?.primaryKey ?? JSON.parse(row.primary_key),
              replace,
            )
          : [];
      // The changed keys are read a page at a time, in the order they changed:
      // a round takes a segment's worth and stops.
      const pages = () =>
        changedKeyPages(
          held.db,
          connectionId,
          stream,
          row.publish_watermark,
          watermark,
        );
      // A stream with no head yet (a first collection that publishes while it
      // collects) is described by its local state.
      // A carried stream is owed as complete even if it holds no record.
      const owesCompleteness =
        row.carry_complete === 1 &&
        plan.steps.length === 0 &&
        plan.finalHead?.complete !== true;
      const head: PlanHead | null =
        plan.finalHead ??
        (hasChanges || owesCompleteness
          ? {
              generation: row.head_generation ?? connection.generation,
              primaryKey: JSON.parse(row.primary_key),
              profile: {
                key: row.profile_key ?? connection.connector,
                version: row.profile_version ?? row.floor_version ?? "0",
              },
              // A seeded stream is what this device holds, head and all: its
              // completeness is its own. A carried fold has no head either:
              // it is complete as the fold it carries is, on the round that
              // closes it (below). Other changes with no run to describe them
              // belong to a first collection that is still filling.
              complete:
                row.carry_complete !== null
                  ? row.carry_complete === 1
                  : seeded.has(stream) && row.complete === 1,
            }
          : null);
      const metaChanged =
        head !== null &&
        (row.head_version === 0 ||
          !sameHead(head, {
            generation: row.head_generation ?? head.generation,
            primaryKey: JSON.parse(published.primary_key),
            profile: {
              key: published.profile_key ?? connection.connector,
              version: published.profile_version ?? "0",
            },
            complete: published.complete === 1,
          }));
      const metaPublishes =
        owesCompleteness ||
        (metaChanged && plan.steps.some((s) => s.decision.kind === "publish"));
      const hasWork = hasChanges || replace !== null || metaPublishes;
      if (!hasWork || head === null) {
        planned.push({ ...base, runIds: base.runIds });
        continue;
      }
      // Changes go in the order they were made, until the segment reaches the
      // part target, measured on the operations themselves. The first thing in
      // a segment always goes, however large, so a round always progresses.
      //
      // A replacing stream whose rows and completion fit one segment goes whole
      // (a reader sees the replace at once), or waits for the next round if
      // this segment is full. One larger than a segment goes like any other
      // changes, over as many rounds as it needs. Its completion (the keys it
      // dropped) goes in the round that takes its last rows, or alone in the
      // next. A completion larger than what is left of the segment goes in
      // pieces over as many rounds as it needs: each is a completion at the
      // run's cutoff for the next keys in hash order, an omission per key like
      // any other. Only the round with the last piece says the stream is
      // complete: an earlier round says it is not, so a reader never takes a
      // replace that is half published for a complete stream. Every operation
      // merges per key by stamp, so rounds from other writers in between
      // interleave as they would with any other changes.
      const room = (size: number) => first || budget + size <= target;
      const sizeOf = (op: LogOperation) => {
        const size = opSize(
          op,
          partTarget,
          keySize,
          held.replication?.custody !== undefined,
        );
        if (!keyPieces || op.kind !== "upsert") return size;
        const key = primaryKeyValues(
          op.value,
          primaryKeys.get(stream)!,
        ) as LogKey;
        return keyPieces.needsPieces(key) ? size + keySize(key) : size;
      };
      // What the round takes: how many keys, the last one's change, and their operations.
      let selectedCount = 0;
      let lastSelectedSeq = 0;
      const taken: WireOperation[] = [];
      let bytes = 100;
      let rest = false;
      let whole = false;
      // A stream with a change the log cannot say stops here: nothing of it is
      // published or acknowledged this round (`plan.deferred`, as for a stream
      // that waits on its runs), so no change is lost without a trace.
      const wasFirst = first;
      const stop = (untyped: readonly string[]) => {
        first = wasFirst;
        heldNow.add(stream);
        // One warning per held state, not per pass: a cycle publishes more than
        // once and a held stream is met again on every poll until its keys are
        // known. The state is the set of changes held; a different set warns.
        const state = [...untyped].sort().join(",");
        const warned = warnedHolds(held.db, connectionId);
        if (warned.get(stream) !== state) {
          warned.set(stream, state);
          held.logger.warn(
            { connectionId, stream, pkHashes: untyped.slice(0, 5) },
            `stream sync: the log holds back stream "${stream}": an explicit delete made before typed keys were kept cannot be written to it, and the stream's declared key types do not give its key back`,
          );
        }
        planned.push({
          ...base,
          plan: { ...plan, deferred: true },
          ack: row.publish_watermark,
        });
      };
      if (replace !== null) {
        // The whole stream is looked at for deletes the log cannot say before
        // any row goes, with no bodies read. Then bodies are read a batch at a
        // time until they no longer fit one segment: a replace of a stream
        // larger than the segment never has more than a segment in memory.
        const untypedKeys: string[] = [];
        if (hasChanges && hasUntypedDeletes)
          for await (const page of untypedDeletePages(
            held.db,
            connectionId,
            stream,
            row.publish_watermark,
            watermark,
          ))
            for (const d of page)
              if (
                (await declaredKey(row, {
                  pk_hash: d.pk,
                  record_key: d.recordKey,
                })) === null
              )
                untypedKeys.push(d.pk);
        if (untypedKeys.length > 0) {
          stop(untypedKeys);
          continue;
        }
        let size = bytes + 100 + omittedSize(omitted, keySize);
        const found = new Map<string, WireOperation>();
        let count = 0;
        probe: for await (const page of hasChanges ? pages() : []) {
          for (const batch of bodyBatches(page)) {
            if (size > target) break probe;
            const read = await operationsFor(
              held,
              connectionId,
              row,
              batch.map((g) => g.pk),
              row.publish_watermark,
              watermark,
            );
            for (const [pk, op] of read.ops) {
              size += sizeOf(op);
              found.set(pk, await spill(op));
            }
            count += batch.length;
          }
        }
        if (size > target) found.clear();
        if (size <= target) {
          if (!room(size)) {
            planned.push({ ...base, ack: row.publish_watermark, rest: true });
            continue;
          }
          selectedCount = count;
          for (const op of found.values()) taken.push(op);
          bytes = size;
          whole = true;
        }
      }
      if (!whole)
        scan: for await (const page of hasChanges ? pages() : []) {
          for (const batch of bodyBatches(page)) {
            const { ops: found, untyped } = await operationsFor(
              held,
              connectionId,
              row,
              batch.map((g) => g.pk),
              row.publish_watermark,
              watermark,
            );
            if (untyped.length > 0) {
              stop(untyped);
              continue eachStream;
            }
            for (const group of batch) {
              const op = found.get(group.pk);
              const size = op ? sizeOf(op) : 0;
              if (!room(bytes + size)) {
                rest = true;
                break scan;
              }
              selectedCount += 1;
              lastSelectedSeq = group.seq;
              if (op) taken.push(await spill(op));
              bytes += size;
              first = false;
            }
          }
        }
      if (selectedCount === 0 && hasChanges) {
        planned.push({ ...base, ack: row.publish_watermark, rest: true });
        continue;
      }
      // Rows of the stream wait for a later round; its completion waits with them.
      const rowsRest = rest;
      let completes = whole;
      let piece: LogOmission[] = [];
      if (replace !== null && !whole && !rowsRest) {
        // An empty segment takes at least one key, so a round always progresses.
        const fit = omissionsThatFit(
          omitted,
          target - budget - bytes - 100,
          keySize,
        );
        const take = fit === 0 && first ? 1 : fit;
        if (take >= omitted.length) {
          completes = true;
          bytes += 100 + omittedSize(omitted, keySize);
        } else {
          rest = true;
          piece = omitted.slice(0, take);
          if (piece.length > 0) bytes += 100 + omittedSize(piece, keySize);
        }
      }
      // A replace whose completion waits, with no rows or piece of its
      // completion in this round, waits whole.
      if (
        replace !== null &&
        !completes &&
        taken.length === 0 &&
        piece.length === 0
      ) {
        planned.push({ ...base, ack: row.publish_watermark, rest: true });
        continue;
      }
      // Changes that carry no operation are nothing to publish: the rows a
      // replacing run dropped are deleted locally in the commit that publishes
      // its completion, and those deletions are changes above that commit's
      // watermark. Counted as work they would cost a segment that says nothing.
      if (!completes && !rest && taken.length === 0 && !metaPublishes) {
        planned.push({ ...base });
        continue;
      }
      budget += bytes;
      first = false;
      const ack = rowsRest ? lastSelectedSeq : watermark;
      planned.push({
        ...base,
        included: true,
        rest,
        ack,
        operations: [
          ...orderedOperations(taken),
          ...(replace && (completes || piece.length > 0)
            ? [
                {
                  kind: "complete" as const,
                  stream,
                  cutoff: { o: replace.o, r: replace.r },
                  omitted: completes ? omitted : piece,
                },
              ]
            : []),
        ],
        meta: {
          stream,
          primaryKey: head.primaryKey,
          profile: head.profile as LogStreamMeta["profile"],
          complete:
            // A carried stream goes out over as many rounds as its fold
            // needs. Completeness never goes down because of a round of the
            // carry, as for any other publish (`planStreamStep`: complete is
            // full, or the base's, or merged): another carrier's closing round
            // may already be in the log. Only the round that closes the
            // stream says it is complete, and only if the fold is.
            row.carry_complete !== null && plan.steps.length === 0
              ? plan.finalHead?.complete === true ||
                (row.carry_complete === 1 && !rest)
              : replace !== null && !completes
                ? false
                : head.complete,
        },
        replace: completes ? replace : null,
        replacing: replace !== null && !completes ? replace : null,
        omitting:
          piece.length > 0
            ? { from: piece[0]!.pkHash, to: piece.at(-1)!.pkHash }
            : null,
        omitted: completes ? omitted : piece,
        bytes,
      });
    }

    await carryCursors(
      held,
      connectionId,
      connection.connector,
      streams,
      planned,
    );

    // A stream that is no longer held warns again if it is held again.
    const warned = warnedHolds(held.db, connectionId);
    for (const stream of [...warned.keys()])
      if (!heldNow.has(stream) && !unexamined.has(stream))
        warned.delete(stream);
    const included = planned.filter((p) => p.included);
    const settle = (outcomeFor: (p: Planned) => PublishResult["outcome"]) =>
      planned.map((p): PublishResult => ({
        stream: p.stream,
        outcome: outcomeFor(p),
        watermark: p.watermark,
      }));
    // Attachments named by any stream's records, published or not yet: bytes can
    // arrive after the records that name them were published.
    clock.record("plan", planStart);
    const attachments: BlobDescriptor[] = [];
    const blobStreams = await streamsWithLocalBlobs(held, connectionId);
    for (const p of planned)
      if (!p.plan.deferred && blobStreams.has(p.stream))
        attachments.push(
          ...(await listStreamBlobs(held, {
            connectionId,
            stream: p.stream,
            scope: streamScope(connection.connector, outputNs, p.stream),
            generation: connection.generation,
            custody: held.replication?.custody !== undefined,
          })),
        );
    const immutableAttachments = held.replication?.custody !== undefined;
    if (
      !seed &&
      included.length === 0 &&
      !(immutableAttachments && attachments.length > 0)
    ) {
      // Nothing to publish. A new connection's control row is still created, as
      // a request of its own. Record that every covered run was already saved
      // by what the log holds, move the watermarks, and compact.
      if (createControl) {
        const created = await clock.time("control", () =>
          commitControl(held, connectionId, connection, hashes),
        );
        if (created === "retry") return { kind: "retry" };
        if (created !== "active") return all(created);
      }
      await commitIdle(held, connectionId, planned, log);
      return {
        kind: "done",
        results: settle((p) => (p.plan.deferred ? "deferred" : "noop")),
        attachments,
      };
    }

    // What the round did not select stays out of the spool: a replace read
    // that did not fit one segment spilled the bodies it had read, and the
    // scan selects them again.
    await spool.keepOnly(
      new Set(
        included.flatMap((p) =>
          p.operations.flatMap((op) => [
            ...(op.kind === "upsert-ref"
              ? op.body.pieces.map(
                  (hash, index) =>
                    op.body.ciphertexts?.[index]?.cipherSha256.slice(2) ??
                    bodyPieceBlobName(hash),
                )
              : []),
            ...keyPiecesOf(op).flatMap((ref) =>
              ref.pieces.map(([hash]) => keyPieceName(hash)),
            ),
          ]),
        ),
      ),
    );
    // Carry a current maintenance fold, or satisfy the hard cap and legacy
    // declaration requirements in the foreground.
    const foldInput = {
      connectionId,
      connector: connection.connector,
      ns: connection.ns,
      generation: connection.generation,
      keyCheck,
      scope: logScope(connection.connector, connection.ns),
      log,
    };
    const inventory =
      seed && log.position > 0
        ? createSeedAttachmentInventory(held, spool, foldInput, outputNs)
        : undefined;
    const compaction: Awaited<ReturnType<typeof planCompaction>> = inventory
      ? await compactLog(held, foldInput, spool, {
          ns: outputNs,
          scope,
          inventoryAttachments: inventory.add,
        })
      : await planCompaction(held, foldInput, spool);
    discardPrepared = compaction?.discard;
    const base = seed ? 0 : compaction ? log.position : log.base;
    const refs = compaction ? [] : log.refs;
    const snapshot = compaction ? compaction.snapshot : log.snapshot;
    if (
      compactionRequired(
        refs.length,
        snapshot?.parts.length,
        held.replication?.custody !== undefined,
      )
    ) {
      held.logger.warn(
        { connectionId, refs: refs.length, parts: snapshot?.parts.length ?? 0 },
        "stream sync: the log head is full even after compaction",
      );
      return all("deferred");
    }
    const position = seed ? 1 : log.position + 1;
    const observedAt = Math.max(
      ...included.map((p) => p.plan.newestRunObservedAt ?? 0),
      0,
    );
    const segment: Segment<WireOperation> = {
      format: LOG_FORMAT,
      connector: connection.connector,
      ns: outputNs,
      generation: seed ? 1 : connection.generation,
      keyCheck,
      position,
      observedAt: observedAt || (await held.stampClock.waitUntil()),
      base,
      snapshot,
      refs,
      streams: included.map((p) => {
        const keyTypes = keyTypesByStream.get(p.stream);
        return keyPieces && keyTypes
          ? {
              ...p.meta!,
              keyTypes: JSON.parse(keyTypes) as (KeyFieldType | null)[],
            }
          : p.meta!;
      }),
      operations: included.flatMap((p) => p.operations),
    };
    // A deletion's key is the one its hash covers, or the segment is not written.
    const mismatch = await firstDeletionKeyMismatch(
      async (bytes) => sha256(bytes),
      segment.streams,
      segment.operations,
    );
    if (mismatch)
      throw new Error(
        `publish: a deletion's key does not match its hash (${mismatch.stream}/${mismatch.pkHash})`,
      );
    const encodeStart = clock.now();
    // A body larger than one object goes out of line (stream-sync `log.ts`).
    const outOfLine = await putBodiesOutOfLine(
      held,
      scope,
      segment.operations,
      partTarget,
    );
    const operations = keyPieces
      ? await spillLogKeys(held, scope, outOfLine.ops, spool.add)
      : outOfLine.ops;
    const pieceStreams = new Set(
      operations
        .filter((op) => keyPiecesOf(op).length > 0)
        .map((op) => op.stream),
    );
    const wireStreams = segment.streams.map((meta) => {
      if (pieceStreams.has(meta.stream) || meta.keyTypes === undefined)
        return meta;
      const { keyTypes: _keyTypes, ...inline } = meta;
      return inline;
    });
    let copiedMax = 0;
    for (const part of snapshot?.parts ?? []) {
      const declaration = snapshotPartDeclaration(part);
      if (!declaration)
        throw new Error("publish: snapshot part has no declaration");
      copiedMax = Math.max(copiedMax, declaration.maxRunStamp);
    }
    const ownStamps = streamLogRunStamps(operations);
    const metadata: StreamLogDeclaration = {
      v: 2,
      scope,
      collectedAt: new Date(segment.observedAt).toISOString(),
      maxRunStamp: Math.max(ownStamps.at(-1) ?? 0, copiedMax),
      runStampsDigest: streamLogRunStampsDigest(ownStamps, held.streamCrypto),
    };
    assertStreamLogDeclaration(
      metadata,
      scope,
      operations,
      copiedMax,
      held.streamCrypto,
    );
    const runEvidence = held.replication
      ? await prepareRunCoverage(
          held.db,
          connectionId,
          planned
            .filter((p) => !p.plan.deferred && (p.included || !p.rest))
            .map((p) => ({
              stream: p.stream,
              watermark: p.ack,
              runIds: p.runIds,
              closesStream: !p.rest,
            })),
        )
      : { coverage: [], proofs: [] };
    const attachmentRefs = inventory?.references ?? new Map();
    if (immutableAttachments) {
      const cached = attachments.filter(({ scope, blobId }) => {
        const parsed = parseScope(scope);
        return (
          parsed?.kind === "stream" &&
          !attachmentRefs.has(JSON.stringify([parsed.stream, blobId]))
        );
      });
      for (const ref of await sealLogAttachments(held, cached, spool))
        attachmentRefs.set(JSON.stringify([ref.stream, ref.blobId]), ref);
    }
    const attachmentLosses = inventory?.losses.filter(
      ({ stream, blobId }) =>
        !attachmentRefs.has(JSON.stringify([stream, blobId])),
    );
    const clear = encodeSegment({
      ...segment,
      format: formatForOperations(operations, wireStreams),
      streams: wireStreams,
      ...(attachmentRefs.size && {
        attachments: orderedAttachmentReferences(attachmentRefs.values()),
      }),
      metadata,
      ...(runEvidence.proofs.length && { runEnds: runEvidence.proofs }),
      operations,
    });
    const { dataHash, blobName } = await digestSegment(
      keccakOf(held.streamCrypto),
      clear,
    );
    // A segment that would not verify is never uploaded or posted.
    const verified = await verifySegment(keccakOf(held.streamCrypto), clear, {
      dataHash,
      connector: connection.connector,
      ns: outputNs,
      keyCheck,
      position,
    });
    if (verified.kind !== "ok")
      throw new Error(
        `publish: the log segment failed verification: ${verified.kind}`,
      );
    const cipher = held.replication
      ? await held.keys.encryptPart(scope, clear)
      : await held.keys.encrypt(scope, clear);
    clock.record("encode", encodeStart);
    for (const piece of outOfLine.pieces)
      await spool.add(piece.name, piece.cipher);
    // Everything that can fail is done before the spool changes hands: a
    // candidate that is never returned would leave its rows with no owner.
    const candidate: Candidate = {
      lifetime: connectionLifetime(held.db, connectionId),
      connector: connection.connector,
      ns: outputNs,
      basis: await basisOf(held, connectionId, planned, log),
      state: log,
      base,
      refs,
      snapshot,
      objects: compaction?.discard
        ? [
            ...new Map(
              [...compaction.objects, ...spool.objects()].map((object) => [
                object.name,
                object,
              ]),
            ).values(),
          ]
        : spool.objects(),
      discard,
      runCoverage: runEvidence.coverage,
      ...(attachmentLosses && {
        seedReport: {
          attachmentLossCount: attachmentLosses.length,
          attachmentLosses,
        },
      }),
      position,
      generation: segment.generation,
      dataHash,
      blobName,
      cipher,
      metadata,
      clearBytes: clear.length,
      removes: segmentRemoves(segment.operations),
      observedAt: segment.observedAt,
      planned,
      attachments,
      controlDataHash,
      createControl: seed !== undefined || createControl,
      prevHash: seed ? null : (log.refs.at(-1)?.dataHash ?? null),
    };
    handedOver = true;
    return { kind: "candidate", candidate };
  } finally {
    if (!handedOver) await discard();
  }
}

/**
 * A stream's unpublished cursor rides this round only when no row it covers
 * is left for a later round: the stream publishes all its changes through the
 * run end's `cursor_seq`, and every stream that lists it in `state_parents`,
 * transitively, has nothing left either and is not deferred. A cursor on an
 * earlier round of a publication that a crash cuts short would claim rows no
 * device holds. A parent's cursor claims its children's rows too (a run reads
 * them through it), so a round that closes the parent but leaves a child's
 * rows for later, or a child the publisher defers, holds the parent's cursor
 * back; the parent's rows still go. A stream whose rows are all published
 * already carries its cursor in a meta of its own, with no operation.
 */
async function carryCursors(
  held: LocalSyncDeps,
  connectionId: string,
  connector: string,
  rows: readonly StreamRow[],
  planned: Planned[],
): Promise<void> {
  const pending = await held.db.query<{
    stream: string;
    cursor_unpublished: string;
    cursor_seq: number | null;
    cursor_children: string | null;
    cursor_write: number;
  }>(
    `SELECT stream, cursor_unpublished, cursor_seq, cursor_children, cursor_write FROM stream_state
      WHERE connection_id = ? AND cursor_unpublished IS NOT NULL`,
    [connectionId],
  );
  if (pending.length === 0) return;
  const at = new Map(planned.map((p, i) => [p.stream, i]));
  const closed = (stream: string) => {
    const i = at.get(stream);
    if (i === undefined) return true;
    const p = planned[i]!;
    return !p.plan.deferred && !p.rest;
  };
  for (const row of pending) {
    const i = at.get(row.stream);
    if (i === undefined) continue;
    const p = planned[i]!;
    const children = JSON.parse(row.cursor_children ?? "[]") as string[];
    if (
      !closed(row.stream) ||
      p.watermark < (row.cursor_seq ?? 0) ||
      !children.every(closed)
    )
      continue;
    const cursor = JSON.parse(row.cursor_unpublished) as LogCursor;
    planned[i] = {
      ...p,
      included: true,
      meta: {
        ...(p.meta ?? cursorOnlyMeta(p, rows, connector)),
        cursor,
      },
      cursor: { saved: row.cursor_unpublished, write: row.cursor_write },
    };
  }
}

/** The meta of a stream that carries only its cursor: what the log last said of it. */
function cursorOnlyMeta(
  p: Planned,
  rows: readonly StreamRow[],
  connector: string,
): LogStreamMeta {
  const head = p.plan.finalHead;
  if (head)
    return {
      stream: p.stream,
      primaryKey: head.primaryKey,
      profile: head.profile as LogStreamMeta["profile"],
      complete: head.complete,
    };
  const row = rows.find((r) => r.stream === p.stream)!;
  const published = asPublished(row);
  return {
    stream: p.stream,
    primaryKey: JSON.parse(published.primary_key) as string[],
    profile: {
      key: published.profile_key ?? connector,
      version: published.profile_version ?? published.floor_version ?? "0",
    },
    // Never claimed complete without a head that said so.
    complete: row.head_version > 0 && published.complete === 1,
  };
}

/**
 * What `op` adds to a segment. A body longer than `target` goes out of line
 * (`log-bodies.ts`): the segment carries only its piece hashes.
 */
function opSize(
  op: LogOperation,
  target: number,
  keySize: typeof inlineKeySize,
  custody: boolean,
): number {
  if (op.kind === "upsert") {
    const length = JSON.stringify(op.value).length;
    if (length <= target) return 160 + length;
    const pieces = Math.ceil(length / target);
    const custodyBytes = custody
      ? ',"c":[]'.length + pieces * (CIPHERTEXT_REFERENCE_MAX_BYTES + 1)
      : 0;
    return 260 + 70 * pieces + custodyBytes;
  }
  return op.kind === "delete"
    ? 160 + keySize(op.key)
    : 100 + omittedSize(op.omitted, keySize);
}

/** An omission lists its hash and its typed key. */
function inlineKeySize(key: LogKey): number {
  return JSON.stringify(key).length;
}

function omissionSize(o: LogOmission, keySize: typeof inlineKeySize): number {
  return 70 + keySize(o.key);
}

function omittedSize(
  omitted: readonly LogOmission[],
  keySize: typeof inlineKeySize,
): number {
  return omitted.reduce((n, o) => n + omissionSize(o, keySize), 0);
}

/** How many of `omitted`, from the first, fit in `room` bytes. */
function omissionsThatFit(
  omitted: readonly LogOmission[],
  room: number,
  keySize: typeof inlineKeySize,
): number {
  let n = 0;
  for (let used = 0; n < omitted.length; n += 1) {
    used += omissionSize(omitted[n]!, keySize);
    if (used > room) break;
  }
  return n;
}

/**
 * Whether the connection's control row is active here, for a connection this
 * device does not already hold as active.
 *
 * A connection this device has only ever seen absent, at its first generation,
 * is the first save of a new connection: `create`, with no read. The commit
 * creates the row in its own request, as a compare-and-set at version 1, and
 * the request's control condition is judged on what it commits. A row another
 * device wrote makes the creation lose, and the row is then read and
 * classified as for any other connection (`readControl`).
 */
type ControlDecision = ValidatedOutcome<{
  result: "active" | "create" | PublishResult["outcome"];
}>;

async function establishControl(
  held: LocalSyncDeps,
  connectionId: string,
  connection: ConnectionRow & { control_state: string },
  hashes: ControlHashes,
): Promise<ControlDecision> {
  if (connection.control_state === "absent" && connection.generation === 1)
    return new ConnectionEvidence(
      held,
      connectionId,
      controlScope(connection.connector, connection.ns),
    ).settleWithoutRead("initial-publish", { result: "create" });
  return readControl(held, connectionId, connection, hashes);
}

/** Read the control row and say what it means for this connection. */
async function readControl(
  held: LocalSyncDeps,
  connectionId: string,
  connection: ConnectionRow & { control_state: string },
  hashes: ControlHashes,
): Promise<ControlDecision> {
  const evidence = new ConnectionEvidence(
    held,
    connectionId,
    controlScope(connection.connector, connection.ns),
  );
  const state = classifyControl(await evidence.control(), hashes);
  // Absence creates the row only for a connection this device never saved. A
  // connection this device deleted is absent from the registry too (a delete
  // of a never-saved connection fences nothing), and only an explicit connect
  // starts it again: creating its row here would undo the delete.
  if (state.kind === "absent")
    return evidence.settle({
      result:
        connection.control_state === "absent" && connection.generation === 1
          ? "create"
          : "deferred",
    });
  if (state.kind === "deleted") {
    const adopted = await adoptDelete(
      held,
      connectionId,
      { controlVersion: state.version },
      evidence,
    );
    return adopted.result === "adopted"
      ? evidence.settle({ result: "purged" })
      : evidence.settleWithoutRead("newer-local-control", {
          result: "deferred",
        });
  }
  if (state.kind !== "active") return evidence.settle({ result: "deferred" });
  if (state.generation !== connection.generation) {
    await applyConnection(held, connectionId);
    evidence.continueInLifetime();
    return evidence.settle({ result: "deferred" });
  }
  return evidence.settle({ result: "active" });
}

function markControlActive(
  connectionId: string,
  connection: ConnectionRow,
): SqlStatement {
  return {
    sql: "UPDATE connections SET control_state='active',control_version=? WHERE connection_id=?",
    params: [connection.generation, connectionId],
  };
}

/** The control row of a new connection: active, version 1. */
async function controlCreation(
  held: LocalSyncDeps,
  control: string,
  hashes: ControlHashes,
): Promise<SignedBatchRow> {
  return {
    scope: control,
    dataHash: hashes.activeData,
    metadataHash: hashes.activeMetadata,
    expectedVersion: "1",
    expectedHeadAbsent: true,
    signature: await held.signer.signAddData({
      ownerAddress: held.ownerAddress,
      scope: control,
      dataHash: hashes.activeData,
      metadataHash: hashes.activeMetadata,
      expectedVersion: 1n,
    }),
  };
}

/**
 * The condition every commit carries: the control row is this connection's
 * lifetime, active. Judged on what the request commits, so it also holds a
 * control row the same request creates, and refuses a stored one (a replay)
 * that a delete has since tombstoned.
 */
function controlCondition(
  control: string,
  connection: ConnectionRow,
  hashes: ControlHashes,
) {
  return {
    scope: control,
    expectedVersion: String(connection.generation),
    notDeleted: true,
    expectedDataHash: hashes.activeData,
  };
}

/** What a failed control condition means for the connection. */
async function controlFailed(
  held: LocalSyncDeps,
  connectionId: string,
  control: string,
  failure: RegistryRequirementFailure | null,
  hashes: ControlHashes,
): Promise<ValidatedOutcome<{ result: "purged" | "deferred" }>> {
  const verdict = failure ? settleRequirementFailure(failure, control) : null;
  const evidence = new ConnectionEvidence(held, connectionId, control);
  if (verdict?.kind !== "purge")
    return evidence.settleWithoutRead("commit-refused", { result: "deferred" });
  // The CAS refusal is authoritative for that attempted request. A current
  // full control receipt authorizes the local purge after reconciliation.
  const state = classifyControl(await evidence.control(), hashes);
  if (state.kind !== "deleted") return evidence.settle({ result: "deferred" });
  const adopted = await adoptDelete(
    held,
    connectionId,
    {
      controlVersion: state.version,
    },
    evidence,
  );
  return adopted.result === "adopted"
    ? evidence.settle({ result: "purged" })
    : evidence.settleWithoutRead("newer-local-control", { result: "deferred" });
}

/**
 * Create a new connection's control row in a request of its own: the first
 * save of a connection with nothing to publish yet.
 */
async function commitControl(
  held: LocalSyncDeps,
  connectionId: string,
  connection: ConnectionRow & { control_state: string },
  hashes: ControlHashes,
): Promise<"active" | "retry" | PublishResult["outcome"]> {
  const control = controlScope(connection.connector, connection.ns);
  const answer = await submitLogBatch(held, connection.connector, {
    ownerAddress: held.ownerAddress,
    rows: [await controlCreation(held, control, hashes)],
    requires: [controlCondition(control, connection, hashes)],
  });
  if (answer === null) return "deferred";
  if (answer.kind === "precondition_failed")
    return (
      await controlFailed(held, connectionId, control, answer.failure, hashes)
    ).result;
  const state =
    answer.kind === "committed"
      ? "active"
      : (await readControl(held, connectionId, connection, hashes)).result;
  if (state === "create") return "retry";
  if (state === "active")
    await held.db.batch([markControlActive(connectionId, connection)]);
  return state;
}

/** The stored size of a held record's body, in bytes: the size column, or its length where the column is empty. */
const BODY_SIZE = `COALESCE(body_bytes, ${BODY_BYTES})`;

/** A held record read with `blobIfFits`: its stored size, and its body unless it was too large to come with the row. */
type BodyRow = { pk_hash: string; n: number; body: Uint8Array | null };

/**
 * The text of a held record's body: the blob that came with the row, or, for a
 * body too large for a reply beside other rows, the body read in chunks (a body
 * larger than the frame still crosses it).
 */
async function bodyText(
  deps: Pick<LocalSyncDeps, "db">,
  connectionId: string,
  stream: string,
  row: BodyRow,
): Promise<string> {
  if (row.body) return textOf(row.body);
  return textOf(
    await readChunked(deps.db, Number(row.n), (offset, length) => ({
      sql: `SELECT substr(CAST(body AS BLOB), ?, ?) AS c FROM records
             WHERE connection_id = ? AND stream = ? AND pk_hash = ?`,
      params: [offset, length, connectionId, stream, row.pk_hash],
    })),
  );
}

type OmissionWindow = {
  stream: string;
  cutoff: { o: number; r: string };
  keys?: KeyRange;
};

/** Read existence in one pass before paging omission keys or bodies. */
async function streamsWithOmissions(
  deps: LocalSyncDeps,
  connectionId: string,
  windows: readonly OmissionWindow[],
): Promise<ReadonlySet<string>> {
  const found = new Set<string>();
  for (const group of chunked(windows, rowsPerStatement(5, 1))) {
    const rows = await deps.db.query<{ stream: string }>(
      `WITH windows(stream, cutoff_o, cutoff_r, first_key, last_key) AS
        (VALUES ${group.map(() => "(?,?,?,?,?)").join(",")})
       SELECT w.stream FROM windows w
       WHERE EXISTS (SELECT 1 FROM records
         WHERE connection_id=? AND stream=w.stream
           AND ${seenBeforeSql("w.cutoff_o", "w.cutoff_o", "w.cutoff_r")}
           AND (w.first_key IS NULL OR pk_hash BETWEEN w.first_key AND w.last_key))`,
      [
        ...group.flatMap(({ stream, cutoff, keys }) => [
          stream,
          cutoff.o,
          cutoff.r,
          keys?.from ?? null,
          keys?.to ?? null,
        ]),
        connectionId,
      ],
    );
    for (const { stream } of rows) found.add(stream);
  }
  return found;
}

/**
 * The keys a replacing run dropped: held rows last observed before it. Each
 * names its typed primary-key values from the row it drops, which is held until
 * the run deletes it: the row's data holds them with their types, and a
 * deletion's key is exactly what its hash was computed from.
 *
 * The bodies are read a page at a time (`PAGE_BYTES` of bodies, or one row), after reading the rows' sizes alone (`SIZE_ROWS` at a
 * time): the shared SQL cannot return just the key fields of a body (a phone's
 * SQLite 3.22 has no JSON1), and a pass that drops many large records must not
 * hold them all at once. Only the small keys are kept.
 */
async function omittedBy(
  deps: LocalSyncDeps,
  connectionId: string,
  stream: string,
  primaryKey: readonly string[],
  replace: { o: number; r: string },
): Promise<LogOmission[]> {
  const scope = `connection_id = ? AND stream = ? AND ${SEEN_BEFORE}`;
  const scopeParams = [
    connectionId,
    stream,
    ...seenBeforeParams(replace.o, replace.r),
  ];
  const omitted: LogOmission[] = [];
  let after: string | undefined;
  for (;;) {
    const meta = await deps.db.query<{ pk_hash: string; n: number }>(
      `SELECT pk_hash, ${BODY_SIZE} AS n FROM records
        WHERE ${scope}${after === undefined ? "" : " AND pk_hash > ?"}
        ORDER BY pk_hash LIMIT ${SIZE_ROWS}`,
      after === undefined ? scopeParams : [...scopeParams, after],
    );
    for (let at = 0; at < meta.length;) {
      const take = rowsWithin(
        meta.slice(at).map((row) => replyBytes(Number(row.n))),
      );
      const page = await deps.db.query<BodyRow>(
        `SELECT pk_hash, ${BODY_SIZE} AS n, ${blobIfFits("body", BODY_SIZE)} AS body FROM records
          WHERE ${scope} AND pk_hash >= ? AND pk_hash <= ? ORDER BY pk_hash`,
        [...scopeParams, meta[at]!.pk_hash, meta[at + take - 1]!.pk_hash],
      );
      for (const row of page)
        omitted.push({
          pkHash: row.pk_hash,
          key: primaryKeyValues(
            JSON.parse(await bodyText(deps, connectionId, stream, row)),
            primaryKey,
          ) as LogKey,
        });
      at += take;
    }
    if (meta.length < SIZE_ROWS) return omitted;
    after = meta[meta.length - 1]!.pk_hash;
  }
}

/**
 * A digest of the hashes `omittedBy` names, for a comparison that needs no
 * key: read a page at a time, so what a stream omits is not held to be
 * compared.
 */
async function omittedDigest(
  deps: LocalSyncDeps,
  connectionId: string,
  stream: string,
  replace: { o: number; r: string },
  keys?: KeyRange,
): Promise<string> {
  const hash = sha256.create();
  const encoder = new TextEncoder();
  let after: string | undefined;
  let count = 0;
  for (;;) {
    const rows = await deps.db.query<{ pk_hash: string }>(
      `SELECT pk_hash FROM records WHERE connection_id = ? AND stream = ?
          AND ${SEEN_BEFORE}${keys ? " AND pk_hash >= ? AND pk_hash <= ?" : ""}${
            after === undefined ? "" : " AND pk_hash > ?"
          }
        ORDER BY pk_hash LIMIT ${DIGEST_PAGE}`,
      [
        connectionId,
        stream,
        ...seenBeforeParams(replace.o, replace.r),
        ...(keys ? [keys.from, keys.to] : []),
        ...(after === undefined ? [] : [after]),
      ],
    );
    for (const row of rows) hash.update(encoder.encode(`${row.pk_hash}\n`));
    count += rows.length;
    if (rows.length < DIGEST_PAGE)
      return `${count}:${bytesToHex(hash.digest())}`;
    after = rows[rows.length - 1]!.pk_hash;
  }
}
const DIGEST_PAGE = 4096;
const EMPTY_OMISSION_DIGEST = `0:${bytesToHex(sha256(new Uint8Array()))}`;

/**
 * The groups of a page cut into batches whose bodies hold about `PAGE_BYTES`
 * (a group alone if its body is larger), by the sizes the rows keep: a batch is
 * read whole, so the keys of a query are not the bound on what it holds.
 * Groups with no row (a delete) weigh nothing.
 */
function bodyBatches(groups: readonly ChangedKey[]): ChangedKey[][] {
  const weights = groups.map((group) => replyBytes(group.bodyBytes));
  const batches: ChangedKey[][] = [];
  for (let at = 0; at < groups.length;) {
    const take = rowsWithin(weights.slice(at));
    batches.push(groups.slice(at, at + take));
    at += take;
  }
  return batches;
}

/**
 * Local publication debt, independent of publishRounds' aggregate receipt.
 * Read under the connection queue using the same changed-key and retained-run
 * eligibility queries as snapshotRound/planStream. Pending runs also cover a
 * metadata-only completion or an omission round after its records were sent.
 */
export async function hasPendingLogPublication(
  deps: Pick<LocalSyncDeps, "db" | "queue">,
  connectionId: string,
): Promise<boolean> {
  return deps.queue.run(connectionId, "publish", async () => {
    const streams = await deps.db.query<{
      stream: string;
      publish_watermark: number;
    }>(
      "SELECT stream, publish_watermark FROM stream_state WHERE connection_id=?",
      [connectionId],
    );
    const [last] = await deps.db.query<{ seq: number | null }>(
      "SELECT MAX(seq) AS seq FROM record_changes WHERE connection_id=?",
      [connectionId],
    );
    for (const row of streams) {
      if ((await retainedRuns(deps, connectionId, row.stream)).length > 0)
        return true;
      if (
        await hasChangedKeys(
          deps.db,
          connectionId,
          row.stream,
          row.publish_watermark,
          last?.seq ?? row.publish_watermark,
        )
      )
        return true;
    }
    const owed = await deps.db.query(owedCarryStreams("?"), [connectionId]);
    return owed.length > 0;
  });
}

/**
 * The operations for these keys: a held row is an upsert at its stamp; a key
 * with no row and an explicit delete in the window is a delete at the stamp of
 * that delete. A key with no row and no explicit delete is nothing to say: a
 * replacing run's drop travels as its completion, and a refused run's rows
 * were never published.
 */
async function operationsFor(
  deps: LocalSyncDeps,
  connectionId: string,
  state: StreamRow,
  keys: readonly string[],
  from: number,
  to: number,
): Promise<{
  readonly ops: Map<string, LogOperation>;
  /** Explicit deletes of these keys have no typed key and cannot be published. */
  readonly untyped: string[];
}> {
  // A remove change carries its typed key only from an explicit delete
  // (`explicit_delete`) or from a seeded omission (`seedFromHistory`), which
  // goes as the completion of that one key at its cutoff.
  const { stream } = state;
  const ops = new Map<string, LogOperation>();
  const untyped: string[] = [];
  for (const group of chunked(keys, KEYS_PER_QUERY)) {
    const marks = group.map(() => "?").join(",");
    const rows = await deps.db.query<
      BodyRow & {
        stamp_o: number;
        stamp_r: string;
        first_o: number | null;
        stamp_n: number;
      }
    >(
      `SELECT pk_hash, stamp_o, stamp_r, stamp_n, first_o, ${BODY_SIZE} AS n,
              ${blobIfFits("body", BODY_SIZE)} AS body FROM records
        WHERE connection_id = ? AND stream = ? AND pk_hash IN (${marks})`,
      [connectionId, stream, ...group],
    );
    const held = new Set(rows.map((row) => row.pk_hash));
    for (const row of rows)
      ops.set(row.pk_hash, {
        kind: "upsert",
        stream,
        pkHash: row.pk_hash,
        stamp: { o: row.stamp_o, r: row.stamp_r },
        // Absent for the run's first batch and for rows from before the column.
        ...(row.stamp_n > 0 ? { ordinal: row.stamp_n } : {}),
        firstSeen: row.first_o,
        value: JSON.parse(await bodyText(deps, connectionId, stream, row)),
      });
    const gone = group.filter((pk) => !held.has(pk));
    if (gone.length === 0) continue;
    const goneMarks = gone.map(() => "?").join(",");
    const deletes = await deps.db.query<{
      pk_hash: string;
      pk_values: string | null;
      record_key: string;
      stamp_o: number;
      stamp_r: string;
      explicit_delete: number;
    }>(
      `SELECT pk_hash, pk_values, record_key, stamp_o, stamp_r, explicit_delete, MAX(seq) FROM record_changes
        WHERE connection_id = ? AND stream = ? AND seq > ? AND seq <= ?
          AND op = 'remove' AND (explicit_delete = 1 OR pk_values IS NOT NULL)
          AND pk_hash IN (${goneMarks})
        GROUP BY pk_hash`,
      [connectionId, stream, from, to, ...gone],
    );
    for (const row of deletes) {
      if (row.explicit_delete === 0) {
        ops.set(row.pk_hash, {
          kind: "complete",
          stream,
          cutoff: { o: row.stamp_o, r: row.stamp_r },
          omitted: [
            { pkHash: row.pk_hash, key: JSON.parse(row.pk_values!) as LogKey },
          ],
        });
        continue;
      }
      // A delete made before `pk_values` existed has only the lossy string
      // key. The stream's declared key types give the typed key back from it,
      // if the rebuilt tuple hashes to the record's hash; otherwise the log
      // cannot name the deletion, and the caller must not acknowledge it.
      const key =
        row.pk_values !== null
          ? (JSON.parse(row.pk_values) as LogKey)
          : await declaredKey(state, row);
      if (key === null) {
        untyped.push(row.pk_hash);
        continue;
      }
      ops.set(row.pk_hash, {
        kind: "delete",
        stream,
        pkHash: row.pk_hash,
        key,
        stamp: { o: row.stamp_o, r: row.stamp_r },
      });
    }
  }
  return { ops, untyped };
}

/**
 * The typed key of a delete made before typed keys were kept: its record key
 * read with the types the stream's schema declares for its key fields, and
 * accepted only if it hashes to the delete's hash. `null` when the schema does
 * not determine it (no declared types yet, a union, or data that disagrees
 * with the schema).
 */
async function declaredKey(
  state: Pick<StreamRow, "primary_key" | "key_types">,
  row: { pk_hash: string; record_key: string },
): Promise<LogKey | null> {
  if (state.key_types === null) return null;
  const primaryKey = JSON.parse(state.primary_key) as string[];
  const key = keyFromRecordKey(
    primaryKey,
    JSON.parse(state.key_types) as (KeyFieldType | null)[],
    row.record_key,
  );
  return key !== null &&
    (await deletionKeyMatchesHash(
      async (bytes) => sha256(bytes),
      primaryKey,
      key,
      row.pk_hash,
    ))
    ? (key as LogKey)
    : null;
}

/** Upserts, then deletes, each by key: one order for every writer. */
function orderedOperations(ops: readonly WireOperation[]): WireOperation[] {
  const isUpsert = (op: WireOperation) =>
    op.kind === "upsert" || op.kind === "upsert-ref";
  const pkOf = (op: WireOperation) =>
    op.kind === "complete" ? (op.omitted[0]?.pkHash ?? "") : op.pkHash;
  return [...ops].sort(
    (a, b) =>
      (isUpsert(a) ? 0 : 1) - (isUpsert(b) ? 0 : 1) ||
      pkOf(a).localeCompare(pkOf(b)),
  );
}

/**
 * The local state a candidate rests on, as one comparable key: the connection,
 * the log position, delete intents, and per stream its head, its retained
 * runs, the changes the round acknowledges, and the keys a replacement drops.
 * New upserts, deletes and runs above the acknowledged watermark are not in
 * it: they wait for the next round, and a delete above it is an operation of
 * the next segment, not a state the old one must match.
 */
async function basisOf(
  deps: LocalSyncDeps,
  connectionId: string,
  planned: readonly Planned[],
  log: LogState,
): Promise<string> {
  const [connection] = await deps.db.query(
    "SELECT generation, control_state, control_version FROM connections WHERE connection_id = ?",
    [connectionId],
  );
  const intents = await deps.db.query(
    "SELECT delete_id, intent FROM delete_intents",
  );
  const stateByStream = new Map(
    (
      await deps.db.query<{
        stream: string;
        head_version: number;
        head_generation: number | null;
        head_data_hash: string | null;
        last_delete_version: number;
        publish_watermark: number;
        cursor_unpublished: string | null;
        cursor_seq: number | null;
        cursor_write: number;
      }>(
        `SELECT stream, head_version, head_generation, head_data_hash, last_delete_version, publish_watermark,
              cursor_unpublished, cursor_seq, cursor_write
         FROM stream_state WHERE connection_id = ?`,
        [connectionId],
      )
    ).map(({ stream, ...state }) => [stream, state]),
  );
  const runsByStream = groupByStream(
    await deps.db.query<{
      stream: string;
      run_id: string;
      state: string;
      generation: number | null;
      decision: string;
      replace: number;
    }>(
      `SELECT rs.stream, r.run_id, r.state, r.generation, rs.decision, rs.replace
         FROM runs r JOIN run_streams rs ON rs.run_id = r.run_id
        WHERE r.connection_id = ? AND r.state = 'ended'
          AND rs.decision IN ('publish','noop','deferred','refused','discarded')
        ORDER BY rs.stream, r.run_id`,
      [connectionId],
    ),
  );
  const coveredByStream = new Map<
    string,
    { n: number; newest: number | null }
  >();
  for (const group of chunked(planned, rowsPerStatement(3, 1))) {
    const rows = await deps.db.query<{
      stream: string;
      n: number;
      newest: number | null;
    }>(
      `WITH windows(stream, start, ack) AS (VALUES ${group.map(() => "(?,?,?)").join(",")})
       SELECT w.stream, COUNT(c.seq) AS n, MAX(c.seq) AS newest
         FROM windows w LEFT JOIN record_changes c
           ON c.connection_id = ? AND c.stream = w.stream AND c.seq > w.start AND c.seq <= w.ack
        GROUP BY w.stream`,
      [
        ...group.flatMap((p) => [p.stream, p.local.publish_watermark, p.ack]),
        connectionId,
      ],
    );
    for (const { stream, ...covered } of rows)
      coveredByStream.set(stream, covered);
  }
  const omissionWindows = new Map(
    planned.flatMap((p): [string, OmissionWindow][] =>
      p.replace
        ? [[p.stream, { stream: p.stream, cutoff: p.replace }]]
        : p.replacing && p.omitting
          ? [
              [
                p.stream,
                { stream: p.stream, cutoff: p.replacing, keys: p.omitting },
              ],
            ]
          : [],
    ),
  );
  const omissionStreams = await streamsWithOmissions(deps, connectionId, [
    ...omissionWindows.values(),
  ]);
  const streams: unknown[] = [];
  for (const p of planned) {
    const state = stateByStream.get(p.stream);
    const runs = runsByStream.get(p.stream) ?? [];
    const covered = coveredByStream.get(p.stream);
    const omission = omissionWindows.get(p.stream);
    const omitted =
      omission &&
      (omissionStreams.has(p.stream)
        ? await omittedDigest(
            deps,
            connectionId,
            p.stream,
            omission.cutoff,
            omission.keys,
          )
        : EMPTY_OMISSION_DIGEST);
    streams.push([p.stream, state, runs, covered, omitted]);
  }
  return JSON.stringify([connection, log, intents, streams]);
}

/** Nothing to write: run evidence for what the log already holds, then compact. */
async function commitIdle(
  deps: LocalSyncDeps,
  connectionId: string,
  planned: readonly Planned[],
  log: LogState,
): Promise<void> {
  const statements: SqlStatement[] = [];
  for (const p of planned) {
    if (p.plan.deferred || p.rest) continue;
    if (p.local.head_version > 0 && p.local.head_data_hash !== null)
      statements.push(
        ...runPublicationStatements(connectionId, p.stream, {
          version: log.position,
          generation: p.local.head_generation ?? 1,
          dataHash: p.local.head_data_hash as `0x${string}`,
          watermark: p.ack,
          replaceBelow: undefined,
          runIds: p.runIds,
        }),
      );
    statements.push(
      {
        sql: "UPDATE stream_state SET publish_watermark = ? WHERE connection_id = ? AND stream = ? AND publish_watermark < ?",
        params: [p.ack, connectionId, p.stream, p.ack],
      },
      {
        sql: "UPDATE record_changes SET publish_blocked_reason=NULL WHERE connection_id=? AND stream=? AND seq <= ?",
        params: [connectionId, p.stream, p.ack],
      },
    );
  }
  // The changes it acknowledges may be the last a carry owes.
  if (statements.length > 0) statements.push(...completeCarry(connectionId));
  statements.push(...(await compaction(deps, connectionId, planned)));
  if (statements.length > 0)
    await deps.db.batch(withOrigin("refresh", statements));
}

async function compaction(
  deps: LocalSyncDeps,
  connectionId: string,
  planned: readonly Planned[],
): Promise<SqlStatement[]> {
  const [pending] = await deps.db.query<{ n: number }>(
    "SELECT COUNT(*) AS n FROM import_ledger WHERE connection_id = ? AND state = 'imported'",
    [connectionId],
  );
  if ((pending?.n ?? 0) > 0) return [];
  const lowest = Math.min(
    ...planned.map((p) =>
      p.plan.deferred || (p.rest && !p.included)
        ? p.local.publish_watermark
        : p.ack,
    ),
  );
  if (!Number.isFinite(lowest)) return [];
  return [
    {
      sql: "DELETE FROM record_changes WHERE connection_id = ? AND seq <= ?",
      params: [connectionId, lowest],
    },
  ];
}

async function commitRound(
  held: LocalSyncDeps,
  connectionId: string,
  entry: PendingCommit,
  clock: PhaseClock,
  assertLive?: CheckPublicationFence,
): Promise<Committed> {
  const candidate = entry.candidate;
  await invalidateExpiredCandidate(held, connectionId, entry);
  if (entry.state.kind === "invalidated")
    return { kind: "retry", conflict: false };
  const [connection] = await held.db.query<
    ConnectionRow & { control_state: string }
  >(
    "SELECT connector, ns, generation, control_state FROM connections WHERE connection_id = ?",
    [connectionId],
  );
  if (
    !connection ||
    connection.generation !== candidate.generation ||
    (await isRetired(held.db, connectionId))
  ) {
    transition(entry, "invalidated");
    return { kind: "retry", conflict: false };
  }
  const log = await readLogState(held, connectionId);
  if (
    (await basisOf(held, connectionId, candidate.planned, log)) !==
    candidate.basis
  ) {
    transition(entry, "invalidated");
    return { kind: "retry", conflict: false };
  }
  const results = (outcome: PublishResult["outcome"]): Committed => ({
    kind: "done",
    more: false,
    results: candidate.planned.map((p): PublishResult => ({
      stream: p.stream,
      outcome: p.included ? outcome : "deferred",
      watermark: p.watermark,
    })),
  });
  const scope = logScope(connection.connector, connection.ns);
  const control = controlScope(connection.connector, connection.ns);
  const keyCheck = await deriveKeyCheck(held.keys.namespaceHmac);
  const hashes = await controlHashes(keccakOf(held.streamCrypto), keyCheck);
  const metadata = {
    ...candidate.metadata,
    sizeBytes: candidate.cipher.length,
  };
  const metadataHash = await streamLogMetadataHash(metadata, held.streamCrypto);
  const signature = await held.signer.signAddData({
    ownerAddress: held.ownerAddress,
    scope,
    dataHash: candidate.dataHash,
    metadataHash,
    expectedVersion: BigInt(candidate.position),
  });
  const row = {
    scope,
    dataHash: candidate.dataHash,
    metadataHash,
    metadata,
    expectedVersion: String(candidate.position),
    signature,
    // A reset can have no refs while retaining an older registry position.
    // Only position 1 creates the log row for the first time.
    ...(candidate.position === 1
      ? { expectedHeadAbsent: true }
      : candidate.prevHash !== null
        ? { expectedHeadDataHash: candidate.prevHash }
        : {}),
  };
  // A first save creates the control row in the same request: one commit.
  const creation = candidate.createControl
    ? await controlCreation(held, control, hashes)
    : null;
  const request = {
    ownerAddress: held.ownerAddress,
    rows: creation ? [creation, row] : [row],
    requires: [controlCondition(control, connection, hashes)],
  };
  // These rows commit together or not at all, so a policy with no room for
  // them fails the save. A policy not yet known comes with the gateway's
  // refusal of the request.
  checkBatchRoom(batchBounds(held.registry), request);
  let answer;
  try {
    answer = await clock.time("registry-commit", () =>
      submitLogBatch(held, connection.connector, request, {
        ...(assertLive && { check: assertLive }),
        onAmbiguous: () => transition(entry, "ambiguous"),
      }).catch((error: unknown) => {
        if (error instanceof RegistryRefusedError)
          checkBatchRoom(batchBounds(held.registry), request);
        throw error;
      }),
    );
  } catch (error) {
    if (error instanceof RegistryLogDeleteInterrupted) {
      const statements = candidate.planned.flatMap((p) => {
        const attempt: InterruptedPublication = {
          version: candidate.position,
          generation: candidate.generation,
          dataHash: candidate.dataHash,
          watermark: p.ack,
          complete: !p.rest && !p.plan.deferred,
        };
        return p.runIds.map((runId): SqlStatement => ({
          sql: `UPDATE run_streams SET publication_attempt=?, publication_attempt_outcome=NULL
                WHERE run_id=? AND stream=? AND publication_state='pending'`,
          params: [JSON.stringify(attempt), runId, p.stream],
        }));
      });
      if (statements.length) await held.db.batch(statements);
      return {
        kind: "interrupted",
        results: candidate.planned.map(({ stream }) => ({
          stream,
          outcome: "pending",
          watermark: null,
        })),
      };
    }
    // Nothing was written: an earlier send that may have landed is settled
    // first, then the caller refuses the candidate.
    if (error instanceof RegistryBatchRouteMissingError)
      await reconcileBeforeRefusal(held, connectionId, entry);
    throw error;
  }
  if (answer === null) {
    transition(entry, "invalidated");
    return results("deferred");
  }
  if (answer.kind === "precondition_failed") {
    await reconcileBeforeRefusal(held, connectionId, entry);
    if (entry.state.kind === "uploaded") transition(entry, "refused");
    return results(
      (await controlFailed(held, connectionId, control, answer.failure, hashes))
        .result,
    );
  }
  if (!(await lifetimeHolds(held, connectionId, connection.generation))) {
    await reconcileBeforeRefusal(held, connectionId, entry);
    transition(entry, "invalidated");
    return results("deferred");
  }
  if (answer.kind === "refused") {
    // Nothing was written. The row that lost says why.
    const [created, logged] = creation
      ? answer.rows
      : [undefined, answer.rows[0]!];
    if (created?.kind === "conflict") {
      // Another device's row holds the control scope: read it.
      const { result: state } = await readControl(
        held,
        connectionId,
        connection,
        hashes,
      );
      await reconcileBeforeRefusal(held, connectionId, entry);
      transition(entry, "invalidated");
      if (state === "active") {
        await held.db.batch([markControlActive(connectionId, connection)]);
        return { kind: "retry", conflict: false };
      }
      if (state === "create") return { kind: "retry", conflict: false };
      return results(state);
    }
    const settlement = settleRow(logged!, {
      expectedVersion: row.expectedVersion,
      dataHash: row.dataHash,
    });
    if (settlement === "conflict") {
      // Another writer holds this position. Take its segments, then plan again.
      await applyConnection(held, connectionId);
      transition(entry, "reconciled");
      transition(entry, "invalidated");
      return { kind: "retry", conflict: true };
    }
    // A copy of this very row landed earlier, with the whole request that
    // held it: published.
    if (settlement !== "committed") {
      await reconcileBeforeRefusal(held, connectionId, entry);
      transition(entry, "invalidated");
      return { kind: "retry", conflict: false };
    }
  }
  transition(entry, "committed");
  if (await hasDeleteIntent(held, connection.connector)) {
    transition(entry, "invalidated");
    return results("deferred");
  }

  // The registry took the segment: record it, in one batch.
  const newRef: SegmentRef = {
    declared: true,
    position: candidate.position,
    dataHash: candidate.dataHash,
    bytes: candidate.clearBytes,
    removes: candidate.removes,
  };
  const statements: SqlStatement[] = candidate.createControl
    ? [markControlActive(connectionId, connection)]
    : [];
  statements.push(
    declarationBoundaryStatement(
      connectionId,
      candidate.generation,
      candidate.position,
      candidate.position,
      candidate.dataHash,
      metadataHash,
    ),
  );
  const touched = candidate.planned.filter((p) => p.included);
  for (const p of touched) {
    if (p.replace)
      statements.push(
        // Remember what the replace drops before it drops it (admit.ts), so a
        // run still collecting cannot bring those rows back.
        tombstoneOmissions(
          connectionId,
          p.stream,
          p.replace.o,
          p.replace.r,
          held.publishWhileCollecting === true,
        ),
        replaceDelete(connectionId, p.stream, p.replace.o, p.replace.r),
      );
    else if (p.replacing && p.omitting)
      statements.push(
        tombstoneOmissions(
          connectionId,
          p.stream,
          p.replacing.o,
          p.replacing.r,
          held.publishWhileCollecting === true,
          p.omitting,
        ),
        replaceDelete(
          connectionId,
          p.stream,
          p.replacing.o,
          p.replacing.r,
          p.omitting,
        ),
      );
  }
  for (const p of touched) {
    const meta = p.meta!;
    statements.push(
      {
        sql: `INSERT OR REPLACE INTO stream_versions (connection_id, stream, version, generation,
                head_blob, head_format, record_count, observed_at, complete, kind,
                primary_key, profile_key, profile_version)
              SELECT ?, ?, MAX(s.head_version, s.last_delete_version) + 1, ?, ?, ?,
                     (SELECT COUNT(*) FROM records r WHERE r.connection_id = ? AND r.stream = ?),
                     ?, ?, 'published', ?, ?, ?
                FROM stream_state s WHERE s.connection_id = ? AND s.stream = ?`,
        params: [
          connectionId,
          p.stream,
          candidate.generation,
          candidate.blobName,
          5,
          connectionId,
          p.stream,
          candidate.observedAt,
          meta.complete ? 1 : 0,
          JSON.stringify(meta.primaryKey),
          meta.profile.key,
          meta.profile.version,
          connectionId,
          p.stream,
        ],
      },
      {
        sql: `UPDATE stream_state SET primary_key = ?, profile_key = ?, profile_version = ?, complete = ?,
                head_version = MAX(head_version, last_delete_version) + 1,
                head_generation = ?, head_data_hash = ?, head_blob = ?,
                needs_full = CASE WHEN ? = 1 THEN 0 ELSE needs_full END
              WHERE connection_id = ? AND stream = ?`,
        params: [
          JSON.stringify(meta.primaryKey),
          meta.profile.key,
          meta.profile.version,
          meta.complete ? 1 : 0,
          candidate.generation,
          candidate.dataHash,
          candidate.blobName,
          meta.complete ? 1 : 0,
          connectionId,
          p.stream,
        ],
      },
    );
  }
  statements.push(
    ...(await candidateAcknowledgements(
      held,
      connectionId,
      candidate,
      "direct",
    )),
  );
  const committedLog = {
    position: candidate.position,
    base: candidate.base,
    refs: [...candidate.refs, newRef],
    snapshot: candidate.snapshot,
  };
  statements.push(
    writeLogState(connectionId, committedLog),
    ...(await compaction(held, connectionId, candidate.planned)),
  );
  await clock.time("local-commit", () =>
    held.db.batch(withOrigin("refresh", statements)),
  );

  await invalidateCompaction(held, connectionId);
  const more = candidate.planned.some((p) => p.rest);
  if (!more)
    captureCompaction(held, {
      connectionId,
      connector: candidate.connector,
      ns: candidate.ns,
      generation: candidate.generation,
      keyCheck,
      scope,
      log: committedLog,
    });
  return {
    kind: "done",
    more,
    results: publishedResults(connectionId, candidate),
  };
}

function publishedResults(
  connectionId: string,
  candidate: Candidate,
): PublishResult[] {
  return candidate.planned.map((p): PublishResult => ({
    stream: p.stream,
    outcome: p.included ? "published" : p.plan.deferred ? "deferred" : "noop",
    watermark: p.ack,
    ...(p.included && {
      publication: {
        connectionId,
        connector: candidate.connector,
        ns: candidate.ns,
        stream: p.stream,
        head: {
          version: candidate.position,
          generation: candidate.generation,
          dataHash: candidate.dataHash,
        },
        watermark: p.ack,
        runIds: p.runIds,
      },
    }),
  }));
}

/**
 * How the device learned that its candidate committed. `"direct"`: the
 * registry answered the commit, so the candidate's segment is the newest the
 * device holds. `"history"`: a reply was lost and the device applied the
 * registry's history before it acknowledges; that apply staged the cursor of
 * the candidate's segment and of every later one.
 */
type Acknowledged = "direct" | "history";

async function candidateAcknowledgements(
  held: LocalSyncDeps,
  connectionId: string,
  candidate: Candidate,
  acknowledged: Acknowledged,
): Promise<SqlStatement[]> {
  const statements: SqlStatement[] = [];
  const touched = candidate.planned.filter((p) => p.included);
  // The deletions and omissions this segment sends become tombstones with its
  // acknowledgement, on the direct path and when history shows the commit
  // landed. Compaction prunes the changes that recorded them, and a record
  // removed and published must stay removed when a late seed fills the
  // stream (`late-seed`). A segment this device applies from the log writes
  // the same rows through `operationStatements`.
  for (const p of touched)
    if (p.meta)
      appendAll(
        statements,
        tombstoneStatements(
          connectionId,
          await prepareOperations(
            [p.meta],
            p.operations.filter(
              (op): op is LogDelete | LogCompletion =>
                op.kind === "delete" || op.kind === "complete",
            ),
          ),
        ),
      );
  // A replace still under way read the stream at its basis; the segment this
  // round committed is this device's own, so the basis moves to it (after the
  // head columns above have).
  for (const p of touched)
    if (p.replacing)
      statements.push({
        sql: `UPDATE run_streams SET
                basis_version = (SELECT head_version FROM stream_state WHERE connection_id = ? AND stream = ?),
                basis_data_hash = ?, basis_generation = ?
               WHERE run_id = ? AND stream = ? AND replace = 1
                 AND (SELECT head_data_hash FROM stream_state WHERE connection_id = ? AND stream = ?) = ?`,
        params: [
          connectionId,
          p.stream,
          candidate.dataHash,
          candidate.generation,
          p.replacing.r,
          p.stream,
          connectionId,
          p.stream,
          candidate.dataHash,
        ],
      });
  for (const p of candidate.planned) {
    if (p.plan.deferred) continue;
    if (!p.rest)
      statements.push(
        ...runPublicationStatements(connectionId, p.stream, {
          version: candidate.position,
          generation: candidate.generation,
          dataHash: candidate.dataHash,
          watermark: p.ack,
          replaceBelow: p.replace ?? undefined,
          runIds: p.runIds,
        }),
      );
    // The cursor this segment carried is published. After a direct commit it
    // is the log's cursor for the stream: this device's entry takes it, as if
    // it applied its own segment. After a history apply the staged cursor is
    // already the log's (this segment's, or a later segment's that wins in log
    // order), so it stays. A newer one a run end saved since stays, and so
    // does the entry that run wrote: the match is on the write, since a later
    // write can store the same cursor (its entry moved away and back).
    if (p.included && p.cursor !== null)
      statements.push(
        ...(acknowledged === "direct"
          ? [
              {
                sql: `UPDATE stream_state SET cursor_applied = cursor_unpublished
                       WHERE connection_id = ? AND stream = ? AND cursor_unpublished = ? AND cursor_write = ?`,
                params: [
                  connectionId,
                  p.stream,
                  p.cursor.saved,
                  p.cursor.write,
                ],
              },
            ]
          : []),
        {
          sql: `UPDATE stream_state SET cursor_unpublished = NULL, cursor_seq = NULL, cursor_children = NULL
                 WHERE connection_id = ? AND stream = ? AND cursor_unpublished = ? AND cursor_write = ?`,
          params: [connectionId, p.stream, p.cursor.saved, p.cursor.write],
        },
      );
    if (p.included || !p.rest)
      statements.push(
        {
          sql: "UPDATE stream_state SET publish_watermark = ? WHERE connection_id = ? AND stream = ? AND publish_watermark < ?",
          params: [p.ack, connectionId, p.stream, p.ack],
        },
        {
          sql: "UPDATE record_changes SET publish_blocked_reason=NULL WHERE connection_id=? AND stream=? AND seq <= ?",
          params: [connectionId, p.stream, p.ack],
        },
      );
  }

  return statements;
}

async function reconcileBeforeRefusal(
  held: LocalSyncDeps,
  connectionId: string,
  entry: PendingCommit,
) {
  if (!hasAmbiguousCommit(entry)) return;
  await reconcileCandidate(held, connectionId, entry);
}

async function reconcileCandidate(
  held: LocalSyncDeps,
  connectionId: string,
  entry: PendingCommit,
): Promise<readonly PublishResult[] | null> {
  const candidate = entry.candidate;
  const scope = logScope(candidate.connector, candidate.ns);
  const read = await held.registry.read(scope);
  if (isInvalidated(entry)) {
    transition(entry, "reconciled");
    return null;
  }
  // Apply the registry's history before looking at the local basis. Applying
  // preserves newer local rows; acknowledgement covers only this candidate's
  // runs and watermark, never the collector that ended while its reply was lost.
  await applyConnection(held, connectionId, [{ scope, read }]);
  await invalidateExpiredCandidate(held, connectionId, entry);
  if (isInvalidated(entry)) {
    transition(entry, "reconciled");
    return null;
  }
  const log = await readLogState(held, connectionId);
  const own =
    read.found &&
    read.version >= candidate.position &&
    log.refs.some(
      (r) =>
        r.position === candidate.position && r.dataHash === candidate.dataHash,
    );
  if (!own) {
    transition(entry, "reconciled");
    transition(entry, "invalidated");
    return null;
  }
  transition(entry, "committed");
  await held.db.batch(
    withOrigin("refresh", [
      ...(await candidateAcknowledgements(
        held,
        connectionId,
        candidate,
        "history",
      )),
      ...(await compaction(held, connectionId, candidate.planned)),
    ]),
  );
  return publishedResults(connectionId, candidate);
}
