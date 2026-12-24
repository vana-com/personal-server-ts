import { releaseUnheldApplyPayloads } from "./log-scratch.js";
import { isStreamAead } from "../stream-sync/stream-aead.js";
import { logMember, sameHash } from "./log-replication-evidence.js";
import { applyReplicatedLog } from "./log-replication-apply.js";
import { readCustodyObject } from "./log-custody.js";
import {
  ConnectionEvidence,
  type ValidatedOutcome,
  observedRegistryHint,
  observeLogGeneration,
  readCurrentLog,
} from "./log-observation.js";
import { logSuperseded } from "./log-superseded.js";
import {
  readDeclarationBoundary,
  observeDeclaration,
  validateDeclarationChain,
} from "./log-declaration-chain.js";
import {
  assertStreamLogDeclaration,
  ciphertextLogMetadata,
  ciphertextSha256,
  streamLogMetadataHash,
  snapshotPartDeclaration,
} from "../stream-sync/log-metadata.js";
import {
  loadBootstrap,
  discardBootstrap,
  FalseRemovalFact,
} from "./log-bootstrap.js";
// The reader of the stream-sync log (stream-sync/src/log.ts).
//
// One registry read says the log's position. A device at position n fetches
// the newest segment (the head: it lists the older ones) and then only the
// segments after n, and applies them in position order, one batch each. A
// segment's operations are order- and duplicate-insensitive: an upsert merges
// by greatest observation stamp, and every delete and omission leaves a
// tombstone `(stream, pk_hash, stamp, rank)` that an upsert below it cannot
// pass (see `OMISSION_RANK`: an observation at an omission's cutoff passes, one
// at an explicit delete's stamp does not). So the order of delivery matters only for gap detection: position n+1
// is never applied before n, and a segment that cannot be fetched stops the
// pass there (the position stays; the next pass tries again).
//
// A device that is behind the log's `base` installs the snapshot the head
// names, then applies the tail. A registry that is BEHIND this device (a
// rollback or restore) whose row is one this device applied lost only rows:
// this device commits the segments it applied above it again, in order
// (`log-recommit.ts`). A registry that names another segment at a position
// this device applied is not a continuation: the rows, tombstones and
// checkpoints this device holds came from segments the log no longer has.
// This device queues what only those segments held as changes of its own and
// reads the registry's log from the last position both agree on
// (`log-rebase.ts`).

import {
  classifyStreamRow,
  controlScope,
  digestSegment,
  KEY_PIECE_LOG_FORMAT,
  digestSnapshotPart,
  encodeSegment,
  encodeSnapshotPart,
  logScope,
  planOpsSince,
  segmentBlobName,
  segmentRemoves,
  snapshotPartBlobName,
  verifySegment,
  verifySnapshotPart,
  type ControlHashes,
  type LogStreamMeta,
  type Segment,
  type SegmentRef,
  type SnapshotPartRef,
  type SnapshotPointer,
  type WireSegment,
  type WireSnapshotPart,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { keccakOf } from "../stream-sync/crypto-port.js";
import { PARTS_IN_FLIGHT } from "../stream-sync/storage-retry.js";
import { openSpool, SpooledObjectGoneError, type Spool } from "./log-spool.js";
import { resolveBodies } from "./log-bodies.js";
import { announceApplied } from "./apply-progress.js";
import { cursorApplied } from "./cursor.js";
import type { LocalReadDeps } from "./deps.js";
import { DeleteEpochChanged } from "./delete-epoch.js";
import type { SqlStatement } from "./driver.js";
import {
  applyBatch,
  applyInGroups,
  stageBatch,
  streamHeadStatements,
  streamStateStatement,
  type BatchStep,
  type OperationBatch,
  type PassItem,
} from "./log-batch.js";
import {
  loadKeyed,
  keyedLoadBlocked,
  planKeyedLoad,
  rebaselineKeyedLoad,
  unfinishedKeyedLoad,
  type KeyedSource,
} from "./log-keyed.js";
import { heldKeys, removalsOf } from "./log-progressive.js";
import {
  LogDivergedError,
  readKeyedPending,
  readLogState,
  writeLogState,
  type LogState,
} from "./log-state.js";
import type { LogRecovery } from "./log-recovery.js";
import { UpdateRequiredError } from "./update-required.js";
import {
  failedRowStatement,
  noteMarkedFailed,
  failureCode,
  hideStoredRows,
  partialRowStatement,
  type PartialIdentity,
} from "./partial-load.js";

export { recordKeyOfKey } from "./log-batch.js";
export {
  LogDivergedError,
  readLogState,
  writeLogState,
  type LogState,
} from "./log-state.js";

/**
 * Apply one segment's operations to local state, in one batch (origin
 * `remote`). Safe to repeat and to run in any order against other segments:
 * see the file comment. With `state`, the log position is written in the same
 * batch, so a position never runs ahead of the rows it stands for.
 */

export async function applySegmentOperations(
  deps: LocalReadDeps,
  connectionId: string,
  segment: Segment,
  state?: LogState,
): Promise<void> {
  const { dataHash, blobName } = await digestSegment(
    keccakOf(deps.streamCrypto),
    encodeSegment(segment),
  );
  await applyBatch(deps, connectionId, segment, { dataHash, blobName }, state);
}

/**
 * Apply one snapshot part: its entries are upserts and deletes, applied as the
 * operations of a segment are (in any order, any number of times).
 */
export async function applySnapshotPart(
  deps: LocalReadDeps,
  connectionId: string,
  part: WireSnapshotPart,
  state?: LogState,
): Promise<void> {
  const bytes = encodeSnapshotPart(part);
  const { dataHash, blobName } = await digestSnapshotPart(
    keccakOf(deps.streamCrypto),
    bytes,
  );
  await applyBatch(
    deps,
    connectionId,
    {
      generation: part.generation,
      observedAt: 0,
      streams: part.streams,
      operations: part.entries,
      scope: logScope(part.connector, part.ns),
    },
    { dataHash, blobName },
    state,
  );
}

export interface LogApplyContext {
  readonly connector: string;
  readonly ns: string;
  readonly generation: number;
  readonly keyCheck: string;
  readonly hashes: ControlHashes;
  /**
   * The log row from the caller's listing. Refresh a row behind or naming a
   * different head at this device's position before trusting it.
   */
  readonly read?: Awaited<ReturnType<LocalReadDeps["registry"]["read"]>>;
  readonly controlRead?: Awaited<ReturnType<LocalReadDeps["registry"]["read"]>>;
}

/**
 * Bring this device to the log's position. One registry read (or the one the
 * caller holds), one GET for the newest segment, one GET for each older segment
 * this device lacks.
 */
export async function applyLogWith(
  recovery: LogRecovery,
  deps: LocalReadDeps,
  connectionId: string,
  context: LogApplyContext,
  evidence = new ConnectionEvidence(
    deps,
    connectionId,
    controlScope(context.connector, context.ns),
  ),
): Promise<ValidatedOutcome<{ readonly applied: number }>> {
  if (context.controlRead) await evidence.control(context.controlRead);
  else evidence.requireActiveControl(context.generation, context.hashes);
  return evidence.settle(
    await applyLogPlan(recovery, deps, connectionId, context, evidence),
  );
}

async function applyLogPlan(
  recovery: LogRecovery,
  deps: LocalReadDeps,
  connectionId: string,
  context: LogApplyContext,
  evidence: ConnectionEvidence,
  rebased = false,
): Promise<{ readonly applied: number }> {
  const scope = logScope(context.connector, context.ns);
  observeLogGeneration(deps, connectionId, context.generation);
  evidence.continueInLifetime();
  const local = await readLogState(deps, connectionId);
  // A log that does not continue this device's history: put back what only
  // that history held, then read the log from where both agree. Once per
  // pass: a log that diverges again under the second read is refused.
  const originalDeps = deps;
  const rebase = async (registry: readonly SegmentRef[], why: string) => {
    if (rebased) throw new LogDivergedError(why);
    await recovery.rebaseOnLog(deps, connectionId, context, local, registry);
    return applyLogPlan(
      recovery,
      originalDeps,
      connectionId,
      { ...context, read: undefined },
      evidence,
      true,
    );
  };
  const lastRef = local.refs.at(-1);
  const hint = context.read && observedRegistryHint(deps, scope, context.read);
  let read = await readCurrentLog(deps, connectionId, scope, hint);
  let classification = classifyStreamRow(read, context.hashes);
  if (
    read.found &&
    (read.version < local.position ||
      (read.version === local.position &&
        lastRef?.dataHash.toLowerCase() !== read.dataHash.toLowerCase() &&
        (lastRef?.position === local.position ||
          classification !== "tombstoned"))) &&
    read === hint
  ) {
    read = await readCurrentLog(deps, connectionId, scope);
    classification = classifyStreamRow(read, context.hashes);
  }
  read = evidence.log(scope, read);
  if (deps.replication)
    return applyReplicatedLog(
      deps,
      deps.replication,
      connectionId,
      context,
      evidence,
      local,
      read,
      (member, metadata, cipher) =>
        fetchSegment(
          deps,
          scope,
          context,
          member.dataHash,
          member.position,
          false,
          member.metadataHash,
          false,
          metadata,
          cipher,
        ),
      (ref) => fetchSnapshotPart(deps, scope, context, ref, 0),
    ).catch(async (error: unknown) => {
      // Staging writes precede the preview/final batch. Keep payloads pinned
      // by committed previews and release scratch from this failed pass.
      await deps.db.batch([releaseUnheldApplyPayloads(connectionId)]);
      throw error;
    });
  if (
    classification !== "present" ||
    !read.found ||
    read.version !== local.position ||
    read.dataHash.toLowerCase() !== lastRef?.dataHash.toLowerCase()
  ) {
    evidence.checkpoint()();
    await logSuperseded(deps, connectionId);
  }
  deps = { ...deps, db: evidence.writer(deps.db) };
  const [bootstrap] = await deps.db.query<{ generation: number; base: number }>(
    "SELECT generation,base FROM bootstrap_load WHERE connection_id=?",
    [connectionId],
  );
  if (
    bootstrap &&
    (classification !== "present" ||
      bootstrap.generation !== context.generation ||
      deps.bootstrapFirstLoad === false ||
      deps.progressiveFirstLoad !== true)
  )
    await discardBootstrap(deps, connectionId);
  if (!read.found || classification === "absent") return { applied: 0 };
  // Rows an unfinished key-ordered load left (see `log-keyed.ts`) lie beyond
  // this device's position, and only a key-ordered load that covers them may
  // move it. So while the marker stands, no branch below may write a cursor:
  // not the lifetime branches, which write `log_state` without applying
  // anything, and not a device that somehow holds both a cursor and the marker.
  // A log that cannot finish that load (`keyedLoadBlocked`) ends it instead:
  // the marker and its rows go, and the first load starts again from the log.
  let pending = await readKeyedPending(deps, connectionId);
  if (pending !== null) {
    const [held] = await deps.db.query<{
      delete_connector: string | null;
      delete_epoch: number | null;
      current: number;
    }>(
      `SELECT delete_connector,delete_epoch,COALESCE((SELECT epoch FROM connector_delete_epochs WHERE connector=?),0) AS current FROM log_keyed_pending WHERE connection_id=?`,
      [context.connector, connectionId],
    );
    if (
      !held ||
      !(
        (held.delete_connector === null &&
          held.delete_epoch === null &&
          held.current === 0) ||
        (held.delete_connector === context.connector &&
          held.delete_epoch !== null &&
          held.delete_epoch === held.current)
      )
    ) {
      if (
        held &&
        ((held.delete_connector === context.connector &&
          held.delete_epoch !== null &&
          held.delete_epoch < held.current) ||
          (held.delete_connector === null &&
            held.delete_epoch === null &&
            held.current > 0))
      )
        await rebaselineKeyedLoad(deps, connectionId, "delete epoch changed", {
          connector: held.delete_connector,
          epoch: held.delete_epoch,
        });
      throw new DeleteEpochChanged(context.connector);
    }
  }
  if (pending !== null && local.position !== 0)
    throw unfinishedKeyedLoad(pending, "this device holds a cursor above 0");

  if (classification === "tombstoned") {
    if (pending !== null)
      throw unfinishedKeyedLoad(pending, "the log is of an ended lifetime");
    // The log of an ended lifetime. A new one begins after its version.
    if (read.version <= local.position) return { applied: 0 };
    await deps.db.batch([
      writeLogState(connectionId, {
        position: read.version,
        base: read.version,
        refs: [],
        snapshot: null,
      }),
    ]);
    return { applied: 0 };
  }

  const boundary = await readDeclarationBoundary(
    deps,
    connectionId,
    context.generation,
  );
  // A registry behind this device is a rollback or a restore. The segments
  // above its position are still in storage, and this device applied them: it
  // commits them again, in order (`recommitApplied`), so the log is the one
  // this device's rows are the fold of. A registry row this device did not
  // apply is another history, which this device rebases onto.
  if (local.position > read.version) {
    // Authenticate and latch the presented head before recovery reads any of
    // its predecessors, parts or out-of-line bodies.
    await fetchWireSegment(
      deps,
      scope,
      context,
      read.dataHash,
      read.version,
      read.metadataHash,
    );
    try {
      await recovery.recommitApplied(
        deps,
        connectionId,
        context,
        local,
        read,
        evidence,
      );
      return { applied: 0 };
    } catch (error) {
      if (!(error instanceof LogDivergedError)) throw error;
      const named = await fetchSegment(
        deps,
        scope,
        context,
        read.dataHash,
        read.version,
        false,
        read.metadataHash,
      );
      await validateDeclarationChain(
        deps,
        connectionId,
        named.segment,
        read.dataHash,
        read.metadataHash,
        async (ref) =>
          (
            await fetchWireSegment(
              deps,
              scope,
              context,
              ref.dataHash,
              ref.position,
            )
          ).segment,
        (ref) =>
          fetchWireSnapshotPart(
            deps,
            scope,
            context,
            ref,
            named.segment.snapshot!.position,
          ),
      );
      return rebase(
        [
          ...named.segment.refs,
          {
            position: read.version,
            dataHash: read.dataHash.toLowerCase() as `0x${string}`,
            bytes: named.bytes,
          },
        ],
        error.message,
      );
    }
  }

  if (
    read.version === local.position &&
    lastRef?.dataHash.toLowerCase() === read.dataHash.toLowerCase() &&
    boundary?.checked_position === read.version &&
    boundary.checked_hash === read.dataHash.toLowerCase() &&
    boundary.checked_metadata_hash === read.metadataHash.toLowerCase()
  )
    return { applied: 0 };

  const newest = await fetchSegment(
    deps,
    scope,
    context,
    read.dataHash,
    read.version,
    false,
    read.metadataHash,
  );
  const head = newest.segment;
  if (head.snapshot?.position === 0)
    throw new UpdateRequiredError(
      "A genesis seed requires verified replication evidence",
      1,
    );
  if (head.generation < context.generation) {
    if (pending !== null)
      throw unfinishedKeyedLoad(pending, "the log is of an earlier lifetime");
    // A log of an earlier lifetime holds none of this one. It moves this
    // device's lineage only forward, as the tombstone branch does: at or behind
    // the position it holds, an empty lineage would erase valid references.
    if (read.version <= local.position) return { applied: 0 };
    await deps.db.batch([
      writeLogState(connectionId, {
        position: read.version,
        base: read.version,
        refs: [],
        snapshot: null,
      }),
    ]);
    return { applied: 0 };
  }
  if (head.generation > context.generation) return { applied: 0 };
  // This device's first install of the connection's log. What it holds from
  // before goes into the log with its next publish (`log-seed.ts`). An
  // unfinished key-ordered load already passed here at its start.
  if (local.position === 0 && pending === null)
    await recovery.seedFromRecords(deps, connectionId);

  const verifiedRefs = await validateDeclarationChain(
    deps,
    connectionId,
    head,
    read.dataHash,
    read.metadataHash,
    async (ref) =>
      (await fetchWireSegment(deps, scope, context, ref.dataHash, ref.position))
        .segment,
    (ref) =>
      fetchWireSnapshotPart(deps, scope, context, ref, head.snapshot!.position),
  );
  const headRef: SegmentRef = {
    ...(head.metadata ? { declared: true as const } : {}),
    position: head.position,
    dataHash: read.dataHash.toLowerCase() as `0x${string}`,
    bytes: newest.bytes,
    removes: segmentRemoves(head.operations),
  };
  const allRefs: SegmentRef[] = [...verifiedRefs, headRef];
  // The segment this device applied last must be the one the log names at that
  // position. Another history that reuses the position (a rolled-back log that
  // grew again) is not a tail to apply on top of what this device holds.
  if (lastRef && lastRef.position === local.position) {
    const named = allRefs.find((ref) => ref.position === lastRef.position);
    if (
      named &&
      named.dataHash.toLowerCase() !== lastRef.dataHash.toLowerCase()
    )
      return rebase(
        allRefs,
        `apply: the log names a different segment at position ${lastRef.position} than this device applied`,
      );
  }
  const missingHead =
    local.position > head.base &&
    local.position <= head.position &&
    lastRef?.position !== local.position;
  // An older lifetime could leave only a cursor at this position. Replay the
  // current lifetime from its snapshot and tail instead of skipping its head.
  const since = missingHead ? head.base : local.position;
  let plan = planOpsSince(head, headRef, since);
  let snapshot: SnapshotPointer | null = missingHead ? head.snapshot : null;
  let gap = missingHead;
  if (plan.kind === "gap") {
    if (plan.reason === "ahead_of_head")
      return rebase(
        allRefs,
        `apply: the log's newest position ${head.position} is behind this device at ${since}`,
      );
    gap = true;
    plan = planOpsSince(head, headRef, head.base);
    snapshot = head.snapshot ?? null;
  }
  const tail = plan.kind === "segments" ? plan.refs : [];
  if (pending !== null) {
    const last = tail.at(-1);
    const blocked = keyedLoadBlocked(deps, pending, {
      snapshotPresent:
        snapshot !== null || head.format === KEY_PIECE_LOG_FORMAT,
      target: last
        ? {
            position: last.position,
            base: head.base,
            refs: allRefs.filter((ref) => ref.position <= last.position),
            snapshot: head.snapshot,
          }
        : null,
    });
    if (blocked !== null) {
      await rebaselineKeyedLoad(deps, connectionId, blocked);
      pending = null;
    }
  }
  // A first load of a log too big for one commit loads key by key (see
  // `log-keyed.ts`), whether or not the host shows streams while they load. On a
  // log whose keys arrive in no key order, a segment-by-segment load rewrites a
  // table's random-hash indexes in every commit: on a 198k-row source it writes
  // 1.6x the pages the key ranges do and keeps the Web worker busy about twice
  // as long. The segment-by-segment load takes the logs that fit one commit's budget, and
  // what a key-ordered load cannot take (a snapshot, a device that holds
  // streams). The key-ordered load lists the source at the head all the same.
  const stagedPayloads = head.format === KEY_PIECE_LOG_FORMAT;
  if (bootstrap) {
    const staged = await deps.db.query<{ position: number; data_hash: string }>(
      "SELECT position,data_hash FROM bootstrap_segments",
    );
    if (
      stagedPayloads ||
      snapshot !== null ||
      bootstrap.base !== head.base ||
      staged.some(
        (row) =>
          !allRefs.some(
            (ref) =>
              ref.position === row.position &&
              ref.dataHash.toLowerCase() === row.data_hash,
          ),
      )
    )
      await discardBootstrap(deps, connectionId);
  }
  if (
    !stagedPayloads &&
    deps.bootstrapFirstLoad !== false &&
    deps.progressiveFirstLoad === true &&
    local.position === 0 &&
    snapshot === null &&
    pending === null &&
    tail.length
  ) {
    const applied = await loadBootstrap({
      deps,
      connectionId,
      generation: context.generation,
      base: head.base,
      head,
      refs: tail,
      fetch: async (ref) =>
        (await fetchSegment(deps, scope, context, ref.dataHash, ref.position))
          .segment,
      state: {
        position: head.position,
        base: head.base,
        refs: allRefs,
        snapshot: head.snapshot,
      },
    });
    if (applied !== null) return { applied };
  }
  const buckets = stagedPayloads
    ? null
    : await planKeyedLoad(
        deps,
        connectionId,
        local,
        snapshot !== null,
        tail,
        pending,
      );
  const progressive =
    !stagedPayloads &&
    deps.progressiveFirstLoad === true &&
    pending === null &&
    buckets === null;
  if (gap && progressive) {
    const after = planOpsSince(head, headRef, head.base);
    return {
      applied: await loadProgressively(
        deps,
        connectionId,
        scope,
        context,
        head,
        allRefs,
        head.snapshot ?? null,
        after.kind === "segments" ? after.refs : [],
      ),
    };
  }
  if (tail.length === 0 && snapshot === null && pending === null)
    return { applied: 0 };
  if (progressive)
    return {
      applied: await loadProgressively(
        deps,
        connectionId,
        scope,
        context,
        head,
        allRefs,
        snapshot,
        tail,
      ),
    };

  if (buckets !== null) {
    const listing =
      deps.progressiveFirstLoad === true
        ? await listKeyedLoad(deps, connectionId, context, head, tail)
        : null;
    try {
      await loadKeyed(
        deps,
        connectionId,
        tail.map((ref) =>
          segmentSource(deps, scope, context, head, allRefs, ref),
        ),
        buckets,
      );
    } catch (error) {
      await listing?.failed(error);
      throw error;
    }
    return { applied: tail.length };
  }

  const items: PassItem[] = [
    ...snapshotItems(
      deps,
      connectionId,
      scope,
      context,
      head,
      allRefs,
      snapshot,
    ),
    ...tail.map((ref) =>
      segmentItem(deps, connectionId, scope, context, head, allRefs, ref),
    ),
  ];
  await applyInGroups(deps, items, {
    firstAlone: false,
    serial: stagedPayloads,
  });
  return { applied: items.length };
}

/**
 * One segment of the tail as a batch of the pass: fetched (the newest is
 * already in hand), verified, staged, with the position it carries.
 */
function segmentItem(
  deps: LocalReadDeps,
  connectionId: string,
  scope: string,
  context: Pick<LogApplyContext, "connector" | "ns" | "keyCheck">,
  head: WireSegment,
  allRefs: readonly SegmentRef[],
  ref: SegmentRef,
): PassItem {
  return {
    bytes: ref.bytes,
    stage: async () => {
      const segment =
        ref.position === head.position
          ? head
          : (
              await fetchSegment(
                deps,
                scope,
                context,
                ref.dataHash,
                ref.position,
              )
            ).segment;
      return stageBatch(
        deps,
        connectionId,
        { ...segment, scope },
        {
          dataHash: ref.dataHash.toLowerCase(),
          blobName: segmentBlobName(ref.dataHash),
        },
        {
          position: ref.position,
          base: head.base,
          refs: allRefs.filter((r) => r.position <= ref.position),
          snapshot: head.snapshot,
        },
      );
    },
  };
}

/** One segment of the tail as a source of the keyed load. */
function segmentSource(
  deps: LocalReadDeps,
  scope: string,
  context: Pick<LogApplyContext, "connector" | "ns" | "keyCheck">,
  head: WireSegment,
  allRefs: readonly SegmentRef[],
  ref: SegmentRef,
): KeyedSource {
  return {
    bytes: ref.bytes,
    load: async () => ({
      batch:
        ref.position === head.position
          ? head
          : (
              await fetchSegment(
                deps,
                scope,
                context,
                ref.dataHash,
                ref.position,
              )
            ).segment,
      identity: {
        dataHash: ref.dataHash.toLowerCase(),
        blobName: segmentBlobName(ref.dataHash),
      },
    }),
    state: {
      position: ref.position,
      base: head.base,
      refs: allRefs.filter((r) => r.position <= ref.position),
      snapshot: head.snapshot,
    },
  };
}

/**
 * The parts of the snapshot a reader behind `head.base` installs, as batches
 * of the pass. The position moves to the snapshot's only with the last part,
 * in the same batch, so an interrupted install is repeated, never half
 * believed. Idempotent.
 */
function snapshotItems(
  deps: LocalReadDeps,
  connectionId: string,
  scope: string,
  context: Pick<LogApplyContext, "connector" | "ns" | "keyCheck">,
  head: WireSegment,
  allRefs: readonly SegmentRef[],
  snapshot: SnapshotPointer | null,
): PassItem[] {
  if (snapshot === null) return [];
  return snapshot.parts.map((ref, index) => ({
    bytes: ref.bytes,
    stage: async () => {
      const part = await fetchSnapshotPart(
        deps,
        scope,
        context,
        ref,
        snapshot.position,
      );
      if (part.index !== index)
        throw new Error("apply: invalid log snapshot part (inconsistent)");
      return stageBatch(
        deps,
        connectionId,
        {
          generation: part.generation,
          observedAt: 0,
          streams: part.streams,
          operations: part.entries,
          scope,
        },
        {
          dataHash: ref.dataHash.toLowerCase(),
          blobName: snapshotPartBlobName(ref.dataHash),
        },
        index === snapshot.parts.length - 1
          ? {
              position: snapshot.position,
              base: head.base,
              refs: allRefs.filter((r) => r.position <= snapshot.position),
              snapshot,
            }
          : undefined,
      );
    },
  }));
}

/**
 * One segment, fetched, decrypted and verified against the hash and position.
 * With `deletionsOnly` the upserts are dropped before their out-of-line bodies
 * are fetched: a reader that wants only what the log removed pays for no body.
 */
export async function fetchSegment(
  deps: LocalReadDeps,
  scope: string,
  context: Pick<LogApplyContext, "connector" | "ns" | "keyCheck">,
  dataHash: string,
  position: number,
  deletionsOnly = false,
  metadataHash?: string,
  latchDeclaration = true,
  inventoryMetadata?: unknown,
  prefetchedCipher?: Uint8Array,
): Promise<{
  segment: WireSegment & { scope: string };
  bytes: number;
  cipherBytes: number;
}> {
  const { segment, bytes, cipherBytes } = await fetchWireSegment(
    deps,
    scope,
    context,
    dataHash,
    position,
    metadataHash,
    undefined,
    latchDeclaration,
    inventoryMetadata,
    prefetchedCipher,
  );
  const operations = deletionsOnly
    ? segment.operations.filter((op) => !isUpsert(op))
    : segment.operations;
  return {
    segment: {
      ...segment,
      scope,
      operations:
        segment.format === KEY_PIECE_LOG_FORMAT
          ? operations
          : await resolveBodies(deps, scope, operations),
    },
    bytes,
    cipherBytes,
  };
}

/**
 * A segment fetched, decrypted and verified, its out-of-line bodies still
 * named, not read. A caller that only carries a body forward (a fold into a
 * snapshot) has no use for its bytes, and a record may be megabytes.
 */
export async function fetchWireSegment(
  deps: LocalReadDeps,
  scope: string,
  context: Pick<LogApplyContext, "connector" | "ns" | "keyCheck">,
  dataHash: string,
  position: number,
  metadataHash?: string,
  signal?: AbortSignal,
  latchDeclaration = true,
  inventoryMetadata?: unknown,
  prefetchedCipher?: Uint8Array,
): Promise<{ segment: WireSegment; bytes: number; cipherBytes: number }> {
  if (
    inventoryMetadata === undefined &&
    metadataHash === undefined &&
    deps.replication
  ) {
    const [connection] = await deps.db.query<{ generation: number }>(
      "SELECT generation FROM connections WHERE connection_id=?",
      [controlScope(context.connector, context.ns)],
    );
    if (connection) {
      const slot = {
        owner: deps.ownerAddress,
        scope,
        position,
        generation: connection.generation,
      };
      const outcome = await deps.replication.readSlot(slot, undefined, signal);
      if (outcome.kind === "receipt" && outcome.metadata !== undefined) {
        const member = logMember(
          outcome.receipt,
          slot,
          deps.replication.environment,
        );
        if (
          !member ||
          !sameHash(member.dataHash, dataHash) ||
          !(await deps.replication.verifyReceipt(outcome.receipt))
        )
          throw new Error(
            "apply: historical log locator lacks signed evidence",
          );
        inventoryMetadata = outcome.metadata;
        metadataHash = member.metadataHash;
      }
    }
  }
  const locator = ciphertextLogMetadata(inventoryMetadata, scope);
  if (
    locator &&
    (!metadataHash ||
      (await streamLogMetadataHash(locator, deps.streamCrypto)) !==
        metadataHash.toLowerCase())
  )
    throw new Error("apply: stream-log metadata hash mismatch");
  if (locator && !deps.replication)
    throw new Error(
      "apply: replicated connection awaits a verified lifetime mapping",
    );
  const name = locator
    ? locator.cipherSha256.slice(2)
    : segmentBlobName(dataHash);
  const cipher =
    locator && deps.replication?.custody
      ? (prefetchedCipher ??
        (await readCustodyObject(deps, scope, locator, signal)))
      : await deps.blobs.get(`${scope}/${name}`, signal);
  signal?.throwIfAborted();
  if (cipher === null)
    throw new Error(`apply: missing log segment ${position}`);
  if (
    locator &&
    (cipher.length !== locator.sizeBytes ||
      ciphertextSha256(cipher) !== locator.cipherSha256)
  )
    throw new Error("apply: log ciphertext differs from signed metadata");
  if (locator && !isStreamAead(cipher))
    throw new Error("apply: v3 log requires STREAM AEAD");
  const verified = await verifySegment(
    keccakOf(deps.streamCrypto),
    await deps.keys.decrypt(scope, cipher),
    {
      dataHash,
      connector: context.connector,
      ns: context.ns,
      keyCheck: context.keyCheck,
      position,
    },
  );
  if (verified.kind === "unsupported_format")
    throw new UpdateRequiredError(
      `apply: invalid log segment ${position} (unsupported_format)`,
      verified.format,
    );
  if (verified.kind !== "ok")
    throw new Error(
      `apply: invalid log segment ${position} (${verified.kind})`,
    );
  const boundary = await readDeclarationBoundary(
    deps,
    controlScope(context.connector, context.ns),
    verified.segment.generation,
  );
  if (verified.segment.metadata === undefined) {
    if (locator) throw new Error("apply: ciphertext log has no declaration");
    const first = boundary?.first_position;
    if (first !== null && first !== undefined) {
      if (position < first && metadataHash !== undefined)
        throw new Error("apply: log rewound before its declared boundary");
      if (position >= first)
        throw new Error("apply: undeclared successor of a declared segment");
    }
  } else {
    // The current head is checked against the registry metadataHash. Historical
    // declarations are authenticated transitively by refs' enclosing dataHash.
    let copiedMax = 0;
    for (const ref of verified.segment.snapshot?.parts ?? []) {
      const declaration = snapshotPartDeclaration(ref);
      if (!declaration)
        throw new Error("apply: snapshot ref has no declaration");
      copiedMax = Math.max(copiedMax, declaration.maxRunStamp);
    }
    assertStreamLogDeclaration(
      verified.segment.metadata,
      scope,
      verified.segment.operations,
      copiedMax,
      deps.streamCrypto,
    );
    if (metadataHash !== undefined) {
      const declaration = {
        ...verified.segment.metadata,
        sizeBytes: cipher.length,
      };
      const hash = await streamLogMetadataHash(
        locator
          ? { ...declaration, v: 3, cipherSha256: locator.cipherSha256 }
          : declaration,
        deps.streamCrypto,
      );
      if (hash.toLowerCase() !== metadataHash.toLowerCase())
        throw new Error("apply: stream-log metadata hash mismatch");
      // A verified head is an observation even if a later body or part fails.
      if (latchDeclaration)
        await observeDeclaration(
          deps,
          controlScope(context.connector, context.ns),
          verified.segment.generation,
          position,
        );
    }
  }
  return {
    segment: verified.segment,
    bytes: verified.bytes,
    cipherBytes: cipher.length,
  };
}

const isUpsert = (op: { readonly kind: string }) =>
  op.kind === "upsert" || op.kind === "upsert-ref";

/** One snapshot part, fetched, decrypted and verified (`deletionsOnly`: see `fetchSegment`). */
export async function fetchSnapshotPart(
  deps: LocalReadDeps,
  scope: string,
  context: Pick<LogApplyContext, "connector" | "ns" | "keyCheck">,
  ref: SnapshotPartRef,
  position: number,
  deletionsOnly = false,
): Promise<WireSnapshotPart> {
  const part = await fetchWireSnapshotPart(deps, scope, context, ref, position);
  const entries = deletionsOnly
    ? part.entries.filter((entry) => !isUpsert(entry))
    : part.entries;
  return {
    ...part,
    entries:
      part.format === KEY_PIECE_LOG_FORMAT
        ? entries
        : await resolveBodies(deps, scope, entries),
  };
}

/** A snapshot part fetched, decrypted and verified, its bodies still named (see `fetchWireSegment`). */
export async function fetchWireSnapshotPart(
  deps: LocalReadDeps,
  scope: string,
  context: Pick<LogApplyContext, "connector" | "ns" | "keyCheck">,
  ref: SnapshotPartRef,
  position: number,
  signal?: AbortSignal,
): Promise<WireSnapshotPart> {
  const { dataHash, custody } = ref;
  const expectedDeclaration = snapshotPartDeclaration(ref);
  const cipher = custody
    ? await readCustodyObject(deps, scope, custody, signal)
    : await deps.blobs.get(
        `${scope}/${snapshotPartBlobName(dataHash)}`,
        signal,
      );
  signal?.throwIfAborted();
  if (cipher === null) throw new Error("apply: missing log snapshot part");
  const verified = await verifySnapshotPart(
    keccakOf(deps.streamCrypto),
    await deps.keys.decrypt(scope, cipher),
    {
      dataHash,
      connector: context.connector,
      ns: context.ns,
      keyCheck: context.keyCheck,
      position,
    },
  );
  if (verified.kind === "unsupported_format")
    throw new UpdateRequiredError(
      "apply: invalid log snapshot part (unsupported_format)",
      verified.format,
    );
  if (verified.kind !== "ok")
    throw new Error(`apply: invalid log snapshot part (${verified.kind})`);
  if (custody && verified.bytes !== ref.bytes)
    throw new Error("apply: snapshot part differs from declared clear length");
  if (verified.part.metadata === undefined) {
    if (expectedDeclaration !== undefined)
      throw new Error("apply: declared snapshot ref names an undeclared part");
  } else {
    assertStreamLogDeclaration(
      verified.part.metadata,
      scope,
      verified.part.entries,
      0,
      deps.streamCrypto,
    );
    if (
      expectedDeclaration !== undefined &&
      (expectedDeclaration.maxRunStamp !== verified.part.metadata.maxRunStamp ||
        expectedDeclaration.runStampsDigest !==
          verified.part.metadata.runStampsDigest)
    )
      throw new Error(
        "apply: snapshot part differs from enclosing declaration",
      );
  }
  return verified.part;
}

/**
 * List the streams a key-ordered first load will publish, before it fetches a
 * segment: each is a stream state with a partial row at 0 of the segments, so a
 * host that lists loading sources shows the source from the head on. The rows
 * the key ranges merge are final rows (a range merges every segment's
 * operations on its keys), so a reader that shows partial rows shows only keys
 * the finished log keeps. The last range's commit writes the heads, which ends
 * these rows (`partial_complete_au`). A load that stops marks them failed.
 */
async function listKeyedLoad(
  deps: LocalReadDeps,
  connectionId: string,
  context: LogApplyContext,
  head: WireSegment,
  tail: readonly SegmentRef[],
): Promise<{ failed: (error: unknown) => Promise<void> }> {
  const last = tail.at(-1);
  if (!last) return { failed: async () => undefined };
  const stored = await deps.db.query<{
    stream: string;
    head_version: number;
    last_delete_version: number;
  }>(
    "SELECT stream, head_version, last_delete_version FROM stream_state WHERE connection_id = ?",
    [connectionId],
  );
  const versions = new Map(
    stored.map((row) => [
      row.stream,
      Math.max(row.head_version, row.last_delete_version) + 1,
    ]),
  );
  const identities = head.streams.map((meta): PartialIdentity => ({
    connectionId,
    stream: meta.stream,
    version: versions.get(meta.stream) ?? 1,
    generation: context.generation,
    dataHash: last.dataHash.toLowerCase(),
    headBlob: segmentBlobName(last.dataHash),
    observedAt: head.observedAt,
  }));
  await deps.db.batch(
    head.streams.flatMap((meta, index) => [
      streamStateStatement(connectionId, meta),
      partialRowStatement(identities[index]!, 0, tail.length, 0),
    ]),
  );
  announceApplied(deps, connectionId);
  return {
    failed: async (error) => {
      const code = failureCode(error);
      await deps.db
        .batch(identities.map((identity) => failedRowStatement(identity, code)))
        .then(
          () => {
            noteMarkedFailed(
              deps.attemptFailures,
              identities.map((identity) => identity.stream),
              code,
            );
            announceApplied(deps, connectionId);
          },
          () => undefined,
        );
    },
  };
}

/**
 * The pass of `applyLog` for a device that serves a first load while it
 * applies (`progressiveFirstLoad`): the same batches in the same order, with
 * `stream_partial` rows between them. See `log-progressive.ts` for why a row
 * of a key a later batch removes stays hidden.
 *
 * The pass lists the streams the head names, with no rows, as soon as it has
 * read the head; reads the segments that remove a key (the head's refs say
 * which) and the first snapshot part; and then applies every batch as the
 * read-ahead delivers it, the first alone. A segment that removes nothing is
 * fetched when its batch is next, not before: the first rows show after the
 * first segment, and the download and the apply overlap.
 *
 * Every stream finishes with the last batch: that commit writes the heads of
 * all the streams the pass named, whichever batch named them last.
 */
async function loadProgressively(
  deps: LocalReadDeps,
  connectionId: string,
  scope: string,
  context: LogApplyContext,
  head: WireSegment,
  allRefs: readonly SegmentRef[],
  snapshot: SnapshotPointer | null,
  tail: readonly SegmentRef[],
): Promise<number> {
  // The ciphertext of the removing segments waits on disk between the prepass
  // that reads them and the batches that apply them: a phone's memory is not
  // the place for a long tail, and a second download is its data plan.
  const ciphers = openSpool(deps.db, connectionId);
  // Whatever way the load ends, the prepass stops scheduling reads and its
  // workers end before the spool goes: a worker still writing would put
  // ciphertext in a discarded session.
  const prepassEnds: { stop?: () => Promise<void> } = {};
  try {
    return await loadProgressivelyWith(
      prepassEnds,
      ciphers,
      deps,
      connectionId,
      scope,
      context,
      head,
      allRefs,
      snapshot,
      tail,
    );
  } finally {
    try {
      await prepassEnds.stop?.();
    } finally {
      await ciphers.discard();
    }
  }
}

/**
 * The blob store as the prepass sees it: a read keeps the ciphertext in
 * `ciphers`. And as the batches see it: a read takes the kept ciphertext,
 * once, and falls back to storage for a segment the prepass did not read (or
 * one a purge took).
 */
function cipherCache(deps: LocalReadDeps, ciphers: Spool) {
  const through = (get: LocalReadDeps["blobs"]["get"]): LocalReadDeps => ({
    ...deps,
    blobs: { ...deps.blobs, get },
  });
  return {
    remembering: through(async (key) => {
      const bytes = await deps.blobs.get(key);
      if (bytes !== null) await ciphers.add(key, bytes);
      return bytes;
    }),
    replaying: through(async (key) => {
      const kept = ciphers.get(key);
      if (kept) {
        try {
          const bytes = await kept.read();
          await ciphers.forget(key);
          return bytes;
        } catch (error) {
          if (!(error instanceof SpooledObjectGoneError)) throw error;
        }
      }
      return deps.blobs.get(key);
    }),
  };
}

async function loadProgressivelyWith(
  prepassEnds: { stop?: () => Promise<void> },
  ciphers: Spool,
  deps: LocalReadDeps,
  connectionId: string,
  scope: string,
  context: LogApplyContext,
  head: WireSegment,
  allRefs: readonly SegmentRef[],
  snapshot: SnapshotPointer | null,
  tail: readonly SegmentRef[],
): Promise<number> {
  const cache = cipherCache(deps, ciphers);
  const partRefs = snapshot?.parts ?? [];
  // A part is fetched once, whoever asks first: the plan asks for the first,
  // the pass for the others as read-ahead reaches them.
  const parts: (Promise<WireSnapshotPart> | undefined)[] = [];
  const partAt = (index: number) => {
    if (!parts[index]) {
      const fetching = fetchSnapshotPart(
        deps,
        scope,
        context,
        partRefs[index]!,
        snapshot!.position,
      );
      fetching.catch(() => undefined);
      parts[index] = fetching;
    }
    return parts[index]!;
  };
  if (partRefs.length > 0) void partAt(0);

  // A segment is fetched once, whoever asks first. The head is in hand.
  const segments = new Map<number, Promise<WireSegment>>([
    [head.position, Promise.resolve(head)],
  ]);
  const segmentAt = (ref: SegmentRef) => {
    let fetching = segments.get(ref.position);
    if (!fetching) {
      fetching = fetchSegment(
        cache.replaying,
        scope,
        context,
        ref.dataHash,
        ref.position,
      ).then((fetched) => fetched.segment);
      fetching.catch(() => undefined);
      segments.set(ref.position, fetching);
    }
    return fetching;
  };
  // The segments the head does not say remove nothing: those are read first,
  // for what they remove alone: a removing segment is read whole again when
  // its batch comes, so the pass does not hold it meanwhile.
  const removing = tail.filter(
    (ref) => ref.position !== head.position && ref.removes !== false,
  );
  const deletionsOf = async (ref: SegmentRef) => {
    const { segment } = await fetchSegment(
      cache.remembering,
      scope,
      context,
      ref.dataHash,
      ref.position,
      true,
    );
    return segment.operations;
  };
  // `PARTS_IN_FLIGHT` segments are read at a time; after a failure no read
  // starts and the ones in flight end before the prepass does.
  const deletions = new Map<number, WireSegment["operations"]>();
  let halted = false;
  const prepass = (async () => {
    let next = 0;
    let failure: { readonly reason: unknown } | undefined;
    const lane = async () => {
      while (!failure && !halted && next < removing.length) {
        const ref = removing[next++]!;
        try {
          deletions.set(ref.position, await deletionsOf(ref));
        } catch (reason) {
          failure ??= { reason };
        }
      }
    };
    await Promise.all(
      Array.from({ length: Math.min(PARTS_IN_FLIGHT, removing.length) }, lane),
    );
    if (failure) throw failure.reason;
  })();
  prepass.catch(() => undefined);
  prepassEnds.stop = async () => {
    halted = true;
    await prepass.catch(() => undefined);
  };

  // Every batch's identity: the hash and blob its stream head will name.
  const identities = [
    ...partRefs.map((ref) => ({
      dataHash: ref.dataHash.toLowerCase(),
      blobName: snapshotPartBlobName(ref.dataHash),
    })),
    ...tail.map((ref) => ({
      dataHash: ref.dataHash.toLowerCase(),
      blobName: segmentBlobName(ref.dataHash),
    })),
  ];
  const total = identities.length;
  const lastIndex = total - 1;

  const stored = await deps.db.query<{
    stream: string;
    complete: number;
    head_generation: number;
    head_version: number;
    last_delete_version: number;
  }>(
    `SELECT stream, complete, head_generation, head_version, last_delete_version
       FROM stream_state WHERE connection_id = ?`,
    [connectionId],
  );
  const skip = new Set(
    stored
      .filter(
        (row) =>
          row.complete === 1 &&
          row.head_generation === context.generation &&
          row.head_version > row.last_delete_version,
      )
      .map((row) => row.stream),
  );
  const versionOf = new Map(
    stored.map((row) => [
      row.stream,
      Math.max(row.head_version, row.last_delete_version) + 1,
    ]),
  );

  // The row a stream's load shows is the head the pass ends as: the version
  // its last batch writes, and the hash and blob of the pass's last batch.
  const identityOf = new Map<string, PartialIdentity>();
  const headOf = (stream: string): PartialIdentity => {
    let identity = identityOf.get(stream);
    if (!identity) {
      identity = {
        connectionId,
        stream,
        version: versionOf.get(stream) ?? 1,
        generation: context.generation,
        dataHash: identities[lastIndex]!.dataHash,
        headBlob: identities[lastIndex]!.blobName,
        observedAt: head.observedAt,
      };
      identityOf.set(stream, identity);
    }
    return identity;
  };
  // A load of the same head that stopped continues: its rows keep showing.
  const markers = await deps.db.query<{
    stream: string;
    version: number;
    generation: number;
    data_hash: string;
  }>(
    `SELECT stream, version, generation, data_hash
       FROM stream_partial WHERE connection_id = ?`,
    [connectionId],
  );
  const resumed = new Set<string>();
  const stale: SqlStatement[] = [];
  for (const marker of markers) {
    const mine = headOf(marker.stream);
    if (
      marker.version === mine.version &&
      marker.generation === mine.generation
    ) {
      resumed.add(marker.stream);
      if (marker.data_hash !== mine.dataHash)
        stale.push({
          sql: "UPDATE stream_partial SET data_hash=?,head_blob=?,observed_at=?,failed=0,last_error=NULL WHERE connection_id=? AND stream=? AND version=? AND generation=? AND data_hash=?",
          params: [
            mine.dataHash,
            mine.headBlob,
            mine.observedAt,
            connectionId,
            marker.stream,
            marker.version,
            marker.generation,
            marker.data_hash,
          ],
        });
    } else if (skip.has(marker.stream))
      // A load this pass does not continue, of a stream that reads complete.
      stale.push({
        sql: "DELETE FROM stream_partial WHERE connection_id = ? AND stream = ?",
        params: [connectionId, marker.stream],
      });
  }

  // The streams the head names are listed now, with no rows: the stream's
  // row, its rows hidden, and a partial row at 0 of `total` batches. A reader
  // that lists with progressive on sees the source here, with the others
  // loading. Streams a segment names that the head does not are listed with
  // the first batch that names them.
  const begun = new Set<string>();
  const listed: SqlStatement[] = [...stale];
  for (const meta of head.streams) {
    if (skip.has(meta.stream) || resumed.has(meta.stream)) continue;
    begun.add(meta.stream);
    listed.push(
      streamStateStatement(connectionId, meta),
      ...hideStoredRows(connectionId, meta.stream),
      partialRowStatement(headOf(meta.stream), 0, total, 0),
    );
  }
  if (listed.length > 0) {
    await deps.db.batch(listed);
    if (begun.size > 0 || stale.length > 0) announceApplied(deps, connectionId);
  }

  // What a later batch removes: read from the segments that say they remove,
  // which are in hand (or on their way) before the first batch applies.
  const [firstStreams] = await Promise.all([
    partRefs.length > 0
      ? partAt(0).then((part) => JSON.stringify(part.streams))
      : Promise.resolve(undefined),
    prepass,
  ]).catch(async (error) => {
    const code = failureCode(error);
    const stopped = [...new Set([...begun, ...resumed])].map(headOf);
    if (stopped.length)
      await deps.db
        .batch(stopped.map((identity) => failedRowStatement(identity, code)))
        .then(
          () => {
            noteMarkedFailed(
              deps.attemptFailures,
              stopped.map((identity) => identity.stream),
              code,
            );
            announceApplied(deps, connectionId);
          },
          () => undefined,
        );
    throw error;
  });
  const removed = removalsOf(
    await Promise.all(
      tail
        .filter(
          (ref) => ref.position === head.position || ref.removes !== false,
        )
        .map(async (ref) => ({
          index: partRefs.length + tail.indexOf(ref),
          operations:
            ref.position === head.position
              ? head.operations
              : deletions.get(ref.position)!,
        })),
    ),
  );
  // What the removing segments said is in `removed`: they are not kept.
  deletions.clear();

  // What each batch does for the streams that load progressively: a function
  // of its place in the pass and its own operations, so the batches can be
  // staged in any order and are committed in this one.
  const stepsOf: ReadonlyMap<string, BatchStep>[] = [];
  const lastNaming = new Map<
    string,
    { index: number; meta: LogStreamMeta; batch: OperationBatch }
  >();
  // The newest cursor each stream's batches carry: a later batch that names
  // the stream without one leaves it (`followMeta`).
  const lastCursor = new Map<
    string,
    { index: number; cursor: NonNullable<LogStreamMeta["cursor"]> }
  >();
  const stepsFor = (
    index: number,
    batch: OperationBatch,
  ): ReadonlyMap<string, BatchStep> => {
    const steps = new Map<string, BatchStep>();
    const final = index === lastIndex;
    for (const meta of batch.streams) {
      if (skip.has(meta.stream)) continue;
      const seen = lastNaming.get(meta.stream);
      if (!seen || seen.index < index)
        lastNaming.set(meta.stream, { index, meta, batch });
      const carried = lastCursor.get(meta.stream);
      if (meta.cursor && (!carried || carried.index < index))
        lastCursor.set(meta.stream, { index, cursor: meta.cursor });
      steps.set(meta.stream, {
        begin: !resumed.has(meta.stream),
        final,
        held: final
          ? []
          : heldKeys(removed, meta.stream, index, batch.operations),
        row: final
          ? undefined
          : {
              head: headOf(meta.stream),
              applied: Math.min(index + 1, total - 1),
              total,
            },
      });
    }
    stepsOf[index] = steps;
    return steps;
  };
  const stateOf = (index: number): LogState | undefined => {
    const lastPart = index === partRefs.length - 1;
    const position = index - partRefs.length;
    return index < partRefs.length
      ? lastPart
        ? {
            position: snapshot!.position,
            base: head.base,
            refs: allRefs.filter((r) => r.position <= snapshot!.position),
            snapshot,
          }
        : undefined
      : {
          position: tail[position]!.position,
          base: head.base,
          refs: allRefs.filter((r) => r.position <= tail[position]!.position),
          snapshot: head.snapshot,
        };
  };
  // The last batch's commit ends the load of every stream the pass named. A
  // stream whose last batch is an earlier one gets its head here, from the
  // batch that named it last; one whose last meta says it is not complete
  // ends with no head and no partial row. A stream an earlier pass began and
  // none of the batches left names is ended from the newest batch that did.
  type Naming = {
    meta: LogStreamMeta;
    batch: { generation: number; observedAt: number };
    identity: { dataHash: string; blobName: string };
  };
  const earlierNaming = async (
    streams: readonly string[],
  ): Promise<Map<string, Naming>> => {
    const found = new Map<string, Naming>();
    const inTail = new Set(tail.map((ref) => ref.position));
    const earlier = allRefs
      .filter((ref) => !inTail.has(ref.position))
      .sort((a, b) => b.position - a.position);
    for (const ref of earlier) {
      if (found.size === streams.length) break;
      const segment = await segmentAt(ref);
      for (const meta of segment.streams)
        if (streams.includes(meta.stream) && !found.has(meta.stream))
          found.set(meta.stream, {
            meta,
            batch: segment,
            identity: {
              dataHash: ref.dataHash.toLowerCase(),
              blobName: segmentBlobName(ref.dataHash),
            },
          });
    }
    const pointer = snapshot ?? head.snapshot ?? null;
    if (found.size < streams.length && pointer && pointer.parts.length > 0) {
      const part = await fetchSnapshotPart(
        deps,
        scope,
        context,
        pointer.parts[0]!,
        pointer.position,
      );
      for (const meta of part.streams)
        if (streams.includes(meta.stream) && !found.has(meta.stream))
          found.set(meta.stream, {
            meta,
            batch: { generation: part.generation, observedAt: 0 },
            identity: {
              dataHash: pointer.parts[0]!.dataHash.toLowerCase(),
              blobName: snapshotPartBlobName(pointer.parts[0]!.dataHash),
            },
          });
    }
    return found;
  };
  const ending = async (): Promise<SqlStatement[]> => {
    const out: SqlStatement[] = [];
    const named = new Map<string, Naming & { final: boolean }>();
    for (const [stream, { index, meta, batch }] of lastNaming)
      named.set(stream, {
        meta,
        batch,
        identity: identities[index]!,
        final: index === lastIndex,
      });
    const orphans = [...resumed].filter(
      (stream) => !lastNaming.has(stream) && !skip.has(stream),
    );
    if (orphans.length > 0) {
      const found = await earlierNaming(orphans);
      for (const stream of orphans) {
        const hit = found.get(stream);
        if (!hit)
          throw new Error(
            `apply: no batch of the log names stream ${stream}, which an earlier load began`,
          );
        named.set(stream, { ...hit, final: false });
      }
    }
    for (const [stream, { meta, batch, identity, final }] of named) {
      if (!final)
        out.push(
          ...streamHeadStatements(connectionId, [meta], batch, identity),
        );
      if (!meta.complete)
        out.push({
          sql: "DELETE FROM stream_partial WHERE connection_id = ? AND stream = ?",
          params: [connectionId, stream],
        });
    }
    // Every row of the pass is in: each stream takes the newest cursor its
    // batches carried, after any head above staged an older one.
    for (const [stream, { cursor }] of lastCursor)
      if (named.has(stream))
        out.push(cursorApplied(connectionId, stream, cursor));
    return out;
  };
  const items: PassItem[] = identities.map((_, index) => ({
    bytes:
      index < partRefs.length
        ? partRefs[index]!.bytes
        : tail[index - partRefs.length]!.bytes,
    stage: async () => {
      let batch: OperationBatch;
      if (index < partRefs.length) {
        const part = await partAt(index);
        // The pass does not keep a part it has applied.
        parts[index] = undefined;
        if (
          part.index !== index ||
          JSON.stringify(part.streams) !== firstStreams
        )
          throw new Error("apply: invalid log snapshot part (inconsistent)");
        batch = {
          generation: part.generation,
          observedAt: 0,
          streams: part.streams,
          operations: part.entries,
          scope,
        };
      } else {
        const ref = tail[index - partRefs.length]!;
        const segment = await segmentAt(ref);
        if (ref.position !== head.position) segments.delete(ref.position);
        // A segment the head says removes nothing was not read first. If it
        // removes a key, rows of the keys it removes may be showing.
        if (ref.removes === false && segmentRemoves(segment.operations))
          throw new FalseRemovalFact();
        batch = segment;
      }
      const staged = await stageBatch(
        deps,
        connectionId,
        { ...batch, scope },
        identities[index]!,
        stateOf(index),
        stepsFor(index, batch),
      );
      return index === lastIndex ? { ...staged, after: ending } : staged;
    },
  }));

  const showing = new Map<string, PartialIdentity>();
  const finished = new Set<string>();
  try {
    await applyInGroups(deps, items, {
      // The first batch commits alone: it is the first screen.
      firstAlone: true,
      begun,
      onCommit: (first, last) => {
        let shown = false;
        for (let index = first; index <= last; index++)
          for (const [stream, step] of stepsOf[index]!) {
            shown = true;
            if (step.final) finished.add(stream);
            else showing.set(stream, headOf(stream));
          }
        if (shown) announceApplied(deps, connectionId);
      },
    });
  } catch (error) {
    // The load stopped short of its last batch: say so on its rows, for a
    // reader to tell this from a load that is still going. The next batch
    // clears it. A failure here must not hide the one being thrown.
    const code = failureCode(error);
    const stopped = [...new Set([...begun, ...showing.keys()])]
      .filter((stream) => !finished.has(stream))
      .map(headOf);
    if (stopped.length > 0)
      await deps.db
        .batch(
          stopped.flatMap((identity) => [
            ...(error instanceof FalseRemovalFact
              ? hideStoredRows(connectionId, identity.stream)
              : []),
            failedRowStatement(identity, code),
          ]),
        )
        .then(
          () => {
            noteMarkedFailed(
              deps.attemptFailures,
              stopped.map((identity) => identity.stream),
              code,
            );
            announceApplied(deps, connectionId);
          },
          () => undefined,
        );
    throw error;
  }
  return total;
}
