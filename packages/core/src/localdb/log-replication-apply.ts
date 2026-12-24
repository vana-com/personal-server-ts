import { hasDeleteIntent } from "./source-delete-admission.js";
import { installLogAttachments } from "./log-attachment-refs.js";
import { oweEveryRecord, rebaseCutoverPending } from "./log-cutover-pending.js";
import {
  completeCarry,
  publishSuccessor,
  withdrawSuccessor,
} from "./log-cutover-publish.js";
import { assertCertifiedBase } from "./log-finalized-view.js";
import { previewTouches, suppressedKeys } from "./log-owner-suppression.js";
import { settleAttempt } from "./log-attempt.js";
import {
  classifyControl,
  classifyStreamRow,
  controlScope,
  followMeta,
  logScope,
  segmentBlobName,
  segmentRemoves,
  type ControlRead,
  type LogStreamMeta,
  type SnapshotPartRef,
  type WireSegment,
  type WireSnapshotPart,
  type SegmentRef,
} from "@opendatalabs/personal-server-ts-stream-sync";
import {
  ciphertextLogMetadata,
  streamLogMetadataHash,
} from "../stream-sync/log-metadata.js";
import { readCustodyObject } from "./log-custody.js";
import { createLogSlotLookahead } from "./log-slot-lookahead.js";
import { scratchDriver } from "./delete-epoch.js";
import type { LocalReadDeps } from "./deps.js";
import { submitBatch, type SqlStatement } from "./driver.js";
import type { LogApplyContext } from "./log-apply.js";
import {
  appendAll,
  operationStatements,
  streamStateStatement,
  type PreparedOperation,
  prepareOperations,
  releasePrepared,
  stageBatch,
} from "./log-batch.js";
import {
  declarationBoundaryStatement,
  readDeclarationBoundary,
} from "./log-declaration-chain.js";
import type { ConnectionEvidence } from "./log-observation.js";
import { heldPreviews, rebuildPreview, sameControl } from "./log-preview.js";
import {
  logMember,
  sameHash,
  type StreamLogCommitment,
  type StreamLogReplicationEvidence,
} from "./log-replication-evidence.js";
import { type LogState } from "./log-state.js";
import { withOrigin } from "./merge.js";
import { replicationReaderFloor } from "./reader-floor.js";

type FetchSegment = (
  member: StreamLogCommitment,
  metadata: unknown,
  cipher?: Uint8Array,
) => Promise<{ segment: WireSegment; bytes: number }>;

type FetchSeedPart = (ref: SnapshotPartRef) => Promise<WireSnapshotPart>;

async function prepareReplicatedBatch(
  segment: WireSegment,
  fetchSeedPart: FetchSeedPart,
  stage: NonNullable<Parameters<typeof prepareOperations>[2]>,
) {
  const operations: PreparedOperation[] = [];
  const streams = new Map<string, LogStreamMeta>();
  try {
    if (segment.position === 1 && segment.snapshot?.position === 0) {
      for (const [index, ref] of segment.snapshot.parts.entries()) {
        if (!ref.custody || ref.maxRunStamp === undefined)
          throw new Error(
            "apply: seed snapshot part lacks custody or coverage",
          );
        const part = await fetchSeedPart(ref);
        if (part.index !== index || part.generation !== segment.generation)
          throw new Error("apply: inconsistent seed snapshot part");
        for (const meta of part.streams) streams.set(meta.stream, meta);
        appendAll(
          operations,
          await prepareOperations(part.streams, part.entries, stage),
        );
      }
    }
    for (const meta of segment.streams)
      streams.set(meta.stream, followMeta(streams.get(meta.stream), meta));
    appendAll(
      operations,
      await prepareOperations(segment.streams, segment.operations, stage),
    );
  } catch (error) {
    const cleanup = releasePrepared(operations);
    if (cleanup.length) await scratchDriver(stage.deps.db).batch(cleanup);
    throw error;
  }
  return { operations, streams: [...streams.values()] };
}

export async function applyReplicatedLog(
  deps: LocalReadDeps,
  replication: StreamLogReplicationEvidence,
  connectionId: string,
  context: LogApplyContext,
  evidence: ConnectionEvidence,
  initial: LogState,
  head: ControlRead,
  fetchSegment: FetchSegment,
  fetchSeedPart: FetchSeedPart,
): Promise<{ readonly applied: number }> {
  const pending: PreparedOperation[] = [];
  try {
    return await applySlots(
      deps,
      replication,
      connectionId,
      context,
      evidence,
      initial,
      head,
      fetchSegment,
      fetchSeedPart,
      pending,
    );
  } catch (error) {
    // A rejected batch can have committed before a late authority check.
    // Preserve any preview that now holds these IDs; final rows copy values.
    const cleanup = releasePrepared(pending, { onlyUnheld: true });
    if (cleanup.length) await scratchDriver(deps.db).batch(cleanup);
    throw error;
  }
}

/**
 * A cutover genesis finalized as history only: its writer was no longer live
 * (revoked), so the Gateway does not stand behind its fold, yet it fenced the
 * legacy connection when it accepted it. Every live device keeps the
 * connection whole, so the one that holds only the verified genesis (a fresh
 * install) carries it as well as the one that also holds the legacy rows.
 *
 * The successor stops reading as published. What this device owes the
 * successor lifetime as ordinary changes: the legacy fold it holds, the
 * genesis's own operations (the records, deletes and omissions the revoked
 * writer held when it planned the genesis, accepted while it still had
 * authority), and every record the successor holds. `carry_mark` is the last
 * of them. The successor is read once they are all final (`completeCarry`),
 * so until then the legacy view is the one complete view.
 */
async function carryWithdrawnGenesis(
  deps: LocalReadDeps,
  connectionId: string,
  connector: string,
  receipt: { readonly cutover?: { readonly control: StreamLogCommitment } },
  carried: {
    readonly operations: readonly PreparedOperation[];
    readonly streams: readonly LogStreamMeta[];
  },
  suppressed: ReadonlySet<string>,
): Promise<SqlStatement[]> {
  const legacy = receipt.cutover?.control;
  if (!legacy) return [];
  const unpublish: SqlStatement = {
    sql: "UPDATE log_cutovers SET published=0 WHERE lifetime=?",
    params: [connectionId],
  };
  // An owner delete of the connector is pending: nothing is carried.
  if (await hasDeleteIntent(deps, connector)) return [unpublish];
  const [row] = await deps.db.query<{ generation: number }>(
    "SELECT generation FROM connections WHERE connection_id=? AND deleted_at IS NULL",
    [legacy.scope],
  );
  const held = carried.operations.filter(
    (op) =>
      op.kind !== "upsert" ||
      !suppressed.has(JSON.stringify([op.stream, op.pkHash])),
  );
  return [
    unpublish,
    ...(row?.generation === legacy.position
      ? rebaseCutoverPending(legacy.scope, connectionId, undefined, {
          all: true,
        })
      : []),
    // The genesis's streams, as the genesis says they are: a device with no
    // legacy rows has no stream state of its own.
    ...carried.streams.flatMap((meta) => [
      streamStateStatement(connectionId, meta),
      {
        sql: `UPDATE stream_state SET profile_key=COALESCE(profile_key,?),
          profile_version=COALESCE(profile_version,?), publish_watermark=0
          WHERE connection_id=? AND stream=?`,
        params: [
          meta.profile.key,
          meta.profile.version,
          connectionId,
          meta.stream,
        ],
      },
      {
        sql: "INSERT OR REPLACE INTO log_carry_streams (connection_id,stream,complete) VALUES (?,?,?)",
        params: [connectionId, meta.stream, meta.complete ? 1 : 0],
      },
    ]),
    {
      sql: "CREATE TEMP TABLE carry_from AS SELECT COALESCE(MAX(seq),0) AS seq FROM record_changes",
    },
    ...operationStatements(connectionId, deps.newOp(), held, new Map()),
    // What the genesis changed here is owed, not applied from elsewhere.
    {
      sql: `UPDATE record_changes SET origin='local'
        WHERE connection_id=? AND origin='remote' AND seq>(SELECT seq FROM carry_from)`,
      params: [connectionId],
    },
    { sql: "DROP TABLE carry_from" },
    oweEveryRecord(connectionId),
    { sql: "UPDATE write_ctx SET origin='remote' WHERE id=1" },
    {
      sql: `UPDATE log_cutovers SET carry_mark=(SELECT COALESCE(MAX(seq),0) FROM record_changes)
        WHERE lifetime=?`,
      params: [connectionId],
    },
    ...completeCarry(connectionId),
  ];
}

async function applySlots(
  deps: LocalReadDeps,
  replication: StreamLogReplicationEvidence,
  connectionId: string,
  context: LogApplyContext,
  evidence: ConnectionEvidence,
  initial: LogState,
  head: ControlRead,
  fetchSegment: FetchSegment,
  fetchSeedPart: FetchSeedPart,
  pending: PreparedOperation[],
): Promise<{ readonly applied: number }> {
  const scope = logScope(context.connector, context.ns);
  await assertCertifiedBase(deps.db, connectionId, context.generation, initial);
  const control = await evidence.control(
    await deps.registry.read(controlScope(context.connector, context.ns)),
  );
  const lifetime = classifyControl(control, context.hashes);
  const held = await heldPreviews(deps, connectionId);
  let previews = held.slice();
  let local = initial;
  let applied = 0;
  let dirty = false;
  const suppressed = await suppressedKeys(deps, connectionId);
  const commit = async (statements: readonly SqlStatement[]) => {
    await deps.replicationApplyFence?.();
    return submitBatch(
      deps.db,
      withOrigin("remote", statements),
      evidence.checkpoint(),
    );
  };
  const protectReader = async () => {
    const floor = await replicationReaderFloor(deps.db);
    if (floor.length > 0) await commit(floor);
  };

  if (
    lifetime.kind !== "active" ||
    lifetime.generation !== context.generation ||
    classifyStreamRow(head, context.hashes) === "tombstoned"
  ) {
    if (held.length)
      await commit([
        ...rebuildPreview(deps, connectionId, []),
        withdrawSuccessor(connectionId),
      ]);
    return { applied };
  }

  for (const [index, preview] of held.entries()) {
    if (
      previewTouches(preview, suppressed) ||
      !sameControl(preview.receipt, control) ||
      (await replication.writerAuthority(preview.receipt)) === "revoked"
    ) {
      previews = previews.slice(0, index);
      dirty = true;
      break;
    }
  }

  const maxPosition = Math.max(
    local.position,
    head.found ? head.version : 0,
    previews.at(-1)?.receipt.position ?? 0,
  );
  let boundary = await readDeclarationBoundary(
    deps,
    connectionId,
    context.generation,
  );
  const ahead = createLogSlotLookahead({
    maxPosition,
    readSlot: (slot) => replication.readSlot(slot),
    async prepare(slot, result) {
      if (!replication.custody) return undefined;
      const member = logMember(result.receipt, slot, replication.environment);
      if (
        !member ||
        !sameControl(result.receipt, control) ||
        !(await replication.verifyReceipt(result.receipt))
      )
        return undefined;
      const locator = ciphertextLogMetadata(result.metadata, scope);
      if (
        !locator ||
        !sameHash(
          await streamLogMetadataHash(locator, deps.streamCrypto),
          member.metadataHash,
        )
      )
        return undefined;
      return {
        size: locator.sizeBytes,
        download: () => readCustodyObject(deps, scope, locator),
      };
    },
    segment: fetchSegment,
  });
  try {
    for (
      let position = local.position + 1;
      position <= maxPosition;
      position++
    ) {
      const slot = {
        scope,
        position,
        generation: context.generation,
        owner: deps.ownerAddress,
      };
      const result = await ahead.readSlot(slot);
      if (result.kind !== "receipt") break;
      const { receipt } = result;
      const member = logMember(receipt, slot, replication.environment);
      if (
        !member ||
        !sameControl(receipt, control) ||
        !(await replication.verifyReceipt(receipt))
      )
        break;

      const finalized =
        receipt.disposition !== undefined &&
        (await replication.verifyFinality(receipt));
      if (receipt.disposition?.kind === "conflict") {
        if (
          finalized &&
          previews.some((preview) => preview.receipt.position >= position)
        ) {
          previews = previews.filter(
            (preview) => preview.receipt.position < position,
          );
          dirty = true;
        }
        break;
      }

      const existing = previews.find(
        (preview) => preview.receipt.position === position,
      );
      const matches =
        existing?.receipt.attemptId === receipt.attemptId &&
        existing.receipt.members.every((old, index) => {
          const next = receipt.members[index];
          return (
            next !== undefined &&
            old.scope === next.scope &&
            old.position === next.position &&
            sameHash(old.dataHash, next.dataHash) &&
            sameHash(old.metadataHash, next.metadataHash)
          );
        }) &&
        existing.receipt.members.length === receipt.members.length;
      const earlier = previews.find(
        (preview) => preview.receipt.position === position - 1,
      );
      const precedingMember = earlier
        ? logMember(
            earlier.receipt,
            { ...slot, position: position - 1 },
            replication.environment,
          )
        : undefined;
      const prior = precedingMember ?? local.refs.at(-1);
      const priorMetadata =
        precedingMember?.metadataHash ?? boundary?.checked_metadata_hash;
      if (
        (receipt.predecessor === null) !== (position === 1) ||
        (receipt.predecessor !== null &&
          (receipt.predecessor.position !== position - 1 ||
            !prior ||
            !sameHash(prior.dataHash, receipt.predecessor.dataHash) ||
            (priorMetadata !== undefined &&
              !sameHash(priorMetadata, receipt.predecessor.metadataHash))))
      )
        break;

      if (finalized && position !== local.position + 1) break;
      if (existing && !matches) {
        previews = previews.filter(
          (preview) => preview.receipt.position < position,
        );
        // Persist the shortened overlay while the slot evidence is current,
        // even if the competitor's blob cannot be retrieved or applied.
        await commit([
          ...rebuildPreview(deps, connectionId, previews),
          withdrawSuccessor(connectionId),
        ]);
        pending.length = 0;
        dirty = false;
      }
      if (
        !finalized &&
        (await replication.writerAuthority(receipt)) !== "current"
      )
        break;
      if (!finalized && matches) continue;

      const { segment, bytes } = await ahead.segment(
        slot,
        member,
        result.metadata,
      );
      if (segment.generation !== context.generation || !segment.metadata) break;
      if (segment.base > position - 1) break;
      if (
        position === 1 &&
        segment.snapshot?.position === 0 &&
        !receipt.cutover
      )
        throw new Error(
          "apply: seed snapshot lacks a verified cutover binding",
        );
      if (
        receipt.predecessor &&
        segment.base < position - 1 &&
        !segment.refs.some(
          (ref) =>
            ref.position === position - 1 &&
            sameHash(ref.dataHash, receipt.predecessor!.dataHash),
        )
      )
        break;
      // Retained lineage must agree with the installed base as well as the
      // immediately preceding accepted member.
      if (
        local.refs.some(
          (ref) =>
            ref.position > segment.base &&
            !segment.refs.some(
              (candidate) =>
                ref.position === candidate.position &&
                sameHash(ref.dataHash, candidate.dataHash),
            ),
        )
      )
        break;
      if (segment.base !== local.base && position !== local.position + 1) break;

      const historyOnly =
        finalized && receipt.disposition?.kind === "history_only";
      const stage = {
        deps: { ...deps, db: evidence.writer(deps.db) },
        connectionId,
        scope,
      };
      const { operations, streams } = historyOnly
        ? { operations: [], streams: [] }
        : await prepareReplicatedBatch(segment, fetchSeedPart, stage);
      // What a withdrawn genesis held is read back (the segment was fetched and
      // verified above) and owed again; nothing of it is served as final.
      const withdrawn =
        historyOnly && position === 1 && receipt.cutover
          ? await prepareReplicatedBatch(segment, fetchSeedPart, stage)
          : { operations: [], streams: [] };
      appendAll(pending, operations);
      appendAll(pending, withdrawn.operations);
      if (!finalized) {
        const preview = { receipt, operations, streams };
        if (previewTouches(preview, suppressed)) {
          const cleanup = releasePrepared(operations);
          if (cleanup.length) await deps.db.batch(cleanup);
          break;
        }
        if (position === 1 && replication.custody && !result.retryable)
          await protectReader();
        previews.push(preview);
        dirty = true;
        continue;
      }

      if (position === 1 && replication.custody && !historyOnly)
        await protectReader();
      if (historyOnly || (existing && !matches)) previews = [];
      else
        previews = previews.filter(
          (preview) => preview.receipt.position > position,
        );
      const current: SegmentRef = {
        position,
        bytes,
        dataHash: member.dataHash.toLowerCase() as `0x${string}`,
        removes: segmentRemoves(segment.operations),
        ...(segment.metadata && { declared: true as const }),
      };
      const state: LogState = {
        position,
        base: segment.base,
        snapshot: segment.snapshot,
        refs: [...segment.refs, current],
      };
      const staged = await stageBatch(
        deps,
        connectionId,
        { ...segment, streams },
        {
          dataHash: current.dataHash,
          blobName:
            ciphertextLogMetadata(result.metadata, scope)?.cipherSha256.slice(
              2,
            ) ?? segmentBlobName(current.dataHash),
        },
        state,
        new Map(),
        operations,
      );
      const declared = segment.metadata
        ? (boundary?.first_position ?? position)
        : null;
      await commit([
        ...staged.statements,
        {
          sql: "INSERT OR REPLACE INTO log_final_slots VALUES (?,?,?,?,?,?)",
          params: [
            connectionId,
            position,
            context.generation,
            current.dataHash,
            member.metadataHash,
            JSON.stringify(receipt),
          ],
        },
        ...operationStatements(
          connectionId,
          deps.newOp(),
          operations,
          new Map(),
          "final",
          receipt.acceptedAt,
        ),
        ...(position === 1 && !historyOnly
          ? await publishSuccessor(deps.db, connectionId, receipt, "finalized")
          : []),
        ...streams.map((meta) => ({
          sql: "INSERT OR REPLACE INTO log_final_heads VALUES (?,?,?,?,?,?,?,?,?,?)",
          params: [
            connectionId,
            meta.stream,
            context.generation,
            position,
            current.dataHash,
            JSON.stringify(meta.primaryKey),
            meta.profile.key,
            meta.profile.version,
            meta.complete ? 1 : 0,
            segment.observedAt,
          ],
        })),

        declarationBoundaryStatement(
          connectionId,
          context.generation,
          declared,
          position,
          member.dataHash,
          member.metadataHash,
        ),
        ...(historyOnly ? [] : (segment.runEnds ?? [])).map((proof) => ({
          sql: "INSERT OR IGNORE INTO log_exact_run_publications VALUES (?,?,?)",
          params: [connectionId, context.generation, proof],
        })),
        ...installLogAttachments(
          connectionId,
          context.generation,
          historyOnly ? [] : (segment.attachments ?? []),
        ),
        ...(await settleAttempt(deps.db, connectionId, receipt, !historyOnly)),
        ...(receipt.cutover
          ? await settleAttempt(
              deps.db,
              receipt.cutover.control.scope,
              receipt,
              !historyOnly,
            )
          : []),
        ...completeCarry(connectionId),
        ...rebuildPreview(deps, connectionId, previews),
        ...(historyOnly && position === 1 && receipt.cutover
          ? await carryWithdrawnGenesis(
              deps,
              connectionId,
              context.connector,
              receipt,
              withdrawn,
              suppressed,
            )
          : []),
      ]);
      boundary = {
        first_position: declared,
        checked_position: position,
        checked_hash: member.dataHash,
        checked_metadata_hash: member.metadataHash,
      };
      local = state;
      applied++;
      pending.length = 0;
      dirty = false;
    }
    if (dirty) {
      const genesis = previews.find(
        (preview) => preview.receipt.position === 1,
      );
      await commit([
        ...rebuildPreview(deps, connectionId, previews),
        ...(genesis
          ? await publishSuccessor(
              deps.db,
              connectionId,
              genesis.receipt,
              "accepted",
            )
          : [withdrawSuccessor(connectionId)]),
      ]);
    }
    return { applied };
  } finally {
    await ahead.close();
  }
}
