import { connectionUsesReplication } from "./log-cutover-state.js";
import { clearAttempt } from "./log-attempt.js";
import { clearFinalized } from "./log-finalized-view.js";
import { rebuildPreview } from "./log-preview.js";
import { logSuperseded } from "./log-superseded.js";
import {
  invalidateLogHints,
  type ConnectionEvidence,
  type ValidatedOutcome,
} from "./log-observation.js";
import { forgetUploadedBlobs } from "./uploaded-blobs.js";
import type { LocalReadDeps } from "./deps.js";
import { fenceApply } from "./delete-epoch.js";
import { submitBatch, type SqlStatement } from "./driver.js";
import { endParticipation } from "./lifetime.js";
import { scratchDeletes } from "./log-scratch.js";
import { withOrigin } from "./merge.js";

// A purge ends the local lifetime even if a later observation restores the
// same registry generation. Retained publishers compare this token in-slot.
const lifetimes = new WeakMap<object, Map<string, object>>();
export function connectionLifetime(db: object, connectionId: string): object {
  let entries = lifetimes.get(db);
  if (!entries) lifetimes.set(db, (entries = new Map()));
  let token = entries.get(connectionId);
  if (!token) entries.set(connectionId, (token = {}));
  return token;
}

/**
 * Pass each stream's publish watermark over every change logged so far. A
 * deleted connection's changes are moot: their rows are gone, so none is left
 * to publish. Changes nothing once the watermark is there.
 */
function passWatermark(connectionId: string): SqlStatement {
  return {
    sql: `UPDATE stream_state SET publish_watermark = (
   SELECT MAX(seq) FROM record_changes
    WHERE record_changes.connection_id = stream_state.connection_id
      AND record_changes.stream = stream_state.stream)
   WHERE connection_id = ? AND publish_watermark < COALESCE((
   SELECT MAX(seq) FROM record_changes
    WHERE record_changes.connection_id = stream_state.connection_id
      AND record_changes.stream = stream_state.stream), 0)`,
    params: [connectionId],
  };
}

/**
 * A tombstone replaces the one held only when it is higher: a newer delete,
 * which has no verdict yet (`done_at` cleared). The same or a lower one
 * changes nothing.
 */
export const KEEP_TOMBSTONE_CONFLICT = `ON CONFLICT(connector, ns) DO UPDATE
   SET version = excluded.version, done_at = NULL
   WHERE excluded.version > delete_tombstones.version`;

/**
 * The control version a purge ends a lifetime at. `confirmed: false` says it
 * is the delete's own expectation (the fence it is about to land, or a
 * connection no registry row names): the purge still trips the stale runs
 * with it, but it is not written to the ledger. Left out, the version is a
 * tombstone read from the registry, as an adopted delete is.
 */
export interface PurgedTombstone {
  readonly controlVersion: number;
  readonly confirmed?: boolean;
}

/**
 * Record the control tombstone that ended `connectionId`'s lifetime
 * (`delete_tombstones`): the delete's identity, which its erasure judges by.
 * A tombstone below the one held is an older delete and changes nothing.
 */
export function keepTombstone(
  connectionId: string,
  version: number,
): SqlStatement {
  return {
    sql: `INSERT INTO delete_tombstones(connector, ns, version)
   SELECT connector, ns, ? FROM connections WHERE connection_id = ?
   ${KEEP_TOMBSTONE_CONFLICT}`,
    params: [version, connectionId],
  };
}

/**
 * Who hears that a connection of a database was purged: the sync that owns the
 * database (`createLocalSync`), by the database object, as the lifetime tokens
 * above are kept. A host's `LocalSyncDeps` is shared and mutated by its
 * owner, so the wake does not travel in it.
 */
const purgeListeners = new WeakMap<object, PurgeListener>();
/**
 * What a purge tells its listener: the purged connection's connector and
 * namespace, and the control tombstone that ended it. `null` when the lookup
 * failed after the purge committed: some connection was purged and the
 * listener must find which (the erasure sweep reads every deleted connection).
 */
export interface PurgedConnection {
  readonly connector: string;
  readonly ns: string;
  readonly controlVersion: number;
  /**
   * Whether `controlVersion` is a tombstone the delete confirmed. A purge
   * that runs ahead of its fence, or of a connection no registry row names,
   * ends the local lifetime on a version it only expects: it has no identity
   * to judge a delete by.
   */
  readonly confirmed: boolean;
}
export type PurgeListener = (purged: PurgedConnection | null) => void;
/** Hear every purge of `db`'s connections, until the returned function is called. */
export function onConnectionPurged(
  db: object,
  listener: PurgeListener,
): () => void {
  purgeListeners.set(db, listener);
  return () => {
    if (purgeListeners.get(db) === listener) purgeListeners.delete(db);
  };
}

/**
 * Adopt a delete another device wrote (or this device wrote earlier) when a
 * publish reads the tombstone: purge the connection once, then settle what the
 * device still owed the registry for the lifetime the tombstone ended.
 *
 * Once: a connection already `deleted` here has nothing left to purge, and a
 * second purge would end the local lifetime again and report the connection's
 * streams as `purged` on every publish. Settled, whenever it is read: its
 * pending runs end `superseded` (`connection_deleted`, the fate
 * `publicationStatus` reports for a deleted connection), so a later publish
 * owes the deleted connection nothing and never republishes its data.
 *
 * Never an older delete: a tombstone below the connection's control version
 * ended a lifetime this device has already left (it reconnected at a higher
 * version). The verdict is stale, so nothing is purged or settled and the
 * caller is told (`stale`). Same rule as `applyConnection` for a control read.
 */
export async function adoptDelete(
  deps: LocalReadDeps,
  connectionId: string,
  deleted: PurgedTombstone,
  evidence: ConnectionEvidence,
): Promise<ValidatedOutcome<{ result: "adopted" | "stale" }>> {
  const [row] = await deps.db.query<{
    control_state: string;
    control_version: number;
  }>(
    "SELECT control_state, control_version FROM connections WHERE connection_id = ?",
    [connectionId],
  );
  if (row && deleted.controlVersion < row.control_version)
    return evidence.settleWithoutRead("newer-local-control", {
      result: "stale",
    });
  if (row?.control_state !== "deleted")
    await purgeConnection(deps, connectionId, deleted, evidence);
  // Changes nothing once the work is settled. The watermark passes the moot
  // changes here too: a delete recorded before the pass was part of the purge
  // is adopted without a purge, and would owe them on every publish.
  await deps.queue.run(connectionId, "purge", () =>
    submitBatch(
      deps.db,
      [
        passWatermark(connectionId),
        {
          sql: `UPDATE run_streams
   SET publication_state = 'superseded', publication_reason = 'connection_deleted',
       publish_blocked_reason = NULL
   WHERE publication_state = 'pending'
     AND run_id IN (SELECT run_id FROM runs
       WHERE connection_id = ? AND state = 'ended')`,
          params: [connectionId],
        },
      ],
      evidence.batchCheck(),
    ),
  );
  return evidence.settle({ result: "adopted" });
}

/**
 * F.5 step 1: the local purge of one connection, in the connection queue
 * (kind "purge"). One batch with origin `purge` deletes the connection's
 * `records`, `run_rows`, `blob_refs`, and `stream_partial` rows and sets `control_state='deleted'`; set `last_delete_version`; clear
 * `connections.checkpoint`. DELETES USER DATA. Spec: F.5, C.0 step 1.
 *
 * Runs through the connection queue with kind "purge", so it serialises
 * with the connection's other operations. One batch: a failing statement
 * rolls the whole purge back. The batch's origin is `purge`, so the
 * `record_changes` trigger logs every removed record with origin `purge`.
 * The publish watermark passes every change logged so far: the rows they
 * describe are gone, so none is left to publish. `last_delete_version` is the
 * tombstone's control version, per stream in `stream_state`: the fence (C.1)
 * trips a run whose `delete_snapshot` is below it. Blobs survive while any connection still references them; only
 * blobs with no `blob_refs` row left are deleted. `runs` and `run_streams`
 * rows are left alone: the purge removes staged rows, not run history.
 */
export async function purgeConnection(
  deps: LocalReadDeps,
  connectionId: string,
  deleted: PurgedTombstone,
  evidence?: ConnectionEvidence,
  install: readonly SqlStatement[] = [],
): Promise<void> {
  const deleteOrphanBlobs = {
    sql: `DELETE FROM blobs
      WHERE NOT EXISTS (SELECT 1 FROM blob_refs r WHERE r.blob_id = blobs.blob_id)`,
  };
  await deps.queue.run(connectionId, "purge", async () => {
    // First, so that no crash leaves deleted data in the copy.
    await deps.dropUpgradeBackup?.();
    const [connection] = deps.deleteEpochs
      ? await deps.db.query<{ connector: string }>(
          "SELECT connector FROM connections WHERE connection_id=?",
          [connectionId],
        )
      : [];
    const writer =
      connection && deps.deleteEpochs
        ? fenceApply(
            deps,
            connection.connector,
            deps.deleteEpochs.get(connection.connector) ?? 0,
          )
        : deps;
    const replicationCleanup = (await connectionUsesReplication(
      deps,
      connectionId,
    ))
      ? [
          ...clearAttempt(connectionId),
          {
            sql: "DELETE FROM log_exact_run_publications WHERE connection_id=?",
            params: [connectionId],
          },
          ...clearFinalized(connectionId),
          {
            sql: "DELETE FROM log_attachment_refs WHERE connection_id=?",
            params: [connectionId],
          },
          ...rebuildPreview(deps, connectionId, []),
        ]
      : [];
    const { changes } = await submitBatch(
      writer.db,
      withOrigin("purge", [
        ...install,
        {
          sql: "DELETE FROM records WHERE connection_id = ?",
          params: [connectionId],
        },
        {
          sql: `DELETE FROM run_rows
   WHERE run_id IN (SELECT run_id FROM runs WHERE connection_id = ?)`,
          params: [connectionId],
        },
        {
          sql: "DELETE FROM blob_refs WHERE connection_id = ?",
          params: [connectionId],
        },
        ...(evidence ? [] : [deleteOrphanBlobs]),
        {
          sql: `UPDATE stream_state SET last_delete_version = ?
   WHERE connection_id = ?`,
          params: [deleted.controlVersion, connectionId],
        },
        {
          sql: `UPDATE connections SET control_state = 'deleted', checkpoint = NULL
   WHERE connection_id = ?`,
          params: [connectionId],
        },
        // Changes logged before the purge are moot: its lifetime's rows are
        // gone, so none of them is left to publish. The watermark passes them
        // (the purge's own changes included, which are not publishable).
        passWatermark(connectionId),
        // The fold and spool scratch holds the lifetime's bodies and keys: a
        // crash may have left it, and a purge must leave none of them.
        ...(evidence
          ? []
          : [...scratchDeletes(connectionId), ...replicationCleanup]),
        // The log position and tombstones belong to the lifetime that ended.
        {
          sql: "DELETE FROM log_state WHERE connection_id = ?",
          params: [connectionId],
        },
        {
          sql: "DELETE FROM log_keyed_pending WHERE connection_id = ?",
          params: [connectionId],
        },
        {
          sql: "DELETE FROM log_tombstones WHERE connection_id = ?",
          params: [connectionId],
        },
        // Publish while collecting remembers deletes of the same lifetime.
        {
          sql: "DELETE FROM record_tombstones WHERE connection_id = ?",
          params: [connectionId],
        },
        // A first load in progress ends with the connection's rows.
        {
          sql: "DELETE FROM stream_partial WHERE connection_id = ?",
          params: [connectionId],
        },
        // So do the heads this device committed for itself.
        {
          sql: "DELETE FROM local_heads WHERE connection_id = ?",
          params: [connectionId],
        },
        // A later lifetime is a connection this device has not joined.
        endParticipation(connectionId),
        // The tombstone that ended the lifetime is the delete's identity,
        // written with the purge that adopts it. A higher one replaces it.
        // Only a confirmed tombstone is one: a version a purge expects of a
        // fence not yet landed, or 0 for a connection no row names, would be
        // a delete that never finishes.
        ...(deleted.confirmed !== false && deleted.controlVersion >= 1
          ? [keepTombstone(connectionId, deleted.controlVersion)]
          : []),
      ]),
      evidence?.batchCheck(),
    );
    // Rotate only after the purge batch commits, before releasing its slot.
    invalidateLogHints(deps, connectionId);
    evidence?.continueInLifetime();
    // Provisional applies finish their independent replication cleanup only
    // after the apply batch. A local delete commits it with the purge.
    if (evidence && replicationCleanup.length)
      await writer.db.batch(replicationCleanup);
    let blobsRemoved = changes[install.length + 4];
    if (evidence) {
      blobsRemoved = 0;
      try {
        const cleanup = await writer.db.batch([
          deleteOrphanBlobs,
          ...scratchDeletes(connectionId),
        ]);
        blobsRemoved = cleanup.changes[0];
      } catch (error) {
        deps.logger.warn(
          { connectionId, error: String(error) },
          "remote purge cleanup failed",
        );
      }
    }
    lifetimes.get(deps.db)?.delete(connectionId);
    await logSuperseded(deps, connectionId);
    // The lifetime is over: nothing uploaded for it is known to be there.
    forgetUploadedBlobs(deps.db);
    deps.logger.info(
      {
        connectionId,
        controlVersion: deleted.controlVersion,
        recordsRemoved: changes[install.length + 1],
        runRowsRemoved: changes[install.length + 2],
        blobRefsRemoved: changes[install.length + 3],
        blobsRemoved,
      },
      "purge connection",
    );
    // After the commit: the lookup and the listener are the erasure's wake,
    // and neither may fail a purge that has committed. A host with no
    // listener has nothing to wake and asks nothing. A lookup that fails
    // wakes the listener without a connector: a later adoption sees the row
    // already `deleted` and does not purge again, so no other call would
    // ever queue this connection's erasure.
    const listener = purgeListeners.get(deps.db);
    if (listener) {
      let purged: PurgedConnection | null = null;
      try {
        const [row] = await deps.db.query<{ connector: string; ns: string }>(
          "SELECT connector, ns FROM connections WHERE connection_id = ?",
          [connectionId],
        );
        if (row)
          purged = {
            connector: row.connector,
            ns: row.ns,
            controlVersion: deleted.controlVersion,
            confirmed:
              deleted.confirmed !== false && deleted.controlVersion >= 1,
          };
        else return;
      } catch (error) {
        deps.logger.warn(
          { connectionId, error: String(error) },
          "stream sync: the connection-purged lookup failed; erasures are swept again",
        );
      }
      try {
        listener(purged);
      } catch (error) {
        deps.logger.warn(
          { connectionId, error: String(error) },
          "stream sync: the connection-purged listener failed",
        );
      }
    }
  });
}
