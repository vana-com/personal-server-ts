import {
  controlScope,
  IDENTITYLESS_NS,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { syncBeforeBegin } from "./sync-before-begin.js";
import { EXPLICIT_DELETE_RANK } from "./log-batch.js";
import { recoverLogTombstones } from "./log-tombstone-recovery.js";
import { DeleteEpochChanged, fenceApply } from "./delete-epoch.js";
import { TEMP_TABLES, mergeIncoming, withOrigin } from "./merge.js";
import {
  stageImportSnapshot,
  stageImportDeletions,
  commitImportDeletions,
  classifyImportKey,
  classifyImportRow,
  clearImportSnapshot,
  type ImportRow,
} from "./import-snapshot.js";
import {
  receiptOutcomes,
  receiptReason,
  quarantineTally,
  type QuarantineCounts,
} from "./legacy-quarantine.js";
import type { SqlStatement } from "./driver.js";
import { announceRecordsCommitted, type LocalSyncDeps } from "./deps.js";
import type { ImportLedger } from "./import-ledger.js";
import type { ImportReceipt, ImportSource } from "./legacy-import-types.js";

/**
 * A merge batch ends once it holds 2,048 rows or 4,194,304 body characters,
 * whichever comes first. Both are measured batching bounds, not derived
 * limits.
 *
 * Each batch pays a fixed cost: a transaction, the snapshot lookup and, after
 * the write, the SQLite worker's checkpoint pass (it runs once the WAL holds
 * 1,000 frames, about 4 MB at 4 KiB pages). What was measured, on filler rows
 * of 2,150 bytes (`seed-handoff.workload.ts`):
 * - 198,000 rows (405 MiB), the import after staging: 64 rows / 256 KiB, the
 *   earlier bounds, made 3,900 batches and took 112-117 s (n=2); with these
 *   bounds it takes 63-67 s (n=3). In an instrumented run of the earlier
 *   bounds 60 of 129 s went to 1,496 checkpoint passes; with 2,048 rows
 *   and 8 MiB there were 80.
 * - 20,000 rows: 64 rows / 256 KiB 10.5 s, 512 rows / 2 MiB 6.1 s, 2,048 rows /
 *   8 MiB 4.2 s.
 * Bigger batches kept winning up to the largest tried. 2,048 is that largest
 * row count, not an optimum, and nothing above it was tried. At this row size
 * the byte bound ends a batch at about 1,950 rows, so the two bounds act as
 * one here. The row bound keeps the statements of a batch of tiny rows
 * bounded.
 *
 * What the bytes count is limited: `body.length` is UTF-16 code units, not
 * UTF-8 bytes (a non-ASCII body takes up to three bytes per unit); keys, SQL
 * text, parameters and index overhead are not counted; and the bound is
 * checked only after the row that crosses it is appended, so a batch
 * overshoots by up to one row, and an oversized row may share the batch with
 * the rows before it. So this is not a memory bound. The import memory test holds that peak memory does not grow
 * with the row count of an import of rows this size; it does not bound the
 * worst batch.
 */
export const IMPORT_CHUNK_ROWS = 2048;
export const IMPORT_CHUNK_BYTES = 4 * 1024 * 1024;

/** Import refusals are diagnostics; copy removal has its own exact-byte fence. */
export type LegacyImportResult =
  | {
      readonly kind: "imported" | "already-imported";
      readonly receipt: ImportReceipt;
      /** Rows left out for want of a full identity, by reason (also on the
       * receipt). A stream with some of them still imports the rest. A
       * deletion with no full key counts as `deletion_<reason>`. */
      readonly quarantine: QuarantineCounts;
      /** Seed tombstones this call wrote, or null if the committed count was unreadable. */
      readonly tombstoned: number | null;
      /** Staged rows the fill-only rules kept out because the stream holds,
       * or deleted, the key with other content. They are in `receipt.rows`
       * and are not imported: imported = `receipt.rows - blocked`. */
      readonly blocked: number;
    }
  | {
      readonly kind: "refused";
      readonly reason:
        | "connection_deleted"
        | "legacy_retiring"
        | "legacy_retired"
        | "generation_not_one"
        | "unknown_control"
        | "owner_mismatch"
        | "source_changed"
        | "invalid_record";
    };

/**
 * F.2, C.0, F.5; r5.2 §1.2. Only refresh through syncBeforeBegin when the
 * target is its identityless controlScope; never use that helper to fabricate
 * an identity for another namespace. Unknown nonidentityless targets refuse
 * unknown_control; known generation-1 targets can proceed offline.
 * Bootstrap before staging, then hold the connection
 * queue (kind end). Recheck local deleted control and delete_intents BEFORE
 * registry refresh, and again inside every merge batch: refresh cannot undo
 * a local delete. Never reconnect. Require known generation 1. Merge with
 * origin import, stamp (0,'seed'), first_o NULL, one row per merge batch. Check
 * per-stream deletion history too. Stage sorted digests only, then replay source
 * rows and check each digest before merging. Missing/extra/changed rows cannot
 * earn a receipt. Replays/crash retries add no rows or changes.
 * A row with no full identity (`classifyImportRow`) is left out and counted on
 * the receipt; the rest of its stream imports.
 * A seed only fills (`fillOnly`): it never changes a key the stream holds,
 * and never brings back a key a delete, an omission or a pending removal
 * covers, so it can land after any real write. Before it fills, the log's own
 * deletions become tombstones (`recoverLogTombstones`), for a database an
 * earlier build wrote.
 * Receipt and last merge commit atomically; highestSeq includes earlier crash
 * batches (conservatively use the stream change high-water mark). Empty
 * snapshots receive a zero-row receipt; invalid, changed or excluded sources
 * never prove delivery. No frame codec.
 */
export async function importLegacySource(
  deps: LocalSyncDeps,
  ledger: ImportLedger,
  source: ImportSource,
): Promise<LegacyImportResult> {
  const result = await importSource(deps, ledger, source);
  // One wake per import, not per chunk: a wake per chunk would start a publish
  // cycle every debounce while the import is still merging.
  if (result.kind !== "refused") announceRecordsCommitted(deps);
  return result;
}

async function importSource(
  deps: LocalSyncDeps,
  ledger: ImportLedger,
  source: ImportSource,
): Promise<LegacyImportResult> {
  const { connectionId, connector, stream } = source.target;
  const [meta] = await deps.db.query<{
    owner: string;
    network: string;
    epoch: number;
  }>(
    "SELECT owner, network, COALESCE((SELECT epoch FROM connector_delete_epochs WHERE connector=?),0) AS epoch FROM db_meta WHERE id = 1",
    [connector],
  );
  if (
    meta?.owner !== source.owner.toLowerCase() ||
    meta.owner !== deps.ownerAddress.toLowerCase() ||
    meta.network !== source.network
  )
    return { kind: "refused", reason: "owner_mismatch" };
  await deps.db.batch([
    {
      sql: `INSERT OR IGNORE INTO import_delete_epochs(source,revision,connection_id,stream,connector,epoch)
      SELECT ?,?,?,?,?,? WHERE COALESCE((SELECT epoch FROM connector_delete_epochs WHERE connector=?),0)=?`,
      params: [
        source.source,
        source.revision,
        connectionId,
        stream,
        connector,
        meta.epoch,
        connector,
        meta.epoch,
      ],
    },
  ]);
  const [binding] = await deps.db.query<{ connector: string; epoch: number }>(
    "SELECT connector,epoch FROM import_delete_epochs WHERE source=? AND revision=? AND connection_id=? AND stream=?",
    [source.source, source.revision, connectionId, stream],
  );
  if (
    !binding ||
    binding.connector !== connector ||
    binding.epoch !== meta.epoch
  )
    return { kind: "refused", reason: "connection_deleted" };
  return deps.queue.run(connectionId, "end", async () => {
    const refused = await importFence(deps, source, binding.epoch);
    if (refused) return { kind: "refused", reason: refused };
    if (connectionId === controlScope(connector, IDENTITYLESS_NS)) {
      try {
        await syncBeforeBegin(
          {
            ...deps,
            queue: {
              run: (id, kind, work) =>
                id === connectionId ? work() : deps.queue.run(id, kind, work),
            },
          },
          connector,
        );
      } catch (error) {
        if (error instanceof DeleteEpochChanged)
          return { kind: "refused", reason: "connection_deleted" };
        throw error;
      }
    }
    const refreshed = await importFence(deps, source, binding.epoch);
    if (refreshed) return { kind: "refused", reason: refreshed };
    if (source.exclusions.length > 0)
      return { kind: "refused", reason: "invalid_record" };
    // A fill needs every deletion this device has made. The build before
    // `late-seed` kept none of its own published ones; the log still has them.
    try {
      await recoverLogTombstones(
        fenceApply(deps, connector, binding.epoch),
        connectionId,
      );
    } catch (error) {
      if (error instanceof DeleteEpochChanged)
        return { kind: "refused", reason: "connection_deleted" };
      throw error;
    }
    const op = deps.newOp();
    await deps.db.batch(TEMP_TABLES.map((sql) => ({ sql })));
    let receiptCommitted = false;
    try {
      const { fingerprint, quarantine } = await stageImportSnapshot(
        deps.db,
        source,
        op,
      );
      const prior = await ledger.get(source.source, connectionId, stream);
      // An excluded receipt (the earlier build's `seed_window_closed`) holds
      // the fingerprint of no rows, whatever the upload held: it proves nothing
      // about the source, so a retry of the same staged upload is not a change.
      if (
        prior?.revision === source.revision &&
        prior.state !== "excluded" &&
        (prior.rows !== fingerprint.rows ||
          prior.fingerprint !== fingerprint.fingerprint)
      )
        return { kind: "refused", reason: "source_changed" };
      const [before] = await deps.db.query<{ seq: number }>(
        "SELECT coalesce(max(seq),0) AS seq FROM record_changes WHERE connection_id = ? AND stream = ?",
        [connectionId, stream],
      );
      const countTombstones = async () =>
        (
          await deps.db.query<{ n: number }>(
            "SELECT count(*) AS n FROM log_tombstones WHERE connection_id = ? AND stream = ?",
            [connectionId, stream],
          )
        )[0]!.n;
      let lastRow: ImportRow | null = null;
      const guard = guardImport(source, op, binding.epoch);
      const merge = [
        ...fillOnly(op, connectionId),
        ...mergeIncoming(op, connectionId),
      ];
      // Only the batches that bring the rows mark what the rules keep out; the
      // closing merge replays the last row, which this call already wrote.
      const markBlocked = markBlockedRows(op, connectionId);
      const incomingInsert = (row: ImportRow): SqlStatement => ({
        sql: `INSERT INTO incoming (op, stream, pk_hash, record_key, stamp_o, stamp_r, body, body_sha256, first_o) VALUES (?, ?, ?, ?, 0, 'seed', ?, ?, NULL)`,
        params: [
          op,
          stream,
          row.pk_hash,
          row.record_key,
          row.body,
          row.body_sha256,
        ],
      });
      const mergeBatch = (row: ImportRow): SqlStatement[] =>
        withOrigin("import", [
          ...guard,
          incomingInsert(row),
          ...merge,
          { sql: "UPDATE write_ctx SET origin = 'local' WHERE id = 1" },
        ]);
      // One round trip per chunk of rows, not per row: each driver call clones
      // its message across the SQLite worker's thread boundary, and a large
      // import grew the server's memory with the number of calls.
      let chunk: ImportRow[] = [];
      let chunkBytes = 0;
      const flush = async (): Promise<
        Extract<LegacyImportResult, { kind: "refused" }>["reason"] | null
      > => {
        if (chunk.length === 0) return null;
        const rows = chunk;
        chunk = [];
        chunkBytes = 0;
        const snapshot = await deps.db.query<{
          record_key: string;
          pk_hash: string;
          body_sha256: string;
          seen: number;
        }>(
          "SELECT record_key, pk_hash, body_sha256, seen FROM import_snapshot WHERE op = ? AND record_key IN (SELECT value FROM json_each(?))",
          [op, JSON.stringify(rows.map((r) => r.record_key))],
        );
        const expected = new Map(snapshot.map((r) => [r.record_key, r]));
        const todo: ImportRow[] = [];
        const taken = new Set<string>();
        for (const row of rows) {
          const known = expected.get(row.record_key);
          if (
            !known ||
            known.pk_hash !== row.pk_hash ||
            known.body_sha256 !== row.body_sha256
          )
            return "source_changed";
          if (known.seen || taken.has(row.record_key)) continue;
          taken.add(row.record_key);
          todo.push(row);
        }
        if (todo.length === 0) return null;
        const fence = await importFence(deps, source, binding.epoch);
        if (fence) return fence;
        await deps.db.batch(
          withOrigin("import", [
            ...guard,
            ...todo.map(incomingInsert),
            ...markBlocked,
            ...merge,
            { sql: "UPDATE write_ctx SET origin = 'local' WHERE id = 1" },
            ...todo.map((row) => ({
              sql: "UPDATE import_snapshot SET seen = 1 WHERE op = ? AND record_key = ?",
              params: [op, row.record_key],
            })),
          ]),
        );
        lastRow = todo[todo.length - 1]!;
        return null;
      };
      for await (const record of source.records()) {
        const classified = await classifyImportRow(
          record,
          source.target.primaryKey,
        );
        // The staging pass counted this row out. A source that changed its
        // mind between passes fails the digest check below.
        if ("quarantine" in classified) continue;
        const row = classified.row;
        chunk.push(row);
        chunkBytes += row.body.length;
        // Checked after the append: the batch ends with the row that crosses a
        // bound, so it can exceed the byte bound by up to one row.
        if (
          chunk.length >= IMPORT_CHUNK_ROWS ||
          chunkBytes >= IMPORT_CHUNK_BYTES
        ) {
          const refused = await flush();
          if (refused) return { kind: "refused", reason: refused };
        }
      }
      const refused = await flush();
      if (refused) return { kind: "refused", reason: refused };
      const [remaining] = await deps.db.query<{ n: number }>(
        "SELECT count(*) AS n FROM import_snapshot WHERE op = ? AND seen = 0",
        [op],
      );
      if (remaining!.n !== 0)
        return { kind: "refused", reason: "source_changed" };
      // A replay of a completed import reports what that import did: a live
      // write since then does not turn an imported row into a blocked one.
      const completedBefore =
        prior?.revision === source.revision && prior.state !== "excluded";
      const [held] = await deps.db.query<{ n: number }>(
        "SELECT count(*) AS n FROM import_snapshot WHERE op = ? AND blocked = 1",
        [op],
      );
      const blocked = completedBefore
        ? receiptOutcomes(prior!.reason).blocked
        : held!.n;
      // Deletions the source records become seed tombstones, after the rows:
      // no row for a deleted key reaches the merge (the source drops it), and
      // the tombstone keeps another copy's seed from bringing it back.
      const faults = quarantineTally();
      for (const [reason, rows] of Object.entries(quarantine))
        faults.add(reason, rows);
      const tombstonesBefore = await countTombstones();
      if (source.deletions) {
        // Staged, not written: the iterator's own revision check runs when it
        // ends, and a refused import must leave no tombstone behind.
        let keys: { pk_hash: string; record_key: string }[] = [];
        for await (const record of source.deletions()) {
          const classified = await classifyImportKey(
            record,
            source.target.primaryKey,
          );
          if ("quarantine" in classified) {
            faults.add(`deletion_${classified.quarantine}`);
            continue;
          }
          keys.push(classified.key);
          if (keys.length >= IMPORT_CHUNK_ROWS) {
            await stageImportDeletions(deps.db, op, keys);
            keys = [];
          }
        }
        await stageImportDeletions(deps.db, op, keys);
      }
      const fence = await importFence(deps, source, binding.epoch);
      if (fence) return { kind: "refused", reason: fence };
      const [high] = await deps.db.query<{ seq: number }>(
        "SELECT coalesce(max(seq),0) AS seq FROM record_changes WHERE connection_id = ? AND stream = ?",
        [connectionId, stream],
      );
      const receipt: ImportReceipt = {
        ...fingerprint,
        source: source.source,
        revision: source.revision,
        connectionId,
        stream,
        generation: 1,
        highestSeq: high!.seq,
        state: "imported",
        reason: receiptReason({ blocked, quarantined: faults.counts() }),
        at: deps.now(),
      };
      // Final idempotent merge and receipt share this transaction. A crash
      // before it leaves only replayable batches, never a successful receipt.
      // The staged deletions become tombstones here too, so a refused import
      // leaves none.
      await deps.db.batch([
        ...(lastRow
          ? mergeBatch(lastRow)
          : withOrigin("import", [
              ...guard,
              { sql: "UPDATE write_ctx SET origin = 'local' WHERE id = 1" },
            ])),
        ...(source.deletions
          ? [
              commitImportDeletions(
                op,
                { connectionId, stream },
                EXPLICIT_DELETE_RANK,
              ),
            ]
          : []),
        ...ledger.statements(receipt),
      ]);
      receiptCommitted = true;
      // A transient read error cannot undo the committed receipt. Retry once,
      // then report an unknown count and let the normal path wake publishing.
      let tombstoned: number | null = null;
      try {
        tombstoned =
          (await countTombstones().catch(() => countTombstones())) -
          tombstonesBefore;
      } catch {
        deps.logger.warn(
          { connectionId, stream },
          "Committed legacy import tombstone count unavailable",
        );
      }
      // `already-imported` says an earlier call completed this very revision.
      // A reopened `seed_window_closed` receipt is `excluded`: it completed
      // nothing, so this call writes the first receipt that did, however few
      // keys it filled.
      return {
        kind:
          completedBefore && high!.seq === before!.seq
            ? "already-imported"
            : "imported",
        receipt,
        quarantine: faults.counts(),
        tombstoned,
        blocked,
      };
    } catch (error) {
      if (receiptCommitted) throw error;
      const fence = await importFence(deps, source, binding.epoch);
      if (fence) return { kind: "refused", reason: fence };
      if (
        error instanceof Error &&
        (error.message === "source_changed" ||
          error.message === "invalid_record")
      )
        return { kind: "refused", reason: error.message };
      if (error instanceof Error && error.message.includes("key_type_conflict"))
        return { kind: "refused", reason: "invalid_record" };
      throw error;
    } finally {
      const cleanup = async (step: () => Promise<unknown>) => {
        try {
          await step();
        } catch (error) {
          if (!receiptCommitted) throw error;
          // This op's scratch rows are never read again after commit.
        }
      };
      await cleanup(() => clearImportSnapshot(deps.db, op));
      await cleanup(() =>
        deps.db.batch([
          { sql: "DELETE FROM incoming WHERE op = ?", params: [op] },
        ]),
      );
    }
  });
}

/**
 * A retirement of the import's own legacy scope: the row lists a bound scope
 * that feeds this stream (`?` is the stream; the request wrote each scope's
 * streams into the row). Per bound scope, not per connector: a stream no listed
 * scope feeds is not held back.
 */
const RETIRED_SCOPE =
  "EXISTS(SELECT 1 FROM json_each(r.scopes) j, json_each(j.value, '$.streams') s WHERE s.value = ?)";

/** Reads the same conservative fence before refresh and every committed batch. */
async function importFence(
  deps: LocalSyncDeps,
  source: ImportSource,
  epoch: number,
): Promise<Extract<LegacyImportResult, { kind: "refused" }>["reason"] | null> {
  const [current] = await deps.db.query<{ epoch: number }>(
    "SELECT COALESCE((SELECT epoch FROM connector_delete_epochs WHERE connector=?),0) AS epoch",
    [source.target.connector],
  );
  if (current?.epoch !== epoch) return "connection_deleted";
  const [row] = await deps.db.query<{
    generation: number;
    control_state: string;
    deleted_at: number | null;
    deleting: number;
    retiring: number;
    retired: number;
    connector: string;
  }>(
    `SELECT c.generation, c.control_state, c.deleted_at, c.connector, EXISTS(SELECT 1 FROM delete_intents d WHERE d.connector = c.connector) AS deleting, EXISTS(SELECT 1 FROM legacy_retirements r WHERE r.connector = c.connector AND r.state = 'open') AS retiring, EXISTS(SELECT 1 FROM legacy_retirements r WHERE r.connector = c.connector AND ${RETIRED_SCOPE}) AS retired FROM connections c WHERE connection_id = ?`,
    [source.target.stream, source.target.connectionId],
  );
  if (!row) return "unknown_control";
  if (
    row.deleted_at !== null ||
    row.control_state === "deleted" ||
    row.deleting
  )
    return "connection_deleted";
  // An open legacy retirement owns the connector's legacy copy: nothing of it
  // is read into the stream (the connection itself is untouched).
  if (row.retiring) return "legacy_retiring";
  // A retired scope stays refused: its copy was deleted on purpose, and an
  // import of it could only bring that data back.
  if (row.retired) return "legacy_retired";
  if (row.generation !== 1) return "generation_not_one";
  if (
    row.connector !== source.target.connector ||
    !["active", "absent"].includes(row.control_state)
  )
    return "unknown_control";
  const [state] = await deps.db.query<{
    primary_key: string;
    incremental: number;
    last_delete_version: number;
  }>(
    "SELECT primary_key, incremental, last_delete_version FROM stream_state WHERE connection_id = ? AND stream = ?",
    [source.target.connectionId, source.target.stream],
  );
  if (state && state.last_delete_version !== 0) return "connection_deleted";
  // The stream's semantics is not compared, here or in `guardImport`. A stream
  // keeps the semantics of its first writer, so after a connector update that
  // changes it the import would be refused for good. The import only fills
  // absent keys (`fillOnly`), which is the same under either semantics.
  if (
    state &&
    (state.primary_key !== JSON.stringify(source.target.primaryKey) ||
      state.incremental !== (source.target.incremental ? 1 : 0))
  )
    return "invalid_record";
  return null;
}

/**
 * Old data fills; it never overwrites and never resurrects. A record whose key
 * (the legacy record key, in whatever type its fields were stored) the stream holds, or that a tombstone covers, or that has a removal waiting
 * to be published, is left out of the batch before it merges. The merge cannot
 * do this alone: it inserts an absent key whatever its stamp, and for a held
 * key an import nulls the row's first-seen checkpoint. A tombstone is written
 * by every delete and omission a device applies or publishes (`tombstoneStatements`),
 * so no removal leaves a key the seed cannot recognise. A removal not yet
 * published is a pending change above the stream's publish watermark.
 * This runs inside every merge batch, in the batch's transaction, so a delete
 * that commits between the read and the merge is seen.
 */
function fillOnly(op: string, connectionId: string): SqlStatement[] {
  return [
    {
      sql: `DELETE FROM temp.incoming WHERE op = ? AND ${HELD}`,
      params: [op, ...heldParams(connectionId)],
    },
  ];
}

/** The incoming row's key is held: by a row, a tombstone, or a removal not yet
 * published. Identity is the record key. A tombstone written before the column
 * (`record_key IS NULL`) has only its hash, so the hash answers for it: the
 * primary key reaches it with no further index. */
const HELD = `(
        EXISTS (SELECT 1 FROM records r WHERE r.connection_id = ?
          AND r.stream = incoming.stream AND r.record_key = incoming.record_key)
        OR EXISTS (SELECT 1 FROM log_tombstones t WHERE t.connection_id = ?
          AND t.stream = incoming.stream AND t.record_key = incoming.record_key)
        OR EXISTS (SELECT 1 FROM log_tombstones t WHERE t.connection_id = ?
          AND t.stream = incoming.stream AND t.pk_hash = incoming.pk_hash
          AND t.record_key IS NULL)
        OR EXISTS (SELECT 1 FROM record_changes ch WHERE ch.connection_id = ?
          AND ch.stream = incoming.stream AND ch.record_key = incoming.record_key
          AND ch.op = 'remove'
          AND ch.seq > COALESCE((SELECT publish_watermark FROM stream_state
            WHERE connection_id = ? AND stream = incoming.stream), 0)))`;
const heldParams = (connectionId: string) => Array(5).fill(connectionId);

/** Marks the staged rows `fillOnly` is about to keep out. A row the stream
 * already holds byte for byte is not blocked: the same row is there. */
function markBlockedRows(op: string, connectionId: string): SqlStatement[] {
  return [
    {
      sql: `UPDATE import_snapshot SET blocked = 1 WHERE op = ? AND record_key IN (
        SELECT incoming.record_key FROM temp.incoming WHERE incoming.op = ? AND ${HELD}
          AND NOT EXISTS (SELECT 1 FROM records r WHERE r.connection_id = ?
            AND r.stream = incoming.stream AND r.pk_hash = incoming.pk_hash
            AND r.body_sha256 = incoming.body_sha256))`,
      params: [op, op, ...heldParams(connectionId), connectionId],
    },
  ];
}

/** Enforce the fence in the merge transaction too, closing the read/commit gap.
 * This TEMP assertion is operation-scoped and never authorizes deletion. */
function guardImport(
  source: ImportSource,
  op: string,
  epoch: number,
): SqlStatement[] {
  const {
    connectionId,
    connector,
    stream,
    primaryKey,
    semantics,
    incremental,
  } = source.target;
  return [
    {
      sql: "CREATE TEMP TABLE IF NOT EXISTS import_guard (op TEXT PRIMARY KEY, ok INTEGER NOT NULL CHECK(ok = 1))",
    },
    {
      sql: `INSERT INTO import_guard SELECT ?, CASE WHEN ? = COALESCE((SELECT epoch FROM connector_delete_epochs WHERE connector=?),0) AND EXISTS(SELECT 1 FROM connections c WHERE c.connection_id = ? AND c.connector = ? AND c.generation = 1 AND c.control_state IN ('active','absent') AND c.deleted_at IS NULL AND NOT EXISTS(SELECT 1 FROM delete_intents d WHERE d.connector = c.connector) AND NOT EXISTS(SELECT 1 FROM legacy_retirements r WHERE r.connector = c.connector AND (r.state = 'open' OR ${RETIRED_SCOPE}))) AND NOT EXISTS(SELECT 1 FROM stream_state s WHERE s.connection_id = ? AND s.stream = ? AND (s.last_delete_version <> 0 OR s.primary_key <> ? OR s.incremental <> ?)) THEN 1 ELSE 0 END`,
      params: [
        op,
        epoch,
        connector,
        connectionId,
        connector,
        source.target.stream,
        connectionId,
        stream,
        JSON.stringify(primaryKey),
        incremental ? 1 : 0,
      ],
    },
    { sql: "DELETE FROM import_guard WHERE op = ?", params: [op] },
    {
      sql: "INSERT OR IGNORE INTO stream_state (connection_id, stream, primary_key, semantics, incremental) VALUES (?, ?, ?, ?, ?)",
      params: [
        connectionId,
        stream,
        JSON.stringify(primaryKey),
        semantics,
        incremental ? 1 : 0,
      ],
    },
  ];
}
