import type { SqlStatement } from "./driver.js";
import { withOrigin } from "./merge.js";
import { ELIGIBLE_CHANGE, PENDING_RUN } from "./publication-work.js";

/**
 * Rebase only locally owed work. The successor supplies the published fold.
 * Keep local sequence numbers so the ordinary planner can honor connector
 * checkpoints and acknowledge the exact prefix carried by genesis.
 */
export function rebaseCutoverPending(
  legacy: string,
  successor: string,
  ownGenesisHash: string | undefined,
): SqlStatement[] {
  const move: SqlStatement[] = [
    {
      sql: "CREATE TEMP TABLE cutover_guard (allowed INTEGER CHECK(allowed=1))",
    },
    {
      sql: `INSERT INTO cutover_guard SELECT NOT EXISTS (
        SELECT 1 FROM connections c JOIN delete_intents d USING (connector)
        WHERE c.connection_id=?
      )`,
      params: [legacy],
    },
    { sql: "DROP TABLE cutover_guard" },
    {
      sql: `CREATE TEMP TABLE cutover_pending (
        seq INTEGER PRIMARY KEY, stream TEXT NOT NULL, pk_hash TEXT NOT NULL
      )`,
    },
    {
      sql: `INSERT INTO cutover_pending
        SELECT seq, record_changes.stream, pk_hash FROM record_changes
        JOIN stream_state s USING (connection_id,stream)
        WHERE connection_id=? AND seq>s.publish_watermark AND ${ELIGIBLE_CHANGE}`,
      params: [legacy],
    },
    {
      sql: `INSERT OR IGNORE INTO stream_state (
          connection_id,stream,primary_key,semantics,incremental,key_types,
          floor_version,floor_o,floor_r,needs_full,publish_watermark,
          cursor_unpublished,cursor_seq,cursor_children,cursor_version,cursor_write
        )
        SELECT ?,stream,primary_key,semantics,incremental,key_types,
          floor_version,floor_o,floor_r,needs_full,publish_watermark,
          cursor_unpublished,cursor_seq,cursor_children,cursor_version,cursor_write
        FROM stream_state WHERE connection_id=?`,
      params: [successor, legacy],
    },
    {
      sql: `INSERT INTO records (
          connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,body,
          body_sha256,first_o,seen_o,seen_r,body_bytes,stamp_n
        )
        SELECT ?,stream,pk_hash,record_key,stamp_o,stamp_r,body,
          body_sha256,first_o,seen_o,seen_r,body_bytes,stamp_n
        FROM records r WHERE connection_id=?
          AND (stream,pk_hash) IN (SELECT stream,pk_hash FROM cutover_pending)
          AND NOT EXISTS (SELECT 1 FROM log_owner_suppression d
            WHERE d.connection_id=r.connection_id AND d.stream=r.stream AND d.pk_hash=r.pk_hash)`,
      params: [successor, legacy],
    },
    {
      sql: `INSERT INTO blob_refs (blob_id,connection_id,stream,pk_hash)
        SELECT f.blob_id,?,f.stream,f.pk_hash FROM blob_refs f JOIN records r USING (stream,pk_hash)
        WHERE f.connection_id=? AND r.connection_id=?`,
      params: [successor, legacy, successor],
    },
    {
      sql: `UPDATE record_changes SET connection_id=?
        WHERE seq IN (SELECT seq FROM cutover_pending)`,
      params: [successor],
    },
    { sql: "DROP TABLE cutover_pending" },
    {
      // A legacy replacement is meaningful only against the same stream
      // head. This device's own seed carries that head forward; a peer's
      // successor can already contain independent writes, so its stale
      // replacement falls back to the ordinary append plan.
      sql: `UPDATE run_streams AS pending SET
          replace=CASE WHEN ? IS NOT NULL AND EXISTS (
            SELECT 1 FROM stream_state s WHERE s.connection_id=?
              AND s.stream=pending.stream AND s.head_version=pending.basis_version
              AND s.head_generation=pending.basis_generation
              AND s.head_data_hash=pending.basis_data_hash
          ) THEN replace ELSE 0 END,
          basis_version=1, basis_generation=1, basis_data_hash=?, delete_snapshot=0
        WHERE publication_state='pending' AND run_id IN (
          SELECT run_id FROM runs WHERE connection_id=? AND state='ended'
        )`,
      params: [ownGenesisHash ?? null, legacy, ownGenesisHash ?? null, legacy],
    },
    {
      sql: `UPDATE runs SET connection_id=?,generation=1,begin_control_version=1
        WHERE connection_id=? AND EXISTS (
          SELECT 1 FROM runs r JOIN run_streams rs USING (run_id)
          WHERE r.run_id=runs.run_id AND ${PENDING_RUN}
        )`,
      params: [successor, legacy],
    },
    {
      sql: `INSERT INTO connection_participation (connection_id,joined_at)
        SELECT ?,joined_at FROM connection_participation WHERE connection_id=?`,
      params: [successor, legacy],
    },
  ];
  return withOrigin("remote", move);
}
