import type { SqlDriver, SqlStatement } from "./driver.js";
import type { LogState } from "./log-state.js";
import { UpdateRequiredError } from "./update-required.js";

/** The same Stream Sync fold feeds these tables. Local intake and the owner
 * preview have no path to write them. Definitions copied here are independent
 * of future migrations of the intake tables. */
export const LOG_FINALIZED_SCHEMA = [
  `CREATE TABLE log_final_slots (
    connection_id TEXT PRIMARY KEY, position INTEGER NOT NULL,
    generation INTEGER NOT NULL, data_hash TEXT NOT NULL, metadata_hash TEXT NOT NULL,
    receipt TEXT NOT NULL) WITHOUT ROWID`,

  `CREATE TABLE log_final_records (
    connection_id TEXT NOT NULL, stream TEXT NOT NULL, pk_hash TEXT NOT NULL,
    record_key TEXT NOT NULL, stamp_o INTEGER NOT NULL, stamp_r TEXT NOT NULL,
    body TEXT NOT NULL, body_sha256 TEXT NOT NULL, first_o INTEGER, seen_o INTEGER,
    seen_r TEXT, body_bytes INTEGER, stamp_n INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (connection_id, stream, pk_hash)) WITHOUT ROWID`,
  "CREATE INDEX log_final_records_by_key ON log_final_records(connection_id,stream,record_key)",
  `CREATE TABLE log_final_changes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, connection_id TEXT NOT NULL,
    stream TEXT NOT NULL, pk_hash TEXT NOT NULL, record_key TEXT NOT NULL,
    op TEXT NOT NULL, stamp_o INTEGER NOT NULL)`,
  "CREATE INDEX log_final_changes_by_key ON log_final_changes(connection_id,stream,pk_hash,seq)",
  ...(
    ["INSERT", "UPDATE OF stamp_o,stamp_r,body_sha256", "DELETE"] as const
  ).map((event, index) => {
    const row = event === "DELETE" ? "OLD" : "NEW";
    return `CREATE TRIGGER log_final_change_${index} AFTER ${event} ON log_final_records BEGIN
      INSERT INTO log_final_changes(connection_id,stream,pk_hash,record_key,op,stamp_o)
      VALUES (${row}.connection_id,${row}.stream,${row}.pk_hash,${row}.record_key,
        '${event === "DELETE" ? "remove" : "upsert"}',${row}.stamp_o);
    END`;
  }),
  `CREATE TABLE log_final_tombstones (
    connection_id TEXT NOT NULL, stream TEXT NOT NULL, pk_hash TEXT NOT NULL,
    stamp_o INTEGER NOT NULL, stamp_r TEXT NOT NULL, rank INTEGER NOT NULL, record_key TEXT,
    PRIMARY KEY (connection_id, stream, pk_hash)) WITHOUT ROWID`,
  `CREATE TABLE log_final_heads (
    connection_id TEXT NOT NULL, stream TEXT NOT NULL, generation INTEGER NOT NULL,
    position INTEGER NOT NULL, data_hash TEXT NOT NULL, primary_key TEXT NOT NULL,
    profile_key TEXT NOT NULL, profile_version TEXT NOT NULL,
    complete INTEGER NOT NULL, observed_at INTEGER NOT NULL,
    PRIMARY KEY(connection_id,stream)) WITHOUT ROWID`,
];

export async function assertCertifiedBase(
  db: SqlDriver,
  id: string,
  generation: number,
  state: LogState,
) {
  if (state.position === 0) return null;
  const [prior] = await db.query<{
    position: number;
    generation: number;
    data_hash: string;
    metadata_hash: string;
  }>(
    "SELECT position,generation,data_hash,metadata_hash FROM log_final_slots WHERE connection_id=?",
    [id],
  );
  if (
    prior?.position !== state.position ||
    prior.generation !== generation ||
    prior.data_hash !== state.refs.at(-1)?.dataHash
  )
    throw new UpdateRequiredError(
      "Stream Sync replication requires a verified lifetime seed",
      1,
    );
  return {
    position: prior.position,
    dataHash: prior.data_hash,
    metadataHash: prior.metadata_hash,
  };
}

export function clearFinalized(id: string): SqlStatement[] {
  return ["slots", "records", "changes", "tombstones", "heads"].map(
    (table) => ({
      sql: `DELETE FROM log_final_${table} WHERE connection_id=?`,
      params: [id],
    }),
  );
}
