import type { LocalSyncDeps } from "./deps.js";
import type { SqlReader } from "./driver.js";
import type { StreamSyncReplicationHost } from "./replication-host.js";
import type {
  createGatewayCutoverReads,
  StreamLogSuccessor,
} from "./log-cutover-reads.js";

export const LOG_CUTOVER_SCHEMA = [
  "ALTER TABLE log_attempts ADD COLUMN cutover INTEGER NOT NULL DEFAULT 0",
  `CREATE TABLE log_cutovers (
    legacy_id TEXT PRIMARY KEY,
    lifetime TEXT UNIQUE,
    acceptance TEXT,
    CHECK ((lifetime IS NULL) = (acceptance IS NULL))
  ) WITHOUT ROWID`,
];

export const LOG_RECONNECT_SCHEMA = [
  "ALTER TABLE log_cutovers ADD COLUMN erased_at_version INTEGER",
  // A database may already contain a completed Storage-confirmed erase.
  `UPDATE log_cutovers SET erased_at_version = (
     SELECT t.version FROM connections c
     JOIN delete_tombstones t ON t.connector=c.connector AND t.ns=c.ns
     JOIN log_custody_closed f ON f.lifetime=c.connection_id
     WHERE c.connection_id=log_cutovers.lifetime AND t.done_at IS NOT NULL
  )`,
];

/**
 * The Gateway accepts a successor before this device holds its verified genesis
 * view. From acceptance the successor is *staged*: writes, sync and verification
 * route to it and the legacy connection is write-fenced. It is *published* in
 * the transaction that installs the verified genesis view and the cursor rows.
 * Reads follow only published links, so no read sees an empty successor.
 */
function chain(publishedOnly: boolean) {
  const link = publishedOnly ? "AND c.published=1" : "";
  return `WITH RECURSIVE successors(id) AS (
       VALUES (?) UNION SELECT c.lifetime FROM successors s
       JOIN log_cutovers c ON c.legacy_id=s.id WHERE c.lifetime IS NOT NULL ${link}
     )
     SELECT s.id FROM successors s
     LEFT JOIN log_cutovers c ON c.legacy_id=s.id ${link}
     WHERE c.lifetime IS NULL`;
}

async function tail(db: SqlReader, id: string, publishedOnly: boolean) {
  const [row] = await db.query<{ id: string }>(chain(publishedOnly), [id]);
  if (!row) throw new Error("Invalid replication successor chain");
  return row.id;
}

/**
 * SQL for a connection's control state as a reader sees it. A legacy
 * connection is write-fenced (`foreign`) from the moment its successor is
 * staged, yet it stays the readable view until the successor is published.
 * A successor whose genesis was finalized as history only holds a fold that is
 * not whole until the carry is final, so it is not readable until published.
 */
export const readState = (connection: string): string =>
  `CASE WHEN ${connection}.control_state='foreign' AND EXISTS (
    SELECT 1 FROM log_cutovers s WHERE s.legacy_id=${connection}.connection_id AND s.published=0
  ) THEN 'active'
  WHEN EXISTS (
    SELECT 1 FROM log_cutovers s WHERE s.lifetime=${connection}.connection_id
      AND s.published=0 AND s.carry_mark IS NOT NULL
  ) THEN 'foreign'
  ELSE ${connection}.control_state END`;

/** The staged tail of the chain: where writes, sync and verification go. */
export function successorId(db: SqlReader, id: string): Promise<string> {
  return tail(db, id, false);
}

/** The published tail of the chain: the connection every read serves. */
export function readableId(db: SqlReader, id: string): Promise<string> {
  return tail(db, id, true);
}

export async function isSuccessor(db: SqlReader, id: string): Promise<boolean> {
  return (
    (await db.query("SELECT 1 FROM log_cutovers WHERE lifetime=?", [id]))
      .length > 0
  );
}

/** Retired for writes from the moment a successor is staged. */
export async function isRetired(db: SqlReader, id: string): Promise<boolean> {
  return (
    (
      await db.query(
        "SELECT 1 FROM log_cutovers WHERE legacy_id=? OR (lifetime=? AND erased_at_version IS NOT NULL)",
        [id, id],
      )
    ).length > 0
  );
}

/** Retired for reads once the successor is published, or once it is erased. */
export async function isReadRetired(
  db: SqlReader,
  id: string,
): Promise<boolean> {
  return (
    (
      await db.query(
        "SELECT 1 FROM log_cutovers WHERE (legacy_id=? AND published=1) OR (lifetime=? AND erased_at_version IS NOT NULL)",
        [id, id],
      )
    ).length > 0
  );
}

/** A persisted successor keeps its read rules even if this boot lacks transport. */
export async function connectionUsesReplication(
  deps: Pick<LocalSyncDeps, "db" | "replication">,
  id: string,
): Promise<boolean> {
  return deps.replication !== undefined || isSuccessor(deps.db, id);
}

export async function replicationForConnection(
  deps: Pick<LocalSyncDeps, "db" | "replication" | "cutover">,
  id: string,
) {
  if (!deps.cutover) return deps.replication;
  return (await isSuccessor(deps.db, id))
    ? deps.cutover.replication
    : undefined;
}

export interface LocalReplicationCutover {
  readonly replication: NonNullable<LocalSyncDeps["replication"]>;
  readonly reads: Pick<
    ReturnType<typeof createGatewayCutoverReads>,
    "legacyBasis" | "repairLegacyBasis"
  > & {
    successor(
      scope: string,
      signal?: AbortSignal,
    ): Promise<StreamLogSuccessor | null>;
  };
  readonly activateConnection?: StreamSyncReplicationHost["activateConnection"];
}
