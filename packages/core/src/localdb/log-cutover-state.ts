import type { LocalSyncDeps } from "./deps.js";
import type { SqlReader, SqlStatement } from "./driver.js";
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

export function retireIntakeMapping(
  lifetime: string,
  connector: string,
  ns: string,
  version: number,
): SqlStatement {
  return {
    sql: `UPDATE log_cutovers SET erased_at_version=?
      WHERE lifetime=? AND erased_at_version IS NULL
        AND EXISTS (SELECT 1 FROM delete_tombstones
          WHERE connector=? AND ns=? AND version=? AND done_at IS NOT NULL)`,
    params: [version, lifetime, connector, ns, version],
  };
}

export async function successorId(db: SqlReader, id: string): Promise<string> {
  const [row] = await db.query<{ id: string }>(
    `WITH RECURSIVE successors(id) AS (
       VALUES (?) UNION SELECT c.lifetime FROM successors s
       JOIN log_cutovers c ON c.legacy_id=s.id WHERE c.lifetime IS NOT NULL
     )
     SELECT s.id FROM successors s
     LEFT JOIN log_cutovers c ON c.legacy_id=s.id WHERE c.lifetime IS NULL`,
    [id],
  );
  if (!row) throw new Error("Invalid replication successor chain");
  return row.id;
}

export async function isSuccessor(db: SqlReader, id: string): Promise<boolean> {
  return (
    (await db.query("SELECT 1 FROM log_cutovers WHERE lifetime=?", [id]))
      .length > 0
  );
}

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
