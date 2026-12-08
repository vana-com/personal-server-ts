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

export async function successorId(db: SqlReader, id: string): Promise<string> {
  const [row] = await db.query<{ lifetime: string | null }>(
    "SELECT lifetime FROM log_cutovers WHERE legacy_id=?",
    [id],
  );
  return row?.lifetime ?? id;
}

export async function isSuccessor(db: SqlReader, id: string): Promise<boolean> {
  return (
    (await db.query("SELECT 1 FROM log_cutovers WHERE lifetime=?", [id]))
      .length > 0
  );
}

export async function isRetired(db: SqlReader, id: string): Promise<boolean> {
  return (
    (await db.query("SELECT 1 FROM log_cutovers WHERE legacy_id=?", [id]))
      .length > 0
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
