import { parseScope } from "@opendatalabs/personal-server-ts-stream-sync";
import type { SqlDriver, SqlStatement } from "./driver.js";
import { pinLegacyCursorHorizon } from "./log-cutover-cursors.js";
import type { StreamLogSuccessor } from "./log-successor-read.js";
import { replicationReaderFloor } from "./reader-floor.js";
import type { SeedReplicationReport } from "./replication-host.js";

function rememberRetirement(id: string) {
  return {
    sql: "INSERT OR IGNORE INTO log_cutovers (legacy_id) VALUES (?)",
    params: [id],
  };
}

/** Write-fence the legacy connection from the moment its successor is staged.
 * An open older reader stops writing it. The legacy view stays readable until
 * the successor is published (`readState`). A deleted connection stays deleted:
 * its delete would otherwise read as a live connection and never be erased. */
function fenceLegacyConnection(id: string) {
  return [
    {
      sql: "UPDATE connections SET control_state='foreign' WHERE connection_id=? AND control_state<>'deleted'",
      params: [id],
    },
    {
      sql: "DELETE FROM connection_participation WHERE connection_id=?",
      params: [id],
    },
  ];
}

export function successorBinding(id: string, successor: StreamLogSuccessor) {
  const { acceptance, lifetime } = successor;
  const scope = parseScope(lifetime);
  const cutover = acceptance.cutover;
  if (scope?.kind !== "control" || cutover?.control.scope !== id)
    throw new Error("Invalid successor binding");
  return { acceptance, lifetime, scope, cutover };
}

export function successorInstallStatements(
  id: string,
  { acceptance, lifetime, scope, cutover }: ReturnType<typeof successorBinding>,
  report: SeedReplicationReport | null,
  pending: readonly SqlStatement[],
): SqlStatement[] {
  return [
    {
      sql: `INSERT OR IGNORE INTO connections
        (connection_id,connector,ns,generation,control_state,control_version)
        VALUES (?,?,?,1,'active',1)`,
      params: [lifetime, scope.connector, scope.ns],
    },
    {
      sql: `INSERT OR IGNORE INTO log_owner_suppression (connection_id,stream,pk_hash)
        SELECT ?,stream,pk_hash FROM log_owner_suppression WHERE connection_id=?`,
      params: [lifetime, id],
    },
    rememberRetirement(id),
    pinLegacyCursorHorizon(cutover),
    ...pending,
    ...fenceLegacyConnection(id),
    {
      sql: "UPDATE log_cutovers SET lifetime=?, acceptance=?, seed_report=? WHERE legacy_id=? AND lifetime IS NULL",
      params: [
        lifetime,
        JSON.stringify(acceptance),
        report ? JSON.stringify(report) : null,
        id,
      ],
    },
  ];
}

/** Materialize already-verified successor evidence in an isolated read cache.
 * The caller retains the existing receipt verification and read authorization.
 * A device with local work must use the full device installation path instead.
 */
export async function installReadSuccessor(
  db: SqlDriver,
  id: string,
  successor: StreamLogSuccessor,
): Promise<void> {
  const binding = successorBinding(id, successor);
  const [journal] = await db.query("SELECT 1 FROM log_apply_journal");
  if (journal) throw new Error("Legacy apply recovery is pending");
  const ids = [id, binding.lifetime];
  const [attempt] = await db.query(
    "SELECT 1 FROM log_attempts WHERE connection_id IN (?,?)",
    ids,
  );
  if (attempt) throw new Error("Local publication attempt is pending");
  const [local] = await db.query(
    `SELECT 1 FROM runs WHERE connection_id IN (?,?)
      UNION ALL SELECT 1 FROM local_heads WHERE connection_id IN (?,?)
      UNION ALL SELECT 1 FROM record_changes WHERE connection_id IN (?,?)
        AND origin IN ('local','import','refresh') LIMIT 1`,
    [...ids, ...ids, ...ids],
  );
  if (local)
    throw new Error("Local work requires device successor installation");
  await db.batch(await replicationReaderFloor(db));
  await db.batch(successorInstallStatements(id, binding, null, []));
}
