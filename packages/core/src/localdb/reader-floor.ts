import type { SqlReader, SqlStatement } from "./driver.js";

/** The published packages without replication refuse databases above this version. */
export const LEGACY_READER_VERSION = 57;

export async function readSchemaExtension(
  db: SqlReader,
): Promise<number | undefined> {
  const [table] = await db.query(
    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='localdb_schema_extension'",
  );
  if (!table) return undefined;
  const [row] = await db.query<{ version: number }>(
    "SELECT version FROM localdb_schema_extension WHERE id=1",
  );
  return row?.version;
}

/** Persist the reader floor before exposing an incompatible log. */
export async function replicationReaderFloor(
  db: SqlReader,
): Promise<readonly SqlStatement[]> {
  const [current] = await db.query<{ user_version: number }>(
    "PRAGMA user_version",
  );
  if (current && current.user_version > LEGACY_READER_VERSION) return [];
  const version = await readSchemaExtension(db);
  if (
    !version ||
    !Number.isSafeInteger(version) ||
    version <= LEGACY_READER_VERSION
  )
    throw new Error("Replication schema is unavailable");
  return [{ sql: `PRAGMA user_version = ${version}` }];
}
