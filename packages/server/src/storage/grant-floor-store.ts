/**
 * Durable grant version floors for the server runtime (spec/grant-read/).
 *
 * One row per (owner, grantee): the highest revocation and registration
 * versions this server has verified. Kept in the server's index database so
 * a restart cannot reset them (model config 05 is the rollback a
 * process-memory floor allows). Rows are only ever raised.
 */
import type Database from "better-sqlite3";
import {
  createKvGrantFloorStore,
  type GrantFloorStore,
} from "@opendatalabs/personal-server-ts-core/grants";

export function createSqliteGrantFloorStore(
  db: Database.Database,
): GrantFloorStore {
  db.exec(
    "CREATE TABLE IF NOT EXISTS ps_grant_version_floors (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
  );
  const select = db.prepare<[string], { value: string }>(
    "SELECT value FROM ps_grant_version_floors WHERE key = ?",
  );
  const upsert = db.prepare(
    "INSERT INTO ps_grant_version_floors (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
  );
  return createKvGrantFloorStore({
    get: (key) => select.get(key)?.value ?? null,
    set: (key, value) => {
      upsert.run(key, value);
    },
  });
}
