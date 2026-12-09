/**
 * Durable grant version floors for the server runtime (spec/grant-read/).
 *
 * One row per (owner, grantee): the highest revocation and registration
 * versions this server has verified. Kept in the server's index database so
 * a restart cannot reset them (model config 05 is the rollback a
 * process-memory floor allows). Rows are only ever raised: the merge runs
 * inside an IMMEDIATE transaction, so a second process on the same file
 * cannot interleave its read-modify-write.
 */
import type Database from "better-sqlite3";
import {
  decodeFloor,
  encodeFloor,
  maxFloor,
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
  const key = (owner: string, granteeId: string) =>
    `${owner.toLowerCase()}:${granteeId.toLowerCase()}`;
  const read = (k: string) => {
    const row = select.get(k);
    return row ? decodeFloor(row.value) : null;
  };
  const merge = db.transaction(
    (k: string, floor: Parameters<GrantFloorStore["raise"]>[2]) => {
      const cur = read(k);
      const merged = maxFloor(cur, floor);
      const encoded = encodeFloor(merged);
      // Skip the write (and the commit's fsync) when nothing changes.
      if (!cur || encodeFloor(cur) !== encoded) upsert.run(k, encoded);
      return merged;
    },
  );
  return {
    async get(owner, granteeId) {
      return read(key(owner, granteeId));
    },
    async raise(owner, granteeId, floor) {
      const k = key(owner, granteeId);
      // Fast path, no write lock: the stored floor already contains this
      // offer, so the merge would change nothing. Deciding on this read is
      // still linearizable: floors only grow, so the read is the merge's
      // result at the moment it was taken.
      const cur = read(k);
      if (cur && encodeFloor(maxFloor(cur, floor)) === encodeFloor(cur)) {
        return cur;
      }
      return merge.immediate(k, floor);
    },
  };
}
