import type { InventoriedCiphertext } from "../stream-sync/lifetime-erase.js";
import type { SqlDriver } from "./driver.js";
import { isSuccessor } from "./log-cutover-state.js";

export const LOG_CUSTODY_INVENTORY_SCHEMA = [
  `CREATE TABLE log_custody_inventory (
    lifetime TEXT NOT NULL,
    digest TEXT NOT NULL,
    uploaded INTEGER NOT NULL CHECK (uploaded IN (0, 1)),
    PRIMARY KEY (lifetime, digest)
  ) WITHOUT ROWID`,
  `CREATE TABLE log_custody_closed (
    lifetime TEXT PRIMARY KEY
  ) WITHOUT ROWID`,
];

/** Inventory before dispatch, including PUTs whose outcome is unknown.
 * Digests survive pruning, attempt settlement, and the local payload purge.
 */
export async function uploadInventoriedCiphertext(
  db: SqlDriver,
  lifetime: string,
  digest: string,
  upload: () => Promise<void>,
): Promise<void> {
  const { changes } = await db.batch([
    {
      sql: `INSERT OR REPLACE INTO log_custody_inventory(lifetime, digest, uploaded)
        SELECT ?, ?, COALESCE(
          (SELECT uploaded FROM log_custody_inventory WHERE lifetime=? AND digest=?), 0
        ) WHERE NOT EXISTS (SELECT 1 FROM log_custody_closed WHERE lifetime=?)`,
      params: [lifetime, digest, lifetime, digest, lifetime],
    },
  ]);
  if (!changes[0]) throw new Error("Replication lifetime custody is closed");

  await upload();
  await db.batch([
    {
      sql: "UPDATE log_custody_inventory SET uploaded=1 WHERE lifetime=? AND digest=?",
      params: [lifetime, digest],
    },
  ]);
}

export function custodyInventoryIn(db: SqlDriver) {
  return {
    async known(lifetime: string): Promise<boolean> {
      const rows = await db.query(
        "SELECT 1 FROM log_custody_inventory WHERE lifetime=? LIMIT 1",
        [lifetime],
      );
      return rows.length > 0 || (await isSuccessor(db, lifetime));
    },
    async close(lifetime: string): Promise<InventoriedCiphertext[]> {
      await db.batch([
        {
          sql: "INSERT OR IGNORE INTO log_custody_closed(lifetime) VALUES (?)",
          params: [lifetime],
        },
      ]);
      const rows = await db.query<{ digest: string; uploaded: number }>(
        "SELECT digest, uploaded FROM log_custody_inventory WHERE lifetime=? ORDER BY digest",
        [lifetime],
      );
      return rows.map(({ digest, uploaded }) => ({
        digest,
        uploaded: uploaded === 1,
      }));
    },
  };
}
