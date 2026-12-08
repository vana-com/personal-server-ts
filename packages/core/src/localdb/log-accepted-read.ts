import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import type { LocalSyncDeps } from "./deps.js";
import { readerOf } from "./driver.js";
import { eligibleSuffix } from "./log-preview.js";
import { CursorExpiredError } from "../storage/pdpp-records/types.js";

/** A provisional cursor is tied to the exact authorized suffix, its current
 * fold and the finalized sequence it extends. A body or cursor from a
 * withdrawn suffix cannot be delivered against a later fold. */
export async function acceptedRevision(
  deps: LocalSyncDeps,
  ids: readonly string[],
): Promise<string> {
  const db = readerOf(deps.db);
  const result: unknown[] = [];
  for (const id of [...new Set(ids)].sort()) {
    const suffix = await eligibleSuffix(deps, id);
    if (suffix === null) throw new CursorExpiredError();
    const [current] = await db.query<{
      receipt: string;
      changes: number;
      finalized: number;
      suppression: number;
    }>(
      `SELECT COALESCE((SELECT receipt FROM log_preview_segments WHERE connection_id=?
          ORDER BY position DESC LIMIT 1),'') AS receipt,
        COALESCE((SELECT MAX(seq) FROM log_preview_changes WHERE connection_id=?),0) AS changes,
        COALESCE((SELECT seq FROM sqlite_sequence WHERE name='log_final_changes'),0) AS finalized,
        (SELECT COUNT(*) FROM log_owner_suppression WHERE connection_id=?) AS suppression`,
      [id, id, id],
    );
    if (current!.receipt !== suffix) throw new CursorExpiredError();
    if (current!.suppression) result.push([id, current!.suppression]);
    if (suffix !== "")
      result.push([id, suffix, current!.changes, current!.finalized]);
  }
  return bytesToHex(sha256(new TextEncoder().encode(JSON.stringify(result))));
}
