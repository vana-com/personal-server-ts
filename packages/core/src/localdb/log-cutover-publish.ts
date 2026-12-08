import type { SqlReader, SqlStatement } from "./driver.js";
import { pinGenesisCursorHorizon } from "./log-cutover-cursors.js";
import type { StreamLogAcceptance } from "./log-replication-evidence.js";

/**
 * Publish a staged successor in the transaction that installs its verified
 * genesis view, so a read never lands on an empty successor. Until then every
 * read keeps the write-fenced legacy view. A provisionally accepted genesis
 * publishes the successor; a finalized one also pins the genesis cursor
 * horizon in the same transaction, because only a finalized change clock can
 * carry a legacy cursor across the switch.
 */
export async function publishSuccessor(
  db: SqlReader,
  successor: string,
  receipt: StreamLogAcceptance,
  view: "accepted" | "finalized",
): Promise<SqlStatement[]> {
  return [
    ...(view === "finalized"
      ? await pinGenesisCursorHorizon(db, successor, receipt)
      : []),
    {
      sql: "UPDATE log_cutovers SET published=1 WHERE lifetime=? AND published=0",
      params: [successor],
    },
  ];
}

/**
 * Take a staged cutover successor back out of the read path when no genesis
 * view stands for it any more: its provisional genesis was withdrawn (the
 * writer was revoked, the control changed, or the slot finalized as another
 * attempt) and no finalized genesis slot exists. The legacy view is the one
 * complete view again. Only a cutover successor qualifies: a reconnect
 * lifetime is published with its genesis receipt, before its view applies.
 * Run it after the commit's `rebuildPreview`, in the same batch.
 */
export function withdrawSuccessor(successor: string): SqlStatement {
  return {
    sql: `UPDATE log_cutovers SET published=0
      WHERE lifetime=? AND published=1 AND json_extract(acceptance,'$.cutover') IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM log_final_slots s
          WHERE s.connection_id=log_cutovers.lifetime AND s.position=1)
        AND NOT EXISTS (SELECT 1 FROM log_preview_segments p
          WHERE p.connection_id=log_cutovers.lifetime AND p.position=1)`,
    params: [successor],
  };
}
