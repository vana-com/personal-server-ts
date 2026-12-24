import type { SqlReader, SqlStatement } from "./driver.js";
import { pinGenesisCursorHorizon } from "./log-cutover-cursors.js";
import type { StreamLogAcceptance } from "./log-replication-evidence.js";
import { ELIGIBLE_CHANGE } from "./publication-work.js";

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
      WHERE lifetime=? AND published=1 AND carry_mark IS NULL
        AND json_extract(acceptance,'$.cutover') IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM log_final_slots s
          WHERE s.connection_id=log_cutovers.lifetime AND s.position=1)
        AND NOT EXISTS (SELECT 1 FROM log_preview_segments p
          WHERE p.connection_id=log_cutovers.lifetime AND p.position=1)`,
    params: [successor],
  };
}

/**
 * The complete streams of a carry that the final log does not call complete
 * yet. A stream with no record owes no change, so this is its only debt.
 */
export const owedCarryStreams = (connection: string): string =>
  `SELECT 1 FROM log_carry_streams k
    WHERE k.connection_id=${connection} AND k.complete=1 AND NOT EXISTS (
      SELECT 1 FROM log_final_heads h WHERE h.connection_id=k.connection_id
        AND h.stream=k.stream AND h.complete=1)`;

/**
 * A cutover successor whose genesis was finalized as history only stands for
 * nothing: the legacy view stays the one complete view until this device's
 * carry of the legacy fold is in the log. That is when the last change it owes
 * (`carry_mark`) is acknowledged, which the apply does as the carrying round
 * is final, and the log calls every complete stream of the fold complete. Every device carries, so every device has its own signal. Run it
 * after the commit's acknowledgements, in the same batch.
 */
export function completeCarry(successor: string): SqlStatement[] {
  return [
    {
      sql: `UPDATE log_cutovers SET published=1
      WHERE lifetime=? AND published=0 AND carry_mark IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM record_changes
          JOIN stream_state s ON s.connection_id=record_changes.connection_id
            AND s.stream=record_changes.stream
          WHERE record_changes.connection_id=log_cutovers.lifetime
            AND record_changes.seq<=log_cutovers.carry_mark
            AND record_changes.seq>s.publish_watermark
            AND ${ELIGIBLE_CHANGE})
        AND NOT EXISTS (${owedCarryStreams("log_cutovers.lifetime")})`,
      params: [successor],
    },
    {
      // The carry is over: a carried stream is an ordinary stream from here,
      // and its completeness is the log's, not the fold's.
      sql: `DELETE FROM log_carry_streams WHERE connection_id=? AND EXISTS (
        SELECT 1 FROM log_cutovers WHERE lifetime=? AND published=1 AND carry_mark IS NOT NULL)`,
      params: [successor, successor],
    },
  ];
}
