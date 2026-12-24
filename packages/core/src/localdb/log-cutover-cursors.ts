import type { SqlReader, SqlStatement } from "./driver.js";
import {
  sameHash,
  type StreamLogAcceptance,
  type StreamLogCutover,
} from "./log-replication-evidence.js";
import { seenStamp } from "./merge.js";
import { ELIGIBLE_CHANGE } from "./publication-work.js";

/**
 * What a cursor issued by the legacy reader can resume against after the
 * switch. It resumes at its exact place only when the connection had no unsent
 * edits at switch and the local legacy view matched the signed legacy head.
 * Otherwise no earlier body can be reproduced, so the reader gets 410
 * `cursor_expired` and re-reads: no gap and no duplicate. Before-images are
 * not kept to widen this promise.
 */
export type LegacyCursorBasis =
  | {
      readonly kind: "exact";
      readonly horizon: number;
      readonly mark: string | null;
    }
  | { readonly kind: "unproven" };

export function legacyCursorBasis(row: {
  readonly legacy_cursor_horizon: number | null;
  readonly legacy_cursor_mark: string | null;
}): LegacyCursorBasis {
  return row.legacy_cursor_horizon === null
    ? { kind: "unproven" }
    : {
        kind: "exact",
        horizon: row.legacy_cursor_horizon,
        mark: row.legacy_cursor_mark,
      };
}

/** Pin the local change clock at the signed legacy head, before fencing the legacy reader.
 * The pin stays NULL (`unproven`) unless every eligible change was already
 * published: `NOT EXISTS` below is the "no unsent edits at switch" condition. */
export function pinLegacyCursorHorizon(
  cutover: StreamLogCutover,
): SqlStatement {
  const { control, head } = cutover;
  return {
    sql: `WITH basis AS (
      SELECT c.connection_id,COALESCE((
        SELECT seq FROM record_changes WHERE connection_id=c.connection_id ORDER BY seq DESC LIMIT 1
      ),0) AS current_seq, COALESCE(f.seq,0) AS compacted_seq, f.cursor_mark
      FROM connections c JOIN log_state l USING (connection_id)
      LEFT JOIN record_connection_floors f USING(connection_id)
      JOIN log_declaration_boundaries b USING (connection_id,generation)
      WHERE c.connection_id=log_cutovers.legacy_id
        AND c.control_state IN ('active','foreign') AND c.deleted_at IS NULL AND c.apply_partial=0
        AND c.generation=? AND c.control_version=c.generation
        AND l.position=? AND b.checked_position=l.position
        AND b.checked_hash=? AND b.checked_metadata_hash=?
        AND NOT EXISTS (
          SELECT 1 FROM record_changes
          WHERE connection_id=c.connection_id AND ${ELIGIBLE_CHANGE}
            AND seq>COALESCE((SELECT publish_watermark FROM stream_state s
              WHERE s.connection_id=c.connection_id AND s.stream=record_changes.stream),0)
        )
    )
    UPDATE log_cutovers SET legacy_cursor_horizon=(
      SELECT MAX(current_seq,compacted_seq) FROM basis
    ), legacy_cursor_mark=(
      SELECT CASE WHEN current_seq>compacted_seq
        THEN (SELECT cursor_mark FROM record_changes WHERE seq=current_seq)
        ELSE cursor_mark END
      FROM basis
    ) WHERE legacy_id=? AND lifetime IS NULL`,
    params: [
      control.position,
      head.position,
      head.dataHash.toLowerCase(),
      head.metadataHash.toLowerCase(),
      control.scope,
    ],
  };
}

/** Run in the transaction that installs finalized genesis, after its change triggers.
 * Genesis can carry pending work and the local legacy view can have unpublished
 * changes, so matching the signed legacy head alone cannot prove equal pages.
 */
export async function pinGenesisCursorHorizon(
  db: SqlReader,
  successor: string,
  receipt: StreamLogAcceptance,
): Promise<SqlStatement[]> {
  const legacy = receipt.cutover?.control.scope;
  if (legacy === undefined) return [];
  const [binding] = await db.query<{ acceptance: string }>(
    `SELECT acceptance FROM log_cutovers WHERE legacy_id=? AND lifetime=?
      AND legacy_cursor_horizon IS NOT NULL`,
    [legacy, successor],
  );
  if (!binding) return [];
  const accepted = JSON.parse(binding.acceptance) as StreamLogAcceptance;
  // The final disposition can arrive later. The signature over the accepted
  // group, including both legacy commitments, must still be the same.
  if (
    !sameHash(accepted.signature, receipt.signature) ||
    !sameHash(accepted.attemptId, receipt.attemptId)
  )
    return [];
  return [
    {
      sql: `UPDATE log_cutovers
      SET genesis_cursor_horizon=COALESCE(
        (SELECT seq FROM sqlite_sequence WHERE name='log_final_changes'),0)
      WHERE legacy_id=? AND lifetime=? AND acceptance=?
        AND EXISTS (
          SELECT 1 FROM connections c WHERE c.connection_id=log_cutovers.legacy_id
            AND c.control_state='foreign' AND c.deleted_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector)
        )
        AND NOT EXISTS (
          SELECT 1 FROM record_changes ch WHERE ch.connection_id=log_cutovers.legacy_id
            AND ch.seq>log_cutovers.legacy_cursor_horizon
        )
        AND NOT EXISTS (
          SELECT 1 FROM records r LEFT JOIN log_final_records f
            ON f.connection_id=log_cutovers.lifetime AND f.stream=r.stream AND f.pk_hash=r.pk_hash
          WHERE r.connection_id=log_cutovers.legacy_id
            AND (f.pk_hash IS NULL OR f.record_key<>r.record_key OR f.body_sha256<>r.body_sha256
              OR ${seenStamp("f.").o}<>${seenStamp("r.").o})
        )
        AND NOT EXISTS (
          SELECT 1 FROM log_final_records f LEFT JOIN records r
            ON r.connection_id=log_cutovers.legacy_id AND r.stream=f.stream AND r.pk_hash=f.pk_hash
          WHERE f.connection_id=log_cutovers.lifetime AND r.pk_hash IS NULL
        )`,
      params: [legacy, successor, binding.acceptance],
    },
  ];
}
