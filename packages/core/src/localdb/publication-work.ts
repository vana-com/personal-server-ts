import type { SqlReader } from "./driver.js";
import { connectionLifetime } from "./purge.js";
import { rowsPerStatement } from "./log-batch.js";

/** The same eligibility predicate for planning and completion, including imports and deletes. */
export const ELIGIBLE_CHANGE = `origin IN ('local', 'import', 'refresh')
  AND NOT EXISTS (SELECT 1 FROM runs r JOIN run_streams rs ON rs.run_id=r.run_id
    WHERE r.connection_id=record_changes.connection_id AND rs.stream=record_changes.stream
      AND r.run_id=record_changes.stamp_r AND r.o=record_changes.stamp_o
      AND r.admitting = 0 AND rs.decision IN ('refused','discarded'))`;

/**
 * Whether run `r` is a record delete of the person (`owner-delete.ts`). The
 * mark is written by run intake for that caller only: nothing in a host's
 * request sets it.
 */
export const OWNER_DELETE_RUN = `COALESCE(json_extract(r.begin_response, '$.ownerDelete'), 0) = 1`;

export const PENDING_RUN = `r.state = 'ended'
  AND rs.decision IN ('publish', 'noop', 'deferred')
  AND rs.publication_state = 'pending'`;

export interface PublicationWork {
  stream: string;
  generation: number;
  lifetime: object;
  headGeneration: number | null;
  headDataHash: string | null;
  /** Change identities are the monotonic seq interval (start, watermark], including collecting runs. */
  start: number;
  watermark: number;
  hadChanges: boolean;
  runIds: string[];
  runReasons: Map<string, string | null>;
}

/** Capture the work a caller awaits; a later collector cannot extend its obligation. */
export async function readPublicationWork(
  db: SqlReader,
  connectionId: string,
): Promise<PublicationWork[]> {
  // One statement captures changes and ended runs from the same database snapshot.
  const rows = await db.query<{
    stream: string;
    generation: number;
    head_generation: number | null;
    head_data_hash: string | null;
    watermark: number;
    start: number;
    run_id: string | null;
    blocked_reason: string | null;
  }>(
    `SELECT s.stream, c.generation, s.head_generation, s.head_data_hash, s.publish_watermark AS start, p.run_id, p.blocked_reason,
      COALESCE((SELECT MAX(seq) FROM record_changes
        WHERE connection_id=s.connection_id AND stream=s.stream
          AND seq > s.publish_watermark AND ${ELIGIBLE_CHANGE}), s.publish_watermark) AS watermark
      FROM stream_state s JOIN connections c ON c.connection_id=s.connection_id
      LEFT JOIN (SELECT r.connection_id, rs.stream, r.run_id, r.o, rs.publish_blocked_reason AS blocked_reason
        FROM runs r JOIN run_streams rs ON rs.run_id=r.run_id WHERE ${PENDING_RUN} AND r.connection_id=?) p
        ON p.connection_id=s.connection_id AND p.stream=s.stream
      WHERE s.connection_id=? ORDER BY s.stream, p.o, p.run_id`,
    [connectionId, connectionId],
  );
  const work = new Map<string, PublicationWork>();
  for (const row of rows) {
    let item = work.get(row.stream);
    if (!item) {
      item = {
        stream: row.stream,
        generation: row.generation,
        headGeneration: row.head_generation,
        headDataHash: row.head_data_hash,
        lifetime: connectionLifetime(db, connectionId),
        start: row.start,
        watermark: row.watermark,
        hadChanges: row.watermark > row.start,
        runIds: [],
        runReasons: new Map(),
      };
      work.set(row.stream, item);
    }
    if (row.run_id !== null) {
      item.runIds.push(row.run_id);
      item.runReasons.set(row.run_id, row.blocked_reason);
    }
  }
  return [...work.values()];
}

/** Reasons on unacknowledged changes in the original window; null means no blocker was recorded. */
export async function pendingChangeReasons(
  db: SqlReader,
  connectionId: string,
  work: readonly PublicationWork[],
): Promise<ReadonlyMap<string, (string | null)[]>> {
  const reasons = new Map<string, (string | null)[]>();
  const batchSize = rowsPerStatement(3, 1);
  for (let offset = 0; offset < work.length; offset += batchSize) {
    const group = work.slice(offset, offset + batchSize);
    const rows = await db.query<{
      stream: string;
      publish_blocked_reason: string | null;
    }>(
      `WITH windows(stream, start, watermark) AS (VALUES ${group.map(() => "(?,?,?)").join(",")})
       SELECT DISTINCT record_changes.stream, publish_blocked_reason
         FROM windows w JOIN record_changes ON record_changes.stream=w.stream
         JOIN stream_state s ON s.connection_id=record_changes.connection_id AND s.stream=w.stream
        WHERE record_changes.connection_id=? AND seq > s.publish_watermark
          AND seq > w.start AND seq <= w.watermark AND ${ELIGIBLE_CHANGE}`,
      [
        ...group.flatMap((item) => [item.stream, item.start, item.watermark]),
        connectionId,
      ],
    );
    for (const row of rows) {
      let streamReasons = reasons.get(row.stream);
      if (!streamReasons) reasons.set(row.stream, (streamReasons = []));
      streamReasons.push(row.publish_blocked_reason);
    }
  }
  return reasons;
}
