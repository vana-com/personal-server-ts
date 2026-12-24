import type { LocalSyncDeps } from "./deps.js";

/** Where the fence is checked (C.1). */
export type FencePoint = "batch" | "end" | "publish";

export type StreamFenceTrip =
  "stream_deleted_after_start" | "generation_moved_by_delete";

export type FenceTrip = StreamFenceTrip | "control_deleted";

/** C.1 joins the run (r) and stream receipt (rs) to the current connection
 * (c) and stream state (s). A run with no admitted generation is fenced only
 * by a stream tombstone or a control delete. */
export const STREAM_FENCE_TRIP = `CASE
  WHEN c.generation > r.generation THEN 'generation_moved_by_delete'
  WHEN s.last_delete_version > rs.delete_snapshot THEN 'stream_deleted_after_start'
END`;

const FENCE_TRIP = `CASE
  WHEN c.control_state = 'deleted'
    OR EXISTS (SELECT 1 FROM log_cutovers WHERE legacy_id=c.connection_id)
    OR EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector = c.connector)
  THEN 'control_deleted'
  ELSE ${STREAM_FENCE_TRIP}
END`;

const FENCE_ROWS = `FROM runs r JOIN run_streams rs ON rs.run_id = r.run_id
  LEFT JOIN connections c ON c.connection_id = r.connection_id
  LEFT JOIN stream_state s ON s.connection_id = r.connection_id AND s.stream = rs.stream`;

/** C.1 checks the pinned delete snapshot and lifetime together. */
export async function checkRunFence(
  deps: LocalSyncDeps,
  runId: string,
  point: FencePoint,
): Promise<readonly { readonly stream: string; readonly trip: FenceTrip }[]> {
  // The same fence applies at every point.
  void point;
  const rows = await deps.db.query<{ stream: string; trip: FenceTrip }>(
    `SELECT stream, trip FROM (
      SELECT rs.stream, ${FENCE_TRIP} AS trip ${FENCE_ROWS} WHERE r.run_id = ?
    ) WHERE trip IS NOT NULL ORDER BY stream`,
    [runId],
  );
  return rows;
}

export type FencedRun = {
  stream: string;
  run_id: string;
  o: number;
  trip: FenceTrip;
};

/** Publication checks all ended decisions, including previously published
 * runs. Only tripped rows need to cross the driver. */
export function readFencedRuns(deps: LocalSyncDeps, connectionId: string) {
  return deps.db.query<FencedRun>(
    `SELECT stream, run_id, o, trip FROM (
      SELECT rs.stream, r.run_id, r.o, ${FENCE_TRIP} AS trip ${FENCE_ROWS}
      WHERE r.connection_id = ? AND r.state = 'ended'
        AND rs.decision IN ('publish','noop','deferred')
    ) WHERE trip IS NOT NULL ORDER BY stream, run_id`,
    [connectionId],
  );
}
