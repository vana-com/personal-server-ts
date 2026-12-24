import { isReservedSystemConnector } from "../policy/reserved-scopes.js";
import type { SqlReader } from "./driver.js";
import { EFFECTIVE_LOCAL_HEADS } from "./local-heads.js";
import { INTERRUPTED_PUBLICATION_PENDING } from "./log-publish-interrupted.js";
import { ELIGIBLE_CHANGE, PENDING_RUN } from "./publication-work.js";

/** Every stream that holds saved work no publication has taken, whatever holds it back. */
export const UNPUBLISHED_STREAMS = `SELECT s.connection_id, s.stream FROM record_changes JOIN stream_state s
    ON s.connection_id=record_changes.connection_id AND s.stream=record_changes.stream
    WHERE record_changes.seq>s.publish_watermark AND ${ELIGIBLE_CHANGE}
  UNION ALL SELECT r.connection_id, rs.stream FROM runs r JOIN run_streams rs ON rs.run_id=r.run_id
    WHERE ${PENDING_RUN}
  UNION ALL SELECT r.connection_id, run_streams.stream FROM run_streams JOIN runs r ON r.run_id=run_streams.run_id
    WHERE ${INTERRUPTED_PUBLICATION_PENDING}`;

/**
 * The sources with data that is still to reach storage: failed, deferred, or
 * the rest of an upload that goes in rounds. A source that is not here has
 * nothing left to upload. With cloud sync off nothing is uploaded: there it is
 * a source with stored rows that no local head serves yet.
 */
export async function pendingSources(
  db: SqlReader,
  localOnly: boolean,
): Promise<readonly string[]> {
  const rows = await db.query<{ connector: string }>(
    `SELECT DISTINCT c.connector FROM (${UNPUBLISHED_STREAMS}) w
      JOIN connections c ON c.connection_id=w.connection_id
      ${
        localOnly
          ? `WHERE NOT EXISTS (SELECT 1 FROM ${EFFECTIVE_LOCAL_HEADS} h
               WHERE h.connection_id=w.connection_id AND h.stream=w.stream)
             AND EXISTS (SELECT 1 FROM records t
               WHERE t.connection_id=w.connection_id AND t.stream=w.stream)`
          : ""
      }
      ORDER BY c.connector`,
  );
  return rows
    .map(({ connector }) => connector)
    .filter((connector) => !isReservedSystemConnector(connector));
}
