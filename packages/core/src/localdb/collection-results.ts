import {
  missedStreams,
  type CollectionResult,
} from "../stream-sync/collection-result.js";
import type { SqlReader } from "./driver.js";
import { streamRefKey, type ReadCollectionResults } from "./listing.js";
import { EFFECTIVE_LOCAL_HEADS } from "./local-heads.js";

/** Runs whose evidence stays parsed. An ended run's evidence never changes. */
const CACHED_RUNS = 64;

type LastRun = {
  connection_id: string;
  stream: string;
  run_id: string | null;
  decision: string | null;
  publication_state: string | null;
  has_local_head: number;
};

/**
 * What the last ended run that collected each of `refs` said about it (see
 * `CollectionResult`), from the evidence `end` already stores with the run.
 * Only reads.
 *
 * A stream is absent from the answer when nothing can be told: its last run
 * stored no evidence, or its rows still wait to be published.
 */
export function createCollectionResults(db: SqlReader): ReadCollectionResults {
  const parsed = new Map<string, ReadonlySet<string> | null>();

  async function missedIn(runIds: readonly string[]): Promise<void> {
    const wanted = runIds.filter((id) => !parsed.has(id));
    if (parsed.size + wanted.length > CACHED_RUNS) {
      parsed.clear();
      wanted.splice(0, wanted.length, ...runIds);
    }
    if (wanted.length === 0) return;
    const rows = await db.query<{ run_id: string; raw_end: string | null }>(
      `SELECT run_id, raw_end FROM runs
        WHERE run_id IN (SELECT value FROM json_each(?))`,
      [JSON.stringify(wanted)],
    );
    for (const { run_id, raw_end } of rows)
      parsed.set(
        run_id,
        raw_end === null ? null : missedStreams(JSON.parse(raw_end)),
      );
  }

  return async (refs) => {
    const results = new Map<string, CollectionResult>();
    if (refs.length === 0) return results;
    const last = await db.query<LastRun>(
      `SELECT w.connection_id, w.stream, w.run_id, rs.decision, rs.publication_state,
              EXISTS (SELECT 1 FROM ${EFFECTIVE_LOCAL_HEADS} h
                WHERE h.connection_id = w.connection_id AND h.stream = w.stream) AS has_local_head
         FROM (
           SELECT t.connection_id, t.stream,
                  (SELECT r.run_id
                     FROM runs r
                     JOIN run_streams s ON s.run_id = r.run_id AND s.stream = t.stream
                     JOIN connections c ON c.connection_id = r.connection_id
                    WHERE r.connection_id = t.connection_id AND r.state = 'ended'
                      AND COALESCE(s.published_generation, r.generation, c.generation) = c.generation
                      AND (r.selected_streams IS NULL OR EXISTS (
                        SELECT 1 FROM json_each(r.selected_streams) WHERE value = t.stream))
                    ORDER BY r.o DESC, r.run_id DESC LIMIT 1) AS run_id
             FROM (SELECT json_extract(value, '$[0]') AS connection_id,
                          json_extract(value, '$[1]') AS stream
                     FROM json_each(?)) t) w
         LEFT JOIN run_streams rs ON rs.run_id = w.run_id AND rs.stream = w.stream`,
      [JSON.stringify(refs.map((ref) => [ref.connection_id, ref.stream]))],
    );
    const settled: LastRun[] = [];
    for (const row of last) {
      if (row.run_id === null) results.set(streamRefKey(row), "not_recorded");
      // Its rows were dropped: a failed, cancelled, fenced or refused run.
      else if (row.decision === "discarded" || row.decision === "refused")
        results.set(streamRefKey(row), "missed");
      else if (
        row.publication_state === "published" ||
        // With cloud sync off nothing is ever published: the local head serves.
        (row.publication_state === "pending" && row.has_local_head === 1)
      )
        settled.push(row);
    }
    await missedIn([...new Set(settled.map((row) => row.run_id!))]);
    for (const row of settled) {
      const missed = parsed.get(row.run_id!);
      if (missed)
        results.set(
          streamRefKey(row),
          missed.has(row.stream) ? "missed" : "no_miss_reported",
        );
    }
    return results;
  };
}
