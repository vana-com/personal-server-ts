// Writes the heads `local-heads.ts` describes: read that file's rules first.

import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";
import { isReservedSystemConnector } from "../policy/reserved-scopes.js";
import type { SqlDriver } from "./driver.js";
import { PENDING_RUN } from "./publication-work.js";

/**
 * Commit a local head for every stream that holds finished, unpublished work:
 * an ended run whose stream was accepted and waits for a publication, or an
 * import of the legacy store. Idempotent: the head is a function of that work,
 * and a stream whose head already says it is left alone. Reads and writes the
 * database alone.
 *
 * A stream reads as complete by the same fact a publish would claim it with
 * (`stream_state.complete`, which the run's end decided). A run another
 * lifetime overtook, or whose decision is deferred, makes no head: a publish
 * would not take it either. Nor does a stream that is not whole and holds no
 * row (a skipped or failed one): a publish writes no head for it.
 *
 * Rows a full read no longer found stay readable until a publish: dropping them
 * is the publish's step, and it has to find them here to tell the other devices.
 */
export async function commitLocalHeads(
  db: Pick<SqlDriver, "query" | "batch">,
): Promise<number> {
  const rows = await db.query<{
    connection_id: string;
    connector: string;
    stream: string;
    generation: number;
    version: number;
    complete: number;
    run_o: number | null;
    run_id: string | null;
    imported_at: number | null;
    held: string | null;
  }>(
    `SELECT w.connection_id, w.connector, w.stream, w.generation, w.version, w.complete, w.run_id,
            (SELECT o FROM runs WHERE run_id = w.run_id) AS run_o, w.imported_at, l.data_hash AS held
       FROM (
         SELECT s.connection_id, c.connector, s.stream, c.generation, s.complete,
                MAX(s.head_version, s.last_delete_version) + 1 AS version,
                (SELECT r.run_id FROM runs r JOIN run_streams rs ON rs.run_id = r.run_id AND rs.stream = s.stream
                  WHERE r.connection_id = s.connection_id AND ${PENDING_RUN} AND rs.decision <> 'deferred'
                    AND rs.delete_snapshot >= s.last_delete_version
                    AND COALESCE(r.generation, 1) = c.generation
                  ORDER BY r.o DESC, r.run_id DESC LIMIT 1) AS run_id,
                CASE WHEN s.head_version = 0 AND s.last_delete_version = 0 THEN
                  (SELECT MAX(i.at) FROM import_ledger i
                    WHERE i.connection_id = s.connection_id AND i.stream = s.stream
                      AND i.state <> 'excluded' AND i.rows > 0) END AS imported_at
           FROM stream_state s JOIN connections c ON c.connection_id = s.connection_id
          WHERE c.control_state IN ('absent', 'active') AND c.deleted_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector = c.connector)
            AND (s.complete = 1 OR EXISTS (SELECT 1 FROM records t
              WHERE t.connection_id = s.connection_id AND t.stream = s.stream))) w
       LEFT JOIN local_heads l ON l.connection_id = w.connection_id AND l.stream = w.stream`,
  );
  const statements = rows.flatMap((row) => {
    if (row.run_id === null && row.imported_at === null) return [];
    // The system streams are the server's own; no reader takes them from here.
    if (isReservedSystemConnector(row.connector)) return [];
    const name = bytesToHex(
      sha256(
        utf8ToBytes(
          JSON.stringify([
            "local-head",
            row.connection_id,
            row.stream,
            row.generation,
            row.version,
            row.complete,
            row.run_id,
            row.imported_at,
          ]),
        ),
      ),
    );
    const dataHash = `0x${name}`;
    if (row.held === dataHash) return [];
    return [
      {
        sql: `INSERT OR REPLACE INTO local_heads
          (connection_id, stream, version, generation, data_hash, head_blob, observed_at, complete)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        params: [
          row.connection_id,
          row.stream,
          row.version,
          row.generation,
          dataHash,
          `local-${name}`,
          Math.max(row.run_o ?? 0, row.imported_at ?? 0),
          row.complete,
        ],
      },
    ];
  });
  if (statements.length > 0) await db.batch(statements);
  return statements.length;
}
