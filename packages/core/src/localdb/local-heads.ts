// Heads this device commits for itself, with no log and no registry.
//
// A reader serves a stream only through a head, and the publisher is what
// writes heads. With cloud sync off nothing publishes, so a finished run's
// rows would stay unreadable for good. `local_heads` holds, per stream, the
// head the next publish would install, and the readers lay it over the
// published state.
//
// The one rule that makes turning sync on later safe: **the publisher, the
// apply and the intake never read this table.** `stream_state`,
// `stream_versions`, `log_state` and `run_streams.publication_state` stay as a
// run's end left them: unpublished. So sync on finds the same pending work an
// offline device has, and publishes it by the same path. Do not write a local
// head into those tables: a head there reads as "the log described this
// stream", and the publish would then skip its first meta, refuse its
// replaces and plan against a basis no registry holds.
//
// Nothing deletes a local head when a real one lands. It is written with the
// version the next real head takes, and it stops counting the moment a real
// version reaches that number (`EFFECTIVE`). The reader therefore moves from
// one to the other in the publish's own commit, and an apply that rolls back
// shows the local one again.

import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";
import { isReservedSystemConnector } from "../policy/reserved-scopes.js";
import type { SqlDriver, SqlReader } from "./driver.js";
import { PENDING_RUN } from "./publication-work.js";

/**
 * Whether local head `l` serves: its connection is of the generation it was
 * made for and not deleted, it is above the deletion floor, no real version
 * has reached its number, and no load of the log is part way through the
 * stream's rows.
 */
const EFFECTIVE = `EXISTS (SELECT 1 FROM connections lc JOIN stream_state ls ON ls.connection_id = lc.connection_id
      WHERE lc.connection_id = l.connection_id AND ls.stream = l.stream
        AND lc.generation = l.generation AND lc.control_state IN ('absent', 'active')
        AND lc.deleted_at IS NULL AND l.version > ls.last_delete_version)
  AND NOT EXISTS (SELECT 1 FROM stream_versions lv
      WHERE lv.connection_id = l.connection_id AND lv.stream = l.stream
        AND lv.generation = l.generation AND lv.version >= l.version)
  AND NOT EXISTS (SELECT 1 FROM stream_partial lp
      WHERE lp.connection_id = l.connection_id AND lp.stream = l.stream)
  AND NOT EXISTS (SELECT 1 FROM log_keyed_pending lk WHERE lk.connection_id = l.connection_id)`;

/** The local heads that serve now, as a table expression. */
export const EFFECTIVE_LOCAL_HEADS = `(SELECT l.* FROM local_heads l WHERE ${EFFECTIVE})`;

/** Whether the connection aliased `connection` has a local head that serves. */
export const hasLocalHead = (connection: string): string =>
  `EXISTS (SELECT 1 FROM local_heads l WHERE l.connection_id = ${connection}.connection_id AND ${EFFECTIVE})`;

/**
 * `stream_state` as a reader sees it: the head columns are the local head's
 * where one serves. For readers only.
 */
export const READABLE_STREAM_STATE = `(SELECT s.connection_id, s.stream, s.primary_key, s.last_delete_version,
    COALESCE(l.complete, s.complete) AS complete,
    COALESCE(l.version, s.head_version) AS head_version,
    COALESCE(l.generation, s.head_generation) AS head_generation,
    COALESCE(l.data_hash, s.head_data_hash) AS head_data_hash,
    COALESCE(l.head_blob, s.head_blob) AS head_blob
  FROM stream_state s LEFT JOIN local_heads l
    ON l.connection_id = s.connection_id AND l.stream = s.stream AND ${EFFECTIVE})`;

export type LocalHead = {
  readonly connection_id: string;
  readonly stream: string;
  readonly version: number;
  readonly generation: number;
  readonly data_hash: string;
  readonly head_blob: string;
  readonly observed_at: number;
  readonly complete: number;
};

/** The local heads that serve now, of one connection or of all. */
export function readLocalHeads(
  db: SqlReader,
  connectionId?: string,
): Promise<LocalHead[]> {
  return db.query<LocalHead>(
    `SELECT l.* FROM local_heads l WHERE ${connectionId === undefined ? "" : "l.connection_id = ? AND "}${EFFECTIVE}`,
    connectionId === undefined ? [] : [connectionId],
  );
}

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
