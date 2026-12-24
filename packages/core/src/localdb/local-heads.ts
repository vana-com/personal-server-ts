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
//
// This module only reads. `local-head-commit.ts` writes the table, apart from
// here because the readers are also bundled into a program that may not write.

import type { SqlReader } from "./driver.js";
import { rankAfter, seenPair } from "./merge.js";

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

/** Only published successors can expose the device's local working view. */
export const LOCAL_REPLICATION_HEADS = `(SELECT l.* FROM ${EFFECTIVE_LOCAL_HEADS} l
  WHERE EXISTS (SELECT 1 FROM log_cutovers co WHERE co.lifetime=l.connection_id
    AND co.published=1 AND co.erased_at_version IS NULL)
    AND NOT EXISTS (SELECT 1 FROM delete_intents d JOIN connections c ON c.connector=d.connector
      WHERE c.connection_id=l.connection_id))`;

const sameRecord = (a: string, b: string) =>
  `${a}.connection_id=${b}.connection_id AND ${a}.stream=${b}.stream AND ${a}.pk_hash=${b}.pk_hash`;
const localStream = (a: string) =>
  `EXISTS (SELECT 1 FROM ${LOCAL_REPLICATION_HEADS} h WHERE h.connection_id=${a}.connection_id AND h.stream=${a}.stream)`;
const suppressed = (a: string) =>
  `EXISTS (SELECT 1 FROM log_owner_suppression d WHERE ${sameRecord("d", a)})`;
const columns = (a: string) =>
  "connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,body,body_sha256,first_o,seen_o,seen_r,body_bytes,stamp_n"
    .split(",")
    .map((name) => `${a}.${name}`)
    .join(",");
/** A preview observation uses the working merge's SEEN and equal-stamp order. */
const previewWins = (p: string, r: string) =>
  `(CASE WHEN ${p}.body_sha256=${r}.body_sha256 AND ${p}.body=${r}.body
    THEN ${rankAfter(p + ".", r + ".")}
    ELSE (${p}.stamp_o,${p}.stamp_r)>${seenPair(r + ".")}
      OR ((${p}.stamp_o,${p}.stamp_r)=(${r}.stamp_o,${r}.stamp_r)
        AND (${p}.stamp_o,${p}.stamp_r)=${seenPair(r + ".")}
        AND ${rankAfter(p + ".", r + ".")}) END)`;
const deletedBy = (table: string, a: string) =>
  `EXISTS (SELECT 1 FROM ${table} t WHERE ${sameRecord("t", a)}
    AND (t.stamp_o,t.stamp_r,t.rank)>(COALESCE(${a}.seen_o,${a}.stamp_o),COALESCE(${a}.seen_r,${a}.stamp_r),1))`;

/** Read-only mixed view: a stream with no serving local head keeps its accepted fold. */
export const LOCAL_REPLICATION_RECORDS = `(
  SELECT ${columns("a")} FROM log_accepted_records a WHERE NOT ${localStream("a")}
  UNION ALL
  SELECT ${columns("r")} FROM records r WHERE ${localStream("r")}
    AND NOT ${suppressed("r")} AND NOT ${deletedBy("log_preview_tombstones", "r")}
    AND NOT EXISTS (SELECT 1 FROM log_preview_records p WHERE ${sameRecord("p", "r")} AND ${previewWins("p", "r")})
  UNION ALL
  SELECT ${columns("p")} FROM log_preview_records p WHERE ${localStream("p")}
    AND NOT ${suppressed("p")} AND NOT ${deletedBy("log_tombstones", "p")}
    AND NOT ${deletedBy("log_preview_tombstones", "p")}
    AND NOT EXISTS (SELECT 1 FROM records r WHERE ${sameRecord("r", "p")} AND NOT ${previewWins("p", "r")})
)`;

export const LOCAL_REPLICATION_VISIBLE_HEADS = `(
  SELECT a.connection_id,a.stream,a.generation,a.position,a.data_hash,a.primary_key,a.profile_key,a.profile_version,a.complete,a.observed_at
    FROM log_accepted_heads a WHERE NOT ${localStream("a")}
  UNION ALL
  SELECT l.connection_id,l.stream,l.generation,l.version,l.data_hash,s.primary_key,s.profile_key,s.profile_version,l.complete,l.observed_at
    FROM ${LOCAL_REPLICATION_HEADS} l JOIN stream_state s USING (connection_id,stream)
)`;

/** Select local only when the accepted reader's stream(s) have local work. */
export async function acceptedRecordMode(
  db: SqlReader,
  id: string,
  stream?: string,
): Promise<"accepted" | "local"> {
  const rows = await db.query(
    `SELECT 1 FROM ${LOCAL_REPLICATION_HEADS} h WHERE h.connection_id=?${stream === undefined ? "" : " AND h.stream=?"} LIMIT 1`,
    stream === undefined ? [id] : [id, stream],
  );
  return rows.length ? "local" : "accepted";
}
