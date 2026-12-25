import type { SqlStatement, SqlValue } from "./driver.js";

/** Why a batch writes. The triggers copy it into `record_changes.origin`. */
export type WriteOrigin = "local" | "import" | "remote" | "refresh" | "purge";

/** Every write batch begins with the origin, which the triggers read. */
export function withOrigin(
  origin: WriteOrigin,
  statements: readonly SqlStatement[],
): SqlStatement[] {
  return [
    { sql: "UPDATE write_ctx SET origin = ? WHERE id = 1", params: [origin] },
    ...statements,
  ];
}

/**
 * A record has two stamps. `stamp_o`/`stamp_r` travel in the published bytes
 * and change only when the body changes (git and restic do the same: equal
 * content, equal identity, nothing new written). The SEEN stamp is the newest
 * run that observed the body, local only; it orders conflicts and decides what
 * a full refresh keeps. `seen_o`/`seen_r` are NULL, or older than the stamp,
 * until a run sees an unchanged body, so always read them through these.
 * The pair is NULL, or at least the stamp: whatever moves the stamp keeps or
 * clears it. That makes the effective stamp a plain COALESCE, which the index
 * `records_by_observation` holds, so "rows last seen before run R" is a seek.
 */
export function seenStamp(alias = ""): { o: string; r: string } {
  const c = (name: string) => `${alias}${name}`;
  return {
    o: `COALESCE(${c("seen_o")}, ${c("stamp_o")})`,
    r: `COALESCE(${c("seen_r")}, ${c("stamp_r")})`,
  };
}

/** The SEEN stamp as a row value, for comparisons: `${seenPair("r.")} < (?, ?)`. */
export function seenPair(alias = ""): string {
  const seen = seenStamp(alias);
  return `(${seen.o}, ${seen.r})`;
}

const SEEN = seenStamp();
export const SEEN_PAIR = seenPair();
/**
 * "Last observed before run (o, r)", written so the index seeks. SQLite
 * ranges an index on a lone leading term, not on a row value, so the first term
 * is the seek and the row value is the exact test.
 */
function seenBeforeSql(seekO: string, o: string, r: string): string {
  return `${SEEN.o} <= ${seekO} AND ${SEEN_PAIR} < (${o}, ${r})`;
}

/**
 * `records.seen_account`: the source account whose run last listed the row, as
 * a keyed hash (`source-account.ts`). NULL is unknown: a row that came from the
 * log, from an import, from a run that did not say which account it read, or
 * from before the column. `SHARED_ACCOUNT` is a row that two accounts listed.
 * Local only: it never travels in the log.
 */
export const SHARED_ACCOUNT = "*";
/** A `Replacement.account` that no hash equals: the rows of every account. */
export const EVERY_ACCOUNT = "every";
/**
 * A `Replacement.account` that matches no row: a whole read that did not say
 * which account it read. It is still published as whole, and drops nothing.
 */
export const NO_ACCOUNT = "none";

/**
 * What a full read replaces. A row is dropped for being absent from it only if
 * the row was last seen before the run (o, r) AND the run read the account the
 * row was last seen in: absence from one account says nothing of another's
 * records. A changed primary key replaces `EVERY_ACCOUNT`, since one list
 * cannot hold rows under two keys.
 */
export interface Replacement {
  readonly o: number;
  readonly r: string;
  readonly account: string;
}

/**
 * The one test of "this replacement drops this row". Every place that decides,
 * names, remembers or deletes the dropped rows uses it, so what this device
 * deletes is what it names to the others. An unknown or shared row never
 * matches an account. Bind `droppedByParams`.
 */
export function droppedBySql(
  seekO: string,
  o: string,
  r: string,
  account: string,
): string {
  return `${seenBeforeSql(seekO, o, r)} AND ${account} IN (seen_account, '${EVERY_ACCOUNT}')`;
}
export const DROPPED_BY = droppedBySql("?", "?", "?", "?");
export const droppedByParams = ({
  o,
  r,
  account,
}: Replacement): [number, number, string, string] => [o, o, r, account];
/** `SEEN.o` as a column name for reads that show when a record was last collected. */
export const SEEN_O = SEEN.o;

const SAME_BODY =
  "i.body_sha256 = records.body_sha256 AND i.body = records.body";

/**
 * The order of two observations of one key, as one row value:
 * (stamp, batch ordinal, body hash). It is the SQL form of `upsertAfter` in
 * stream-sync's log fold, and every place that compares two bodies of a key at
 * equal stamps uses this (`mergeIncoming` here, `replaceOwnRunRows` in
 * admit.ts), so a stored row and a fold of the log cannot disagree on a
 * winner. `equal-stamp-order.test.ts` runs both on the same operations. Equal
 * bodies have equal hashes, so for them it is an order on (stamp, ordinal).
 */
export const rankAfter = (a: string, b: string) =>
  `(${a}stamp_o, ${a}stamp_r, ${a}stamp_n, ${a}body_sha256) > (${b}stamp_o, ${b}stamp_r, ${b}stamp_n, ${b}body_sha256)`;

/**
 * TEMP tables for multi-batch operations. Every row carries the id of its
 * operation (`op`); an operation reads and clears only its own rows. A crash
 * or close drops them, and the operation re-runs from its durable inputs.
 */
export const TEMP_TABLES: readonly string[] = [
  `CREATE TEMP TABLE IF NOT EXISTS incoming (op TEXT NOT NULL, stream TEXT NOT NULL, pk_hash TEXT NOT NULL,
    record_key TEXT NOT NULL, stamp_o INTEGER NOT NULL, stamp_r TEXT NOT NULL, body TEXT NOT NULL, body_sha256 TEXT NOT NULL, first_o INTEGER,
    stamp_n INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (op, stream, pk_hash)) WITHOUT ROWID`,
  `CREATE TEMP TABLE IF NOT EXISTS apply_keys (op TEXT NOT NULL, pk_hash TEXT NOT NULL,
    PRIMARY KEY (op, pk_hash)) WITHOUT ROWID`,
  `CREATE TEMP TABLE IF NOT EXISTS keep_ranges (op TEXT NOT NULL, lo TEXT NOT NULL, hi TEXT NOT NULL)`,
];

const FIELDS = [
  "record_key",
  "stamp_o",
  "stamp_r",
  "stamp_n",
  "body",
  "body_sha256",
];

/** `records.body_bytes` is written with `body`, from the staged body. */
const STORED_BYTES = "LENGTH(CAST(i.body AS BLOB))";

/**
 * The only way rows enter `records`: rows staged in `incoming` under `op`.
 *
 * Equal bodies are one fact. A run (origin `local`) that sees the body a row
 * already holds moves only the row's SEEN stamp: the stamp in the published
 * bytes stays, no change is logged, and the next publish has nothing to send.
 * Any other origin that brings an equal body under a greater (stamp, batch
 * ordinal) adopts it, as before, so every device ends on the same bytes and a
 * higher ordinal of a body this device holds is not lost.
 *
 * A different body wins when its stamp (o, then r) is strictly newer than the
 * row's SEEN stamp: the newest observation wins, whether or not this device
 * had pulled the other write first. An older one changes nothing. At the same
 * stamp, with nothing newer seen, the order is `rankAfter`: the later intake
 * batch of the run (`stamp_n`), then the greater body hash (not for origin
 * `import`: an older copy of the data never replaces what the database already
 * holds). A run can emit a key again with a changed body, and the log may
 * already carry the earlier body. The stream-sync `upsertAfter` is the same
 * order for a fold, so a reader that folds and one that applies in order agree.
 * Independently, first_o is the minimum checkpoint with NULL as the bottom;
 * imported rows have an unknown checkpoint. With `firstSeenOfWinner` (the log's
 * apply) first_o is not a minimum: it is the first-seen the winning
 * observation carries, replaced when a newer observation wins and left alone
 * otherwise, NULL included. See `foldLog`: a snapshot keeps the winner, so
 * this is the one rule a snapshot reader and a segment-by-segment reader share.
 *
 * With `promoteSeen` (apply only, origin `remote`): a different body that is
 * newer than the row's stamp but not than its SEEN stamp loses to the local
 * observation, and the registry holds the loser. The observation then takes
 * the stamp it was seen at and is logged as a local change, so the next
 * publish tells the registry. Without it the other device's write would win by
 * accident of pull timing.
 *
 * Clears the operation's `incoming` rows.
 */
export function mergeIncoming(
  op: string,
  connectionId: string,
  options: {
    readonly promoteSeen?: boolean;
    readonly firstSeenOfWinner?: boolean;
  } = {},
): SqlStatement[] {
  const pick = (f: string) =>
    `(SELECT i.${f} FROM incoming i WHERE i.op = ? AND i.stream = records.stream AND i.pk_hash = records.pk_hash)`;
  const incomingKeys = `(connection_id, stream, pk_hash) IN
   (SELECT ?, stream, pk_hash FROM incoming WHERE op = ?)`;
  const statements: SqlStatement[] = [
    {
      // Until publication acknowledges an explicit delete, an older downloaded
      // row must not recreate it. Newer writes still win by the normal stamp.
      sql: `DELETE FROM temp.incoming WHERE op=? AND EXISTS (
        SELECT 1 FROM record_changes ch WHERE ch.connection_id=?
          AND ch.stream=incoming.stream AND ch.pk_hash=incoming.pk_hash
          AND ch.explicit_delete=1
          AND ch.seq>COALESCE((SELECT publish_watermark FROM stream_state
            WHERE connection_id=? AND stream=incoming.stream),0)
          AND (ch.stamp_o>incoming.stamp_o OR
            (ch.stamp_o=incoming.stamp_o AND ch.stamp_r>=incoming.stamp_r)))`,
      params: [op, connectionId, connectionId],
    },
    ...(options.firstSeenOfWinner
      ? []
      : [
          {
            // This statement must not assign a column watched by records_au.
            sql: `UPDATE records SET first_o = CASE
   WHEN (SELECT origin FROM write_ctx WHERE id = 1) = 'import'
     OR first_o IS NULL OR ${pick("first_o")} IS NULL THEN NULL
   WHEN ${pick("first_o")} < first_o THEN ${pick("first_o")}
   ELSE first_o END
 WHERE (connection_id, stream, pk_hash) IN
   (SELECT ?, stream, pk_hash FROM incoming WHERE op = ?)`,
            params: [op, op, op, connectionId, op],
          },
        ]),
    {
      // A run saw a body the row already holds. Neither assigned column is
      // watched by records_au, so nothing is logged.
      sql: `UPDATE records SET seen_o = ${pick("stamp_o")}, seen_r = ${pick("stamp_r")}
 WHERE ${incomingKeys}
   AND (SELECT origin FROM write_ctx WHERE id = 1) = 'local'
   AND EXISTS (SELECT 1 FROM incoming i WHERE i.op = ? AND i.stream = records.stream AND i.pk_hash = records.pk_hash
               AND ${SAME_BODY}
               AND (i.stamp_o, i.stamp_r) > ${seenPair("records.")})`,
      params: [op, op, connectionId, op, op],
    },
    {
      // A seen stamp newer than the incoming one survives; an older one is
      // the incoming row's own observation. A write from elsewhere does not say
      // which account it read, so the row's account is unknown after it. A
      // run's own write leaves the mark to `markSeenAccount`, which needs the
      // account that saw the row before.
      sql: `UPDATE records SET ${[...FIELDS, ...(options.firstSeenOfWinner ? ["first_o"] : [])].map((f) => `${f} = ${pick(f)}`).join(", ")},
   body_bytes = (SELECT ${STORED_BYTES} FROM incoming i WHERE i.op = ? AND i.stream = records.stream AND i.pk_hash = records.pk_hash),
   seen_account = CASE WHEN seen_account = '${SHARED_ACCOUNT}'
     OR (SELECT origin FROM write_ctx WHERE id = 1) = 'local' THEN seen_account END,
   seen_o = CASE WHEN (seen_o, seen_r) > (${pick("stamp_o")}, ${pick("stamp_r")}) THEN seen_o END,
   seen_r = CASE WHEN (seen_o, seen_r) > (${pick("stamp_o")}, ${pick("stamp_r")}) THEN seen_r END
 WHERE ${incomingKeys}
   AND EXISTS (SELECT 1 FROM incoming i WHERE i.op = ? AND i.stream = records.stream AND i.pk_hash = records.pk_hash
               AND CASE WHEN ${SAME_BODY}
                        THEN (SELECT origin FROM write_ctx WHERE id = 1) <> 'local'
                             AND ${rankAfter("i.", "records.")}
                        ELSE (i.stamp_o, i.stamp_r) > ${seenPair("records.")}
                          OR ((SELECT origin FROM write_ctx WHERE id = 1) <> 'import'
                              AND (i.stamp_o, i.stamp_r) = (records.stamp_o, records.stamp_r)
                              AND (i.stamp_o, i.stamp_r) = ${seenPair("records.")}
                              AND ${rankAfter("i.", "records.")}) END)`,
      params: [
        ...FIELDS.map(() => op),
        ...(options.firstSeenOfWinner ? [op] : []),
        op,
        op,
        op,
        op,
        op,
        connectionId,
        op,
        op,
      ],
    },
  ];
  if (options.promoteSeen) {
    statements.push(
      // The logging trigger reads the origin: log the promotion as a local
      // change, which publish sends, then go back to the apply's origin.
      {
        sql: "UPDATE write_ctx SET origin = 'local' WHERE id = 1 AND origin = 'remote'",
        params: [],
      },
      {
        sql: `UPDATE records SET stamp_o = ${SEEN.o}, stamp_r = ${SEEN.r}, stamp_n = 0
 WHERE ${incomingKeys}
   AND (seen_o, seen_r) > (stamp_o, stamp_r)
   AND EXISTS (SELECT 1 FROM incoming i WHERE i.op = ? AND i.stream = records.stream AND i.pk_hash = records.pk_hash
               AND NOT (${SAME_BODY})
               AND (i.stamp_o, i.stamp_r) > (records.stamp_o, records.stamp_r))`,
        params: [connectionId, op, op],
      },
      {
        sql: "UPDATE write_ctx SET origin = 'remote' WHERE id = 1 AND origin = 'local'",
        params: [],
      },
    );
  }
  statements.push(
    {
      sql: `INSERT INTO records (connection_id, stream, pk_hash, ${FIELDS.join(", ")}, body_bytes, first_o)
SELECT ?, i.stream, i.pk_hash, ${FIELDS.map((f) => `i.${f}`).join(", ")}, ${STORED_BYTES},
       CASE WHEN (SELECT origin FROM write_ctx WHERE id = 1) = 'import' THEN NULL ELSE i.first_o END
 FROM incoming i
 WHERE i.op = ? AND NOT EXISTS (SELECT 1 FROM records r WHERE r.connection_id = ? AND r.stream = i.stream AND r.pk_hash = i.pk_hash)`,
      params: [connectionId, op, connectionId],
    },
    { sql: "DELETE FROM incoming WHERE op = ?", params: [op] },
  );
  return statements;
}

/**
 * Apply's one delete per stream (origin `remote`): drops rows the applied head
 * does not hold, except rows in an unchanged part (`keep_ranges`) and rows a
 * local write changed after the publish watermark. Clears the operation's TEMP rows.
 *
 * A head that omits a row says the source did not list it when the run that
 * dropped it observed (`droppedAt`, the head's `omissionCutoff`: not the
 * head's `observedAt`, which a later partial run in the same head can move
 * past a sighting that is newer than the omission). A run on this device that
 * saw the row's body later than `droppedAt`, and only moved `seen`, logged no
 * change. Before the delete, that
 * sighting becomes the row's published stamp, as a local change, so the delete
 * spares it and publish sends the row back.
 */
export function applyDelete(
  op: string,
  connectionId: string,
  stream: string,
  droppedAt: number = Number.MAX_SAFE_INTEGER,
): SqlStatement[] {
  const keys: SqlValue[] = [connectionId, stream];
  // The omitted keys come from a read of the stream's keys alone, which an
  // index holds (`records_size`, in key order). A test of the row itself would
  // read every row of the stream, and a row's `seen_o` and the columns after
  // `body` sit behind the body's overflow pages: on a host whose every page
  // read is a call (the Web's OPFS), a stream with no omitted row would still
  // cost a read of its whole body. The statements then reach only the rows
  // this finds, by key.
  const omitted = `connection_id = ? AND stream = ?
   AND pk_hash IN (SELECT pk_hash FROM records WHERE connection_id = ? AND stream = ?
     AND pk_hash NOT IN (SELECT pk_hash FROM temp.apply_keys WHERE op = ?)
     AND NOT EXISTS (SELECT 1 FROM temp.keep_ranges k WHERE k.op = ? AND records.pk_hash >= k.lo AND records.pk_hash < k.hi))`;
  const omittedParams: SqlValue[] = [...keys, ...keys, op, op];
  return [
    {
      sql: "UPDATE write_ctx SET origin = 'local' WHERE id = 1 AND origin = 'remote'",
      params: [],
    },
    {
      sql: `UPDATE records SET stamp_o = seen_o, stamp_r = seen_r, stamp_n = 0
 WHERE ${omitted}
   AND seen_o > ?`,
      params: [...omittedParams, droppedAt],
    },
    {
      sql: "UPDATE write_ctx SET origin = 'remote' WHERE id = 1 AND origin = 'local'",
      params: [],
    },
    {
      sql: `DELETE FROM records
 WHERE ${omitted}
   AND NOT EXISTS (SELECT 1 FROM record_changes ch
                    WHERE ch.connection_id = records.connection_id AND ch.stream = records.stream
                      AND ch.pk_hash = records.pk_hash AND ch.origin IN ('local','import','refresh')
                      AND ch.seq > (SELECT publish_watermark FROM stream_state WHERE connection_id = ? AND stream = ?))`,
      params: [...omittedParams, ...keys],
    },
    { sql: "DELETE FROM temp.apply_keys WHERE op = ?", params: [op] },
    { sql: "DELETE FROM temp.keep_ranges WHERE op = ?", params: [op] },
  ];
}

/**
 * Marks the rows a run listed with the account it read (`null`: it did not
 * say). `listed` selects their `(stream, pk_hash)`. A row another known account
 * was seen in becomes shared, and stays so: absence from either account no
 * longer drops it. Only held rows are marked, so run end, which marks every row
 * the run listed, does it after the merge. A run whose rows do not stay leaves
 * no mark (`dropRunRows` takes back one it left).
 */
export function markSeenAccount(
  connectionId: string,
  account: string | null,
  listed: SqlStatement,
): SqlStatement {
  return {
    sql: `UPDATE records SET seen_account =
   CASE WHEN ? IS NULL OR seen_account IS NULL THEN ? ELSE '${SHARED_ACCOUNT}' END
 WHERE (connection_id, stream, pk_hash) IN (SELECT ?, stream, pk_hash FROM (${listed.sql}))
   AND seen_account IS NOT ? AND seen_account IS NOT '${SHARED_ACCOUNT}'`,
    params: [account, account, connectionId, ...(listed.params ?? []), account],
  };
}

/**
 * After a full-refresh replace passed the registry CAS (origin `refresh`):
 * drops the rows the replacement does not hold (`DROPPED_BY`).
 */
export function replaceDelete(
  connectionId: string,
  stream: string,
  replacement: Replacement,
  keys?: KeyRange,
): SqlStatement {
  return {
    sql: `DELETE FROM records WHERE connection_id = ? AND stream = ?
   AND ${DROPPED_BY}${keys ? " AND pk_hash >= ? AND pk_hash <= ?" : ""}`,
    params: [
      connectionId,
      stream,
      ...droppedByParams(replacement),
      ...(keys ? [keys.from, keys.to] : []),
    ],
  };
}

/** The keys from `from` to `to`, both included, by `pk_hash`. */
export type KeyRange = { readonly from: string; readonly to: string };

/** Explicit PDPP deletes commit with their run, including a tombstone for a missing key. */
export function deleteRunRecords(
  connectionId: string,
  stream: string,
  runId: string,
  observedAt: number,
  afterSeq: number,
): SqlStatement[] {
  return [
    {
      sql: `INSERT INTO record_changes(connection_id,stream,pk_hash,record_key,op,stamp_o,stamp_r,origin,explicit_delete,pk_values)
        SELECT ?,r.stream,r.pk_hash,r.record_key,'remove',?,?,'local',1,r.pk_values FROM run_rows r
        WHERE r.run_id=? AND r.stream=? AND r.op='delete'
          AND NOT EXISTS (SELECT 1 FROM records x WHERE x.connection_id=? AND x.stream=r.stream AND x.pk_hash=r.pk_hash)`,
      params: [connectionId, observedAt, runId, runId, stream, connectionId],
    },
    {
      sql: `DELETE FROM records WHERE connection_id=? AND stream=?
        AND pk_hash IN (SELECT pk_hash FROM run_rows WHERE run_id=? AND stream=? AND op='delete')
        AND ${SEEN_PAIR} <= (?, ?)`,
      params: [connectionId, stream, runId, stream, observedAt, runId],
    },
    {
      // The DELETE trigger logs the prior row stamp. Publish/apply need the
      // deletion's stamp; readers see only this transaction's final event.
      // The deleted row's typed key comes from the run row that deleted it:
      // run end purges the run rows, and the change keeps only a string.
      sql: `UPDATE record_changes SET stamp_o=?,stamp_r=?,explicit_delete=1,
          pk_values=COALESCE((SELECT x.pk_values FROM run_rows x
            WHERE x.run_id=? AND x.stream=record_changes.stream
              AND x.pk_hash=record_changes.pk_hash AND x.op='delete'), pk_values)
        WHERE connection_id=? AND stream=? AND seq>? AND op='remove'`,
      params: [observedAt, runId, runId, connectionId, stream, afterSeq],
    },
  ];
}

/**
 * A run that was refused or discarded is un-written: delete the rows it
 * changed (they carry its stamp), and forget that it observed the rest. The
 * rows it only observed were there before it, so they stay. Whose they are is
 * unknown then: the run may have marked them, and it no longer counts.
 *
 * A row it changed that a later run saw again is that run's observation too.
 * The later run moved only the SEEN stamp, since the body was already there, so
 * the row takes that stamp as a local change, which the next publish sends. If
 * the later run is refused in its turn, its own un-write finds the row.
 *
 * Its explicit deletes no longer count: they would keep the log's row for the
 * key away (`mergeIncoming`) though nothing sends them. A delete of another run
 * carries that run's stamp and stays.
 *
 * Runs in a batch of origin `purge`.
 */
export function dropRunRows(
  connectionId: string,
  stream: string,
  o: number,
  runId: string,
): SqlStatement[] {
  return [
    ...forgetRun(connectionId, stream, o, runId),
    {
      sql: `DELETE FROM records WHERE connection_id = ? AND stream = ?
   AND stamp_o = ? AND stamp_r = ?`,
      params: [connectionId, stream, o, runId],
    },
  ];
}

function forgetRun(
  connectionId: string,
  stream: string,
  o: number,
  runId: string,
): SqlStatement[] {
  const run = [connectionId, stream, o, runId];
  return [
    { sql: "UPDATE write_ctx SET origin = 'local' WHERE id = 1", params: [] },
    {
      sql: `UPDATE records SET stamp_o = seen_o, stamp_r = seen_r, stamp_n = 0, seen_o = NULL, seen_r = NULL
 WHERE connection_id = ? AND stream = ? AND stamp_o = ? AND stamp_r = ?
   AND (seen_o, seen_r) > (stamp_o, stamp_r)`,
      params: run,
    },
    { sql: "UPDATE write_ctx SET origin = 'purge' WHERE id = 1", params: [] },
    {
      sql: `UPDATE records SET seen_o = NULL, seen_r = NULL,
   seen_account = CASE WHEN seen_account = '${SHARED_ACCOUNT}' THEN seen_account END
 WHERE connection_id = ? AND stream = ? AND seen_o = ? AND seen_r = ?`,
      params: run,
    },
    {
      // Without its typed key too, which would read as a seeded omission.
      sql: `UPDATE record_changes SET explicit_delete = 0, pk_values = NULL
 WHERE connection_id = ? AND stream = ? AND stamp_o = ? AND stamp_r = ? AND explicit_delete = 1`,
      params: run,
    },
    {
      sql: `DELETE FROM record_tombstones
 WHERE connection_id = ? AND stream = ? AND stamp_o = ? AND stamp_r = ?`,
      params: run,
    },
  ];
}

/**
 * The stamp of a row a refused run left behind, until the log's own rows are
 * back (`refused-run.ts`). It is below every stamp a run or the log can carry,
 * so whatever the log says about the key wins over the row.
 */
const WITHDRAWN_O = -1;
/** As `WITHDRAWN_O`, for a row the log could not be asked about for good. */
const UNSETTLED_O = -2;

/**
 * As `dropRunRows`, for a run whose rows may have taken the place of rows the
 * log holds: the rows stay readable, at a stamp every other row wins over,
 * until the log is read again (`settleWithdrawnRows`).
 *
 * The row also gives up its body hash. A run that sees the same body would
 * otherwise only move the row's SEEN stamp, and the row, which the log does not
 * hold, would never be sent. Without the hash the run's row is a different one
 * and replaces it as the run's own change. That needs no knowledge of
 * withdrawn rows, so it also holds on an older build over this database.
 */
export function withdrawRunRows(
  connectionId: string,
  stream: string,
  o: number,
  runId: string,
): SqlStatement[] {
  return [
    ...forgetRun(connectionId, stream, o, runId),
    {
      sql: `UPDATE records SET stamp_o = ?, stamp_n = 0, body_sha256 = '', seen_o = NULL, seen_r = NULL,
   seen_account = CASE WHEN seen_account = '${SHARED_ACCOUNT}' THEN seen_account END
 WHERE connection_id = ? AND stream = ? AND stamp_o = ? AND stamp_r = ?`,
      params: [WITHDRAWN_O, connectionId, stream, o, runId],
    },
    {
      // Another run's delete of the key still waits to be sent: without the
      // refused run the row is gone, and the log's is not let in either.
      sql: `DELETE FROM records WHERE connection_id = ? AND stream = ? AND stamp_o = ?
   AND EXISTS (SELECT 1 FROM record_changes ch WHERE ch.connection_id = records.connection_id
     AND ch.stream = records.stream AND ch.pk_hash = records.pk_hash AND ch.explicit_delete = 1
     AND ch.seq > (SELECT publish_watermark FROM stream_state WHERE connection_id = ? AND stream = ?))`,
      params: [connectionId, stream, WITHDRAWN_O, connectionId, stream],
    },
  ];
}

/**
 * The log has been read again. A row still withdrawn after a `complete` read is
 * one the log does not have, and goes. After an incomplete one nobody can say,
 * so it stays readable, and any later row for its key replaces it.
 */
export function settleWithdrawnRows(
  connectionId: string,
  complete: boolean,
): SqlStatement {
  return complete
    ? {
        sql: "DELETE FROM records WHERE connection_id = ? AND stamp_o = ?",
        params: [connectionId, WITHDRAWN_O],
      }
    : {
        sql: "UPDATE records SET stamp_o = ? WHERE connection_id = ? AND stamp_o = ?",
        params: [UNSETTLED_O, connectionId, WITHDRAWN_O],
      };
}

export const HAS_WITHDRAWN_ROWS = `EXISTS (SELECT 1 FROM records
  WHERE connection_id = ? AND stamp_o = ${WITHDRAWN_O})`;
