import { checkpointClearedTrigger } from "./cursor.js";
import {
  forwardBatchChecks,
  type CheckedBatch,
  type SqlDriver,
  type SqlReader,
  type SqlStatement,
  type SqlValue,
} from "./driver.js";
import { withOrigin } from "./merge.js";
import { runRowsEvidenceTrigger } from "./run-record-evidence.js";

// This journal is local to the materialized log. The declaration cache is
// intentionally independent: an authenticated declaration can survive a
// failed apply, including a restore to an earlier declared head.
const tables = {
  records: ["connection_id", "stream", "pk_hash"],
  log_tombstones: ["connection_id", "stream", "pk_hash"],
  log_state: ["connection_id"],
  stream_state: ["connection_id", "stream"],
  stream_versions: ["connection_id", "stream", "version"],
  stream_partial: ["connection_id", "stream"],
  partial_hidden: ["connection_id", "stream", "pk_hash"],
  blob_refs: ["blob_id", "connection_id", "stream", "pk_hash"],
  connections: ["connection_id"],
  log_keyed_pending: ["connection_id"],
  stream_change_marks: ["connection_id", "stream"],
  bootstrap_load: ["id"],
  bootstrap_segments: ["position"],
  bootstrap_preview: ["connection_id", "stream", "pk_hash"],
  bootstrap_deletions: ["rowid"],
  run_streams: ["run_id", "stream"],
  run_rows: ["run_id", "stream", "pk_hash"],
  blobs: ["blob_id"],
  record_tombstones: ["connection_id", "stream", "pk_hash"],
  connection_participation: ["connection_id"],
  delete_tombstones: ["connector", "ns"],
} as const;

const entries = Object.entries(tables);
const marker = "log_apply_journal";
const before = (table: string) => `log_apply_before_${table}`;
const touched = (table: string) => `log_apply_touched_${table}`;
const seq = (table: string) =>
  `COALESCE((SELECT seq FROM sqlite_sequence WHERE name='${table}'),0)`;

export const LOG_APPLY_JOURNAL_TABLES: ReadonlySet<string> = new Set([
  marker,
  ...entries.flatMap(([table]) => [before(table), touched(table)]),
]);

// Keep the idle check on the same page record triggers read for their origin.
const recordingColumn =
  "ALTER TABLE write_ctx ADD COLUMN log_apply_recording INTEGER NOT NULL DEFAULT 0";
const journalLayout = [
  "DROP TRIGGER IF EXISTS run_rows_evidence",
  runRowsEvidenceTrigger(
    " AND (SELECT log_apply_recording FROM write_ctx WHERE id=1)>=0",
  ),
  "DROP TRIGGER IF EXISTS connections_checkpoint_cleared",
  checkpointClearedTrigger(
    " AND (SELECT log_apply_recording FROM write_ctx WHERE id=1)>=0",
  ),
  `CREATE TRIGGER ${marker}_start AFTER INSERT ON ${marker} BEGIN
    UPDATE write_ctx SET log_apply_recording=CASE WHEN NEW.swapped=1 THEN 2 ELSE 1 END WHERE id=1;
  END`,
  `CREATE TRIGGER ${marker}_end AFTER UPDATE OF recording ON ${marker} WHEN NEW.recording=0 BEGIN
    UPDATE write_ctx SET log_apply_recording=0 WHERE id=1;
  END`,
  ...entries.flatMap(([table, keys]) => {
    const columns = keys.join(",");
    const body = table === "bootstrap_deletions" ? "rowid,*" : "*";
    return [
      `CREATE TABLE ${before(table)} AS SELECT ${body} FROM ${table} WHERE 0`,
      `CREATE UNIQUE INDEX ${before(table)}_pk ON ${before(table)}(${columns})`,
      `CREATE TABLE ${touched(table)}(${columns}, PRIMARY KEY(${columns})) WITHOUT ROWID`,
      ...(["INSERT", "UPDATE", "DELETE"] as const).map((event) => {
        const row = event === "INSERT" ? "NEW" : "OLD";
        const values = keys.map((key) => `${row}.${key}`).join(",");
        const sameKey = keys.map((key) => `${key}=${row}.${key}`).join(" AND ");
        const unseen = `NOT EXISTS (SELECT 1 FROM ${touched(table)} WHERE ${sameKey})`;
        const implicitRowid = keys[0] === "rowid" && event === "INSERT";
        return `CREATE TRIGGER ${marker}_${table}_${event} ${implicitRowid ? "AFTER" : "BEFORE"} ${event} ON ${table}
          WHEN (SELECT log_apply_recording FROM write_ctx WHERE id=1)
            ${table === "records" || table === "blob_refs" ? "=1" : ">0"}
          BEGIN
            ${implicitRowid ? "" : `INSERT INTO ${before(table)} SELECT ${body} FROM ${table} WHERE ${sameKey} AND ${unseen};`}
            INSERT INTO ${touched(table)} SELECT ${values} WHERE ${unseen};
          END`;
      }),
    ];
  }),
  `CREATE TRIGGER ${marker}_clear AFTER DELETE ON ${marker} BEGIN
    UPDATE write_ctx SET log_apply_recording=0 WHERE id=1;
    ${entries.map(([table]) => `DELETE FROM ${before(table)}; DELETE FROM ${touched(table)};`).join("\n")}
  END`,
];

export const LOG_APPLY_JOURNAL_SCHEMA = [
  `CREATE TABLE ${marker}(id INTEGER PRIMARY KEY CHECK(id=1), recording INTEGER NOT NULL, change_seq INTEGER NOT NULL, system_seq INTEGER NOT NULL, swapped INTEGER NOT NULL, reset_bootstrap INTEGER NOT NULL)`,
  recordingColumn,
  ...journalLayout,
];

const clear = { sql: `DELETE FROM ${marker}` };

const swapTables = ["records", "blob_refs"];
/** Throws away an unfinished first load; the next sync starts it again. */
export const rewindBootstrap: readonly SqlStatement[] = [
  {
    sql: "DELETE FROM records WHERE (connection_id,stream,pk_hash) IN (SELECT connection_id,stream,pk_hash FROM bootstrap_preview)",
  },
  {
    sql: "DELETE FROM stream_partial WHERE connection_id=(SELECT connection_id FROM bootstrap_load WHERE id=1)",
  },
  { sql: "DROP TABLE IF EXISTS bootstrap_records" },
  { sql: "DELETE FROM bootstrap_preview" },
  { sql: "DELETE FROM bootstrap_deletions" },
  { sql: "DELETE FROM bootstrap_segments" },
  { sql: "DELETE FROM bootstrap_load" },
];

const quote = (name: string) => `"${name.replaceAll('"', '""')}"`;

async function restoreRows(
  db: SqlDriver,
  swapped: number,
): Promise<SqlStatement[]> {
  const shadows = entries.map(([table]) => before(table));
  const columns = await db.query<{ table_name: string; column_name: string }>(
    `SELECT m.name AS table_name,p.name AS column_name
       FROM sqlite_master m JOIN pragma_table_info(m.name) p
       WHERE m.name IN (${shadows.map(() => "?").join(",")}) ORDER BY p.cid`,
    shadows,
  );
  return entries.flatMap(([table, keys]): SqlStatement[] => {
    // An epoch can outlive a read that started before the provisional write.
    // It is a monotonic counter, so invalidate it below instead of restoring it.
    if (table === "stream_change_marks") return [];
    const shadow = before(table);
    const names = columns
      .filter((c) => c.table_name === shadow)
      .map((c) => c.column_name);
    const fields = names.map(quote).join(",");
    const values = names
      .filter((name) => !keys.some((key) => key === name))
      .map(quote);
    const match = keys.map((key) => `old.${key}=${table}.${key}`).join(" AND ");
    const key = keys.join(",");
    const tuple = keys.length === 1 ? key : `(${key})`;
    // A swap replaces these entire tables and owns all their contents.
    // Otherwise, seek only the keys written by this batch.
    const changedKeys =
      swapped && swapTables.includes(table) ? table : touched(table);
    const matchChanged = keys
      .map((key) => `old.${key}=dirty.${key}`)
      .join(" AND ");
    // Delete only provisional inserts. Updating existing rows in place keeps
    // cascades and delete triggers from discarding state they never changed.
    const restore: SqlStatement[] = [
      {
        sql: `DELETE FROM ${table}
              WHERE ${tuple} IN (SELECT ${key} FROM ${changedKeys} dirty
                WHERE NOT EXISTS (SELECT 1 FROM ${shadow} old WHERE ${matchChanged}))`,
      },
    ];
    if (values.length > 0) {
      const left = values.length === 1 ? values[0] : `(${values.join(",")})`;
      restore.push({
        sql: `UPDATE ${table} SET ${left}=(SELECT ${values.join(",")} FROM ${shadow} old WHERE ${match})
              WHERE ${tuple} IN (SELECT ${key} FROM ${shadow})`,
      });
    }
    restore.push({
      sql: `INSERT INTO ${table} (${fields}) SELECT ${fields} FROM ${shadow} old
            WHERE NOT EXISTS (SELECT 1 FROM ${table} WHERE ${match})`,
    });
    return restore;
  });
}

/** The batch reached SQLite, but Core never confirmed it. Undo before any
 * sync path can read the cursor or use those records to seed a publication. */
async function rollback(
  db: SqlDriver,
  state: { swapped: number; reset_bootstrap: number },
) {
  await db.batch(
    withOrigin("remote", [
      { sql: "UPDATE write_ctx SET log_apply_recording=-1 WHERE id=1" },
      {
        sql: "CREATE TEMP TABLE log_apply_change_floor AS SELECT change_floor FROM db_meta WHERE id=1",
      },
      ...(await restoreRows(db, state.swapped)),
      ...(state.reset_bootstrap ? rewindBootstrap : []),
      {
        sql: `UPDATE stream_change_marks SET epoch=epoch+1,dirty=1
              WHERE (connection_id,stream) IN
                (SELECT connection_id,stream FROM record_changes WHERE seq>(SELECT change_seq FROM ${marker} WHERE id=1))`,
      },
      {
        sql: `DELETE FROM record_changes WHERE seq>(SELECT change_seq FROM ${marker} WHERE id=1)`,
      },
      // Nobody read the provisional events, so removing them cannot expire a
      // previously valid changes cursor.
      {
        sql: "UPDATE db_meta SET change_floor=(SELECT change_floor FROM log_apply_change_floor) WHERE id=1",
      },
      { sql: "DROP TABLE log_apply_change_floor" },
      {
        sql: `DELETE FROM system_stream_changes WHERE seq>(SELECT system_seq FROM ${marker} WHERE id=1)`,
      },
      {
        sql: `UPDATE sqlite_sequence SET seq=CASE name
                WHEN 'record_changes' THEN (SELECT change_seq FROM ${marker} WHERE id=1)
                ELSE (SELECT system_seq FROM ${marker} WHERE id=1) END
              WHERE name IN ('record_changes','system_stream_changes')`,
      },
      clear,
    ]),
  );
}

export async function recoverLogApply(db: SqlDriver): Promise<void> {
  const [state] = await db.query<{
    swapped: number | null;
    reset_bootstrap: number | null;
    recording_column: number;
    key_index: number;
  }>(
    `SELECT m.swapped,m.reset_bootstrap,
      EXISTS(SELECT 1 FROM pragma_table_info('write_ctx') WHERE name='log_apply_recording') AS recording_column,
      EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='${before("records")}_pk') AS key_index
      FROM (SELECT 1 AS id) current LEFT JOIN ${marker} m ON current.id=m.id`,
  );
  if (!state) return;
  if (!state.recording_column || !state.key_index) {
    // A development build at the same schema version may have captured
    // before-images already. Keep them and rebuild the capture triggers.
    await db.batch([
      ...(!state.recording_column ? [{ sql: recordingColumn }] : []),
      ...journalLayout.flatMap((sql) => {
        const name = /^CREATE TRIGGER (\w+)/.exec(sql)?.[1];
        const replaced =
          name === "run_rows_evidence" ||
          name === "connections_checkpoint_cleared";
        return [
          ...(name && !replaced
            ? [{ sql: `DROP TRIGGER IF EXISTS ${name}` }]
            : []),
          {
            sql: sql.replace(
              /^CREATE (TABLE|UNIQUE INDEX) /,
              "CREATE $1 IF NOT EXISTS ",
            ),
          },
        ];
      }),
    ]);
  }
  if (state.swapped !== null && state.reset_bootstrap !== null)
    await rollback(db, {
      swapped: state.swapped,
      reset_bootstrap: state.reset_bootstrap,
    });
}

// A provisional write and its settlement share the storage writer. A query
// that is followed by a local write also waits, so it cannot plan from data
// the writer is about to undo. Registry receipts remain independent.
const orderedDrivers = new WeakSet<SqlDriver>();

export function logApplyWriter(driver: SqlDriver): SqlDriver {
  if (orderedDrivers.has(driver)) return driver;
  const raw = {
    ...driver,
    batch: driver.batch.bind(driver),
    query: driver.query.bind(driver),
  };
  let tail: Promise<unknown> = Promise.resolve();
  let unknownCommit = false;
  let settlement: Promise<unknown> | undefined;
  const reading = new Set<Promise<unknown>>();
  const readAfterSettlement =
    (reader: SqlReader): SqlReader["query"] =>
    async <R extends Record<string, SqlValue>>(
      sql: string,
      params?: readonly SqlValue[],
    ) => {
      for (;;) {
        if (settlement) {
          await settlement;
          continue;
        }
        if (unknownCommit) {
          await dispatch([]);
          continue;
        }
        const read = reader.query<R>(sql, params);
        reading.add(read);
        try {
          return await read;
        } finally {
          reading.delete(read);
        }
      }
    };
  const dispatch: CheckedBatch = (statements, check) => {
    const work = tail
      .then(async () => {
        if (unknownCommit) {
          await recoverLogApply(raw);
          unknownCommit = false;
        }
        if (!check?.afterCommit || !touchesLogState(statements)) {
          check?.();
          return raw.batch(statements);
        }
        settlement = work.catch(() => {});
        if (reading.size) await Promise.allSettled(reading);
        check();
        unknownCommit = true;
        const swapped = Number(
          statements.some(({ sql }) => sql === "DROP TABLE records"),
        );
        const resetBootstrap = Number(
          swapped ||
            statements.some(
              ({ sql }) =>
                sql === "DROP TABLE IF EXISTS bootstrap_records" ||
                sql === "DROP TABLE bootstrap_records",
            ),
        );
        // A schema swap doesn't fire row triggers on the replaced preview. It
        // runs only for the first-source load with no previously owned rows.
        const preview = swapped
          ? swapTables.map((table) => ({
              sql: `INSERT INTO ${before(table)} SELECT * FROM ${table}`,
            }))
          : [];
        const applied = await raw.batch([
          {
            sql: `INSERT INTO ${marker} VALUES (1,1,${seq("record_changes")},${seq("system_stream_changes")},?,?)`,
            params: [swapped, resetBootstrap],
          },
          ...preview,
          ...statements,
          { sql: `UPDATE ${marker} SET recording=0 WHERE id=1` },
        ]);
        try {
          check.afterCommit();
        } catch (error) {
          await rollback(raw, { swapped, reset_bootstrap: resetBootstrap });
          unknownCommit = false;
          throw error;
        }
        await raw.batch([clear]);
        unknownCommit = false;
        return { changes: applied.changes.slice(1 + preview.length, -1) };
      })
      .finally(() => {
        settlement = undefined;
      });
    tail = work.catch(() => {});
    return work;
  };
  driver.batch = dispatch;
  const query = readAfterSettlement(raw);
  driver.query = async <R extends Record<string, SqlValue>>(
    ...args: Parameters<SqlDriver["query"]>
  ) => {
    await tail;
    return query<R>(...args);
  };
  if (raw.reads)
    Object.assign(driver, { reads: { query: readAfterSettlement(raw.reads) } });
  orderedDrivers.add(driver);
  return forwardBatchChecks(driver, async (statements, check) => {
    if (driver.batch === dispatch) return dispatch(statements, check);
    check?.();
    return driver.batch(statements);
  });
}

function touchesLogState(statements: readonly SqlStatement[]): boolean {
  return statements.some(({ sql }) => {
    const target =
      /^\s*(?:INSERT(?: OR [A-Z]+)? INTO|UPDATE|DELETE FROM)\s+(\w+)/i.exec(
        sql,
      )?.[1];
    return target !== undefined && Object.hasOwn(tables, target.toLowerCase());
  });
}
