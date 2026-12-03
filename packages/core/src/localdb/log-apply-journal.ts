import {
  forwardBatchChecks,
  type CheckedBatch,
  type SqlDriver,
  type SqlStatement,
  type SqlValue,
} from "./driver.js";
import { withOrigin } from "./merge.js";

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

export const LOG_APPLY_JOURNAL_SCHEMA = [
  `CREATE TABLE ${marker}(id INTEGER PRIMARY KEY CHECK(id=1), recording INTEGER NOT NULL, change_seq INTEGER NOT NULL, system_seq INTEGER NOT NULL, swapped INTEGER NOT NULL, reset_bootstrap INTEGER NOT NULL)`,
  ...entries.flatMap(([table, keys]) => {
    const columns = keys.join(",");
    const body = table === "bootstrap_deletions" ? "rowid,*" : "*";
    return [
      `CREATE TABLE ${before(table)} AS SELECT ${body} FROM ${table} WHERE 0`,
      `CREATE TABLE ${touched(table)} AS SELECT ${columns} FROM ${table} WHERE 0`,
      `CREATE UNIQUE INDEX ${touched(table)}_pk ON ${touched(table)}(${columns})`,
      ...(["INSERT", "UPDATE", "DELETE"] as const).map((event) => {
        const row = event === "INSERT" ? "NEW" : "OLD";
        const values = keys.map((key) => `${row}.${key}`).join(",");
        const sameKey = keys.map((key) => `${key}=${row}.${key}`).join(" AND ");
        const unseen = `NOT EXISTS (SELECT 1 FROM ${touched(table)} WHERE ${sameKey})`;
        const implicitRowid = keys[0] === "rowid" && event === "INSERT";
        return `CREATE TRIGGER ${marker}_${table}_${event} ${implicitRowid ? "AFTER" : "BEFORE"} ${event} ON ${table}
          WHEN EXISTS (SELECT 1 FROM ${marker} WHERE id=1 AND recording=1 ${table === "records" || table === "blob_refs" ? "AND swapped=0" : ""})
          BEGIN
            ${implicitRowid ? "" : `INSERT INTO ${before(table)} SELECT ${body} FROM ${table} WHERE ${sameKey} AND ${unseen};`}
            INSERT INTO ${touched(table)} SELECT ${values} WHERE ${unseen};
          END`;
      }),
    ];
  }),
  `CREATE TRIGGER ${marker}_clear AFTER DELETE ON ${marker} BEGIN
    ${entries.map(([table]) => `DELETE FROM ${before(table)}; DELETE FROM ${touched(table)};`).join("\n")}
  END`,
];

const clear = { sql: `DELETE FROM ${marker}` };

const swapTables = ["records", "blob_refs"];
const rewindBootstrap: readonly SqlStatement[] = [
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

/** The batch reached SQLite, but Core never confirmed it. Undo before any
 * sync path can read the cursor or use those records to seed a publication. */
async function rollback(
  db: SqlDriver,
  state: { swapped: number; reset_bootstrap: number },
) {
  await db.batch(
    withOrigin("remote", [
      ...entries.flatMap(([table, keys]) => {
        const key = keys.join(",");
        const tuple = keys.length === 1 ? key : `(${key})`;
        const scope =
          state.swapped && swapTables.includes(table)
            ? ""
            : ` WHERE ${tuple} IN (SELECT ${key} FROM ${touched(table)})`;
        return [
          { sql: `DELETE FROM ${table}${scope}` },
          {
            sql: `INSERT INTO ${table}${table === "bootstrap_deletions" ? "(rowid,connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,rank,position,entry_order)" : ""} SELECT * FROM ${before(table)}`,
          },
        ];
      }),
      ...(state.reset_bootstrap ? rewindBootstrap : []),
      {
        sql: `DELETE FROM record_changes WHERE seq>(SELECT change_seq FROM ${marker} WHERE id=1)`,
      },
      {
        sql: `DELETE FROM system_stream_changes WHERE seq>(SELECT system_seq FROM ${marker} WHERE id=1)`,
      },
      clear,
    ]),
  );
}

export async function recoverLogApply(db: SqlDriver): Promise<void> {
  const [state] = await db.query<{ swapped: number; reset_bootstrap: number }>(
    `SELECT swapped,reset_bootstrap FROM ${marker} WHERE id=1`,
  );
  if (state) await rollback(db, state);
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
  const dispatch: CheckedBatch = (statements, check) => {
    const work = tail.then(async () => {
      if (unknownCommit) {
        await recoverLogApply(raw);
        unknownCommit = false;
      }
      check?.();
      if (!check?.afterCommit || !touchesLogState(statements))
        return raw.batch(statements);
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
    });
    tail = work.catch(() => {});
    return work;
  };
  driver.batch = dispatch;
  driver.query = async <R extends Record<string, SqlValue>>(
    ...args: Parameters<SqlDriver["query"]>
  ) => {
    await tail;
    if (unknownCommit) await dispatch([]);
    return raw.query<R>(...args);
  };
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
