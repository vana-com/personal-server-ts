/**
 * The SQL-level port of the local database. Every host (Node, Web, phone)
 * supplies one `SqlDriver`; the schema, merge rules and migrations are shared
 * code on top of it.
 *
 * Rules every driver follows:
 * - One process holds one database at a time.
 * - `batch` runs all statements in one IMMEDIATE transaction: all or nothing.
 *   A failing statement rolls back the whole batch and rejects.
 * - `query` reads only. It sees committed batches.
 * - A driver that exports `reads` keeps the one-writer rule: every write and
 *   every read that is followed by a write goes through the driver itself.
 * - Parameters are positional (`?`). Statements may not use ATTACH, DETACH or
 *   `load_extension`.
 * - Shared SQL keeps to SQLite 3.22 (no UPSERT, RETURNING, JSON1 or window
 *   functions).
 */
export type SqlValue = string | number | bigint | null | Uint8Array;

export interface SqlStatement {
  readonly sql: string;
  readonly params?: readonly SqlValue[];
}

/**
 * The read half of a driver: `query` only, so code that takes it cannot write.
 * Every `SqlDriver` is one.
 */
export type SqlReader = Pick<SqlDriver, "query">;

export interface LogPublicationTiming {
  readonly totalMs: number;
  /** The phase offsets and durations can overlap. */
  readonly phases: readonly {
    readonly name: string;
    readonly atMs: number;
    readonly ms: number;
  }[];
}

export interface SqlDriver {
  readonly info: {
    readonly sqliteVersion: string;
    readonly host: "node" | "web" | "phone";
    readonly persistent: boolean;
  };
  query<R extends Record<string, SqlValue>>(
    sql: string,
    params?: readonly SqlValue[],
  ): Promise<R[]>;
  /** All statements in one IMMEDIATE transaction; all or nothing. `changes[i]` is the row count of statement i. */
  batch(
    statements: readonly SqlStatement[],
  ): Promise<{ readonly changes: readonly number[] }>;
  close(): Promise<void>;
  /** Optional host diagnostics for a publish attempt. The callback receives
   * only timing data and null for a quiet poll. It replaces the text timing
   * log so the host can emit one line with its own transport measurements. */
  beginLogPublication?(): (timing: LogPublicationTiming | null) => void;
  /** Optional measurements of the durable intake-end transaction, epoch ms. */
  recordRunEndCommit?(startedAt: number, endedAt: number): void;
  /**
   * A second, read-only connection to the same database, when the host can
   * offer one. A read that needs no order against a write (an HTTP read)
   * takes it from here, so it does not queue behind a long `batch`. It sees
   * the last committed state, never a transaction in progress. `close()`
   * closes it too. Absent: use the driver itself (see `readerOf`).
   */
  readonly reads?: SqlReader;
}

/** The connection an HTTP read uses: the read connection if the host has one. */
export const readerOf = (db: SqlDriver): SqlReader => db.reads ?? db;

export type BatchCheck = (() => void) & { readonly afterCommit?: () => void };
export type CheckedBatch = (
  statements: readonly SqlStatement[],
  check?: BatchCheck,
) => ReturnType<SqlDriver["batch"]>;

const checkedBatches = new WeakMap<SqlDriver, CheckedBatch>();

/** Core's database decorators carry the check through any pre-write waits.
 * At the physical driver's boundary, checking and submission share a turn. */
export function forwardBatchChecks(
  driver: SqlDriver,
  dispatch: CheckedBatch,
): SqlDriver {
  checkedBatches.set(driver, dispatch);
  return driver;
}

export async function submitBatch(
  driver: SqlDriver,
  statements: readonly SqlStatement[],
  check?: BatchCheck,
): ReturnType<SqlDriver["batch"]> {
  const dispatch = check && checkedBatches.get(driver);
  if (dispatch) return dispatch(statements, check);
  check?.();
  return driver.batch(statements);
}
