import type { SqlDriver, SqlReader } from "./driver.js";
import {
  MAX_STATEMENT_PARAMS,
  type RecordReadMode,
  type StatementGuard,
} from "./query.js";
import { pinStream, readMark } from "./complete-read.js";
import { PartialViewMoved } from "./partial-read.js";
import {
  READABLE_STREAM_STATE,
  LOCAL_REPLICATION_VISIBLE_HEADS,
} from "./local-heads.js";
import {
  effectiveControl,
  type Connection,
  type Stream,
} from "./read-selection.js";

/**
 * The state of a connection's streams a paged alias read is built on. The read
 * pages its rows after its queue turn ends, so it must know that none of them
 * changed since it began: `pinAliasStreams` takes the epochs before the heads
 * are read, and `aliasViewCheck` says whether those heads, the connection and
 * the epochs are still the ones the read was decided on (the rule of
 * `completePage`, over several streams).
 */
export async function pinAliasStreams(
  db: SqlDriver,
  connectionId: string,
  streams: readonly string[],
): Promise<ReadonlyMap<string, number>> {
  const epochs = new Map<string, number>();
  for (const stream of streams) {
    epochs.set(stream, await pinStream(db, connectionId, stream));
  }
  return epochs;
}

/**
 * The epochs of the streams' change marks, read and nothing written: for a
 * check that must not wait for the database's writer (a scope listing).
 * `pinAliasStreams` also clears a mark's flag, so that any later change moves
 * the epoch. Here a flag that is set stays set, and a change after the read
 * moves the epoch only once another reader has cleared it: the check is exact
 * against the heads and the connection, and best effort against a row that
 * changes under an unchanged head.
 */
export async function readAliasEpochs(
  db: SqlDriver,
  connectionId: string,
  streams: readonly string[],
): Promise<ReadonlyMap<string, number>> {
  const epochs = new Map<string, number>();
  for (const stream of streams) {
    epochs.set(stream, (await readMark(db, connectionId, stream)).epoch);
  }
  return epochs;
}

/**
 * True while every installed head, its epoch and the connection are as pinned.
 * `guard` is the same test as a condition of one statement: a read of bodies
 * that carries it returns none once the view has moved, so a body is never
 * read from rows that changed after they were sized.
 */
export interface AliasViewCheck {
  (): Promise<boolean>;
  readonly guard: StatementGuard;
}

export function aliasViewCheck(
  db: SqlReader,
  connection: Connection,
  installed: readonly Stream[],
  epochs: ReadonlyMap<string, number>,
  mode: RecordReadMode = false,
  assertCurrent?: () => Promise<void>,
): AliasViewCheck {
  const table =
    mode === "local"
      ? LOCAL_REPLICATION_VISIBLE_HEADS
      : mode === "accepted"
        ? "log_accepted_heads"
        : mode
          ? "log_final_heads"
          : READABLE_STREAM_STATE;
  const position = mode ? "position" : "head_version";
  const hash = mode ? "data_hash" : "head_data_hash";
  const heads = installed.map(
    () => `EXISTS (SELECT 1 FROM ${table} s WHERE s.connection_id = ? AND s.stream = ?
                AND s.${position} = ? AND s.${hash} = ?)
         AND COALESCE((SELECT m.epoch FROM stream_change_marks m
                        WHERE m.connection_id = ? AND m.stream = ?), 0) = ?`,
  );
  const condition = `(
       EXISTS (SELECT 1 FROM connections c WHERE c.connection_id = ? AND c.generation = ?
                 AND ${effectiveControl("c")} = 'active' AND c.deleted_at IS NULL)
       ${heads.map((h) => `AND ${h}`).join("\n       ")})`;
  const sql = `SELECT ${condition} AS ok`;
  const params = [
    connection.connection_id,
    connection.generation,
    ...installed.flatMap((s) => [
      connection.connection_id,
      s.stream,
      s.installed_version,
      s.head_data_hash!,
      connection.connection_id,
      s.stream,
      epochs.get(s.stream) ?? 0,
    ]),
  ];
  if (params.length > MAX_STATEMENT_PARAMS) {
    throw new Error(
      `alias view check: ${installed.length} streams need ${params.length} bound parameters, and a statement may bind ${MAX_STATEMENT_PARAMS}`,
    );
  }
  return Object.assign(
    async () => {
      const [row] = await db.query<{ ok: number }>(sql, params);
      if (row?.ok !== 1) return false;
      await assertCurrent?.();
      return true;
    },
    { guard: { sql: condition, params } },
  );
}

/** Ends a body whose view moved: the reader sees an aborted read and asks again. */
export async function assertViewCurrent(check: AliasViewCheck): Promise<void> {
  if (!(await check())) throw new PartialViewMoved();
}
