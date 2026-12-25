import type { LocalSyncDeps } from "./deps.js";
import { dropUnpublishedCursors } from "./cursor.js";
import type { SqlStatement } from "./driver.js";
import type { RefusedReason } from "../stream-sync/publish-plan.js";
import { dropRunRows, withdrawRunRows, withOrigin } from "./merge.js";
import { oweLogRead, refuseInReceipt } from "./refused-run.js";

/**
 * C.2 step 3: a run accepted at `end` but now refused is un-written in ONE
 * batch with origin `purge`: withdraw the stream's rows whose stamp is the
 * run's stamp, record the run's stream decision as `refused`, correct the
 * stored answer of `end`, and owe a read of the log this device has applied
 * (`refused-run.ts`), since the run's rows and deletes stand where the log's
 * rows were. A key the log holds gets the log's row; a row only the refused run
 * had is lost. A withdrawn row stays readable until then, so the stream never
 * reads as empty because the storage did not answer in between.
 * DELETES USER DATA. Spec: C.2 step 3 (must-fix 2).
 *
 * The read is owed only if it can give something back: the run replaced a row
 * that was here before it (the row keeps that one's `first_o`), deleted a key,
 * or the log moved on for the stream since the run began, and the apply can
 * have skipped a row under the run's. Otherwise all it wrote were new keys, and
 * its rows just go. A connector that keeps importing with a changed key is
 * refused each time, and would read the whole log each time for nothing.
 * Not covered: a key is known by its values, not its fields. If a changed key
 * gives one record the values that another had under the old key, and the row
 * was saved again in between, this can take the row for a new one and skip a
 * read that was needed.
 *
 * A run that was admitting (`runs.admitting`, fixed at begin) admitted its rows
 * into `records` as they arrived, so they are not only its own: a newer run
 * may have seen or replaced them, and the publisher may have sent some. Its
 * stamp no longer says which rows are the run's alone, so nothing is removed:
 * only the stream's decision is recorded as `refused`, and the admitted
 * records stay.
 *
 * Runs inside the caller's connection-queue turn (publish, C.2); it does
 * not take the queue itself. The run's stamp is (`runs.o`, `run_id`); the
 * run must belong to this connection. The batch's origin is `purge`, so the
 * `record_changes` trigger logs every removed row with origin `purge`.
 */
export async function unwriteRefusedRun(
  deps: LocalSyncDeps,
  input: {
    readonly connectionId: string;
    readonly stream: string;
    readonly runId: string;
    readonly reason: RefusedReason;
  },
): Promise<void> {
  const [run] = await deps.db.query<{
    o: number;
    connection_id: string;
    admitting: number;
  }>("SELECT o, connection_id, admitting FROM runs WHERE run_id = ?", [
    input.runId,
  ]);
  if (!run) {
    throw new Error(`unwrite: unknown run ${input.runId}`);
  }
  if (run.connection_id !== input.connectionId) {
    throw new Error(
      `unwrite: run ${input.runId} belongs to another connection`,
    );
  }
  const refuse: SqlStatement = {
    sql: `UPDATE run_streams SET decision = 'refused', reason = ?,
   publication_state = 'superseded', publication_reason = ?
 WHERE run_id = ? AND stream = ?`,
    params: [input.reason, input.reason, input.runId, input.stream],
  };
  const receipt =
    input.reason === "out_of_order"
      ? []
      : await refuseInReceipt(
          deps.db,
          input.runId,
          [input.stream],
          input.reason,
        );
  if (run.admitting === 1) {
    await deps.db.batch([
      refuse,
      dropUnpublishedCursors(input.connectionId),
      ...receipt,
    ]);
    deps.logger.info(
      {
        connectionId: input.connectionId,
        stream: input.stream,
        runId: input.runId,
        reason: input.reason,
      },
      "refused admitting run: admitted records kept",
    );
    return;
  }
  const [{ displaced }] = (await deps.db.query<{ displaced: number }>(
    `SELECT EXISTS (SELECT 1 FROM records WHERE connection_id = ? AND stream = ?
         AND stamp_o = ? AND stamp_r = ? AND first_o IS NOT ?)
       OR EXISTS (SELECT 1 FROM record_changes WHERE connection_id = ? AND stream = ?
         AND stamp_o = ? AND stamp_r = ? AND explicit_delete = 1)
       OR EXISTS (SELECT 1 FROM run_streams rs JOIN stream_state s
          ON s.connection_id = ? AND s.stream = rs.stream
         WHERE rs.run_id = ? AND rs.stream = ? AND s.head_version <> COALESCE(rs.basis_version, 0))
       AS displaced`,
    [
      ...[input.connectionId, input.stream, run.o, input.runId, run.o],
      ...[input.connectionId, input.stream, run.o, input.runId],
      ...[input.connectionId, input.runId, input.stream],
    ],
  )) as [{ displaced: number }];
  const owes = displaced === 1;
  const take = (owes ? withdrawRunRows : dropRunRows)(
    input.connectionId,
    input.stream,
    run.o,
    input.runId,
  );
  await deps.db.batch(
    withOrigin("purge", [
      ...take,
      refuse,
      dropUnpublishedCursors(input.connectionId),
      ...receipt,
      ...(owes ? [oweLogRead(input.connectionId)] : []),
    ]),
  );
  deps.logger.info(
    {
      connectionId: input.connectionId,
      stream: input.stream,
      runId: input.runId,
      reason: input.reason,
      logRead: owes,
    },
    "unwrite refused run",
  );
}
