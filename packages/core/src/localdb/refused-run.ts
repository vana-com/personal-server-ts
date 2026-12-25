// What a device owes after its own run was accepted at `end` and refused at
// publish (`unwrite.ts`).
//
// The run's rows and deletes had taken the place of rows the log holds: of ones
// this device had applied before the run, and of ones it applied since, where
// the run's row was the newer one, so the apply skipped the log's and moved its
// position on. Taking the run's rows away is therefore not enough: nothing would
// read the log's rows for those keys again, and the stream would stay empty here
// while the cloud and every other device hold it. The device reads what it
// applied of the log once more (`log-reread.ts`). Every operation merges per key
// by stamp, so that read only adds what is missing.
//
// The debt is durable, in `connections.apply_partial`. Its lowest bit is the
// mark of a half finished apply, as before. The bits above it count: 0 is no
// debt, 1 a debt nobody tried to settle, and every read that failed adds one,
// up to `MAX_READS`. The debt is written in the batch that withdraws the rows
// and settled by `rereadAppliedLog`, which the publisher runs before it chooses
// what to send. Nothing else waits for it: a device that owes the read applies
// and collects as any other.

import type { BeginRequest, EndResponse } from "../stream-sync/intake.js";
import type { RawEndV1 } from "../stream-sync/raw-end.js";
import type { RefusedReason } from "../stream-sync/publish-plan.js";
import {
  dropRunRows,
  HAS_WITHDRAWN_ROWS,
  settleWithdrawnRows,
  withOrigin,
} from "./merge.js";
import type { SqlReader, SqlStatement } from "./driver.js";
import type { LocalSyncDeps } from "./deps.js";

type Receipt = Omit<EndResponse, "stuck">;
type ReceiptRefusal = Exclude<RefusedReason, "out_of_order">;

/**
 * `end` said the stream was accepted; it no longer is. The stored answer says
 * what `end` itself says when it refuses the stream: the stream is not covered,
 * and, unless a newer connector changed its key, the app needs an update. A
 * host that asks again must not read the old acceptance.
 */
function withoutStreams(
  receipt: Receipt,
  refused: ReadonlySet<string>,
  reason: ReceiptRefusal,
): Receipt {
  const rest = (names: readonly string[]) =>
    names.filter((name) => !refused.has(name));
  const covered = rest(receipt.coveredStreams);
  const kept = rest(receipt.keptStreams ?? []);
  const nothing = covered.length === 0 && kept.length === 0;
  return {
    ...receipt,
    ...(receipt.streamStatus && {
      streamStatus: Object.fromEntries(
        Object.entries(receipt.streamStatus).map(([name, status]) => [
          name,
          refused.has(name) ? ("held" as const) : status,
        ]),
      ),
    }),
    ...(receipt.keptStreams && { keptStreams: kept }),
    coveredStreams: covered,
    provenFullStreams: rest(receipt.provenFullStreams),
    updateRequired:
      receipt.updateRequired || reason === "connector_update_required",
    outcome: nothing ? "failed" : "partial",
    result: nothing ? "no_checkpoint" : receipt.result,
    unconfirmed: nothing,
  };
}

/** Rewrite the stored answer of a run whose `streams` were refused after `end`. */
export async function refuseInReceipt(
  db: SqlReader,
  runId: string,
  streams: readonly string[],
  reason: ReceiptRefusal,
): Promise<SqlStatement[]> {
  const [row] = await db.query<{ end_response: string | null }>(
    "SELECT end_response FROM runs WHERE run_id = ?",
    [runId],
  );
  if (!row?.end_response) return [];
  const receipt = withoutStreams(
    JSON.parse(row.end_response) as Receipt,
    new Set(streams),
    reason,
  );
  return [
    {
      sql: "UPDATE runs SET end_response = ? WHERE run_id = ?",
      params: [JSON.stringify(receipt), runId],
    },
  ];
}

/** How many reads may fail before the debt stops holding back the publish. */
export const MAX_READS = 3;

const mark = (reads: number) => (reads + 1) * 2;

export function oweLogRead(connectionId: string): SqlStatement {
  return {
    sql: "UPDATE connections SET apply_partial = (apply_partial & 1) | ? WHERE connection_id = ?",
    params: [mark(0), connectionId],
  };
}

/** The debt, with the reads that failed so far; `null` without one. */
export async function readDebt(
  db: SqlReader,
  connectionId: string,
): Promise<{ readonly reads: number } | null> {
  const [row] = await db.query<{ owed: number }>(
    "SELECT apply_partial / 2 AS owed FROM connections WHERE connection_id = ?",
    [connectionId],
  );
  return row && row.owed > 0 ? { reads: row.owed - 1 } : null;
}

/** Count a read that failed. Returns the count. */
export async function recordFailedRead(
  deps: Pick<LocalSyncDeps, "db">,
  connectionId: string,
  debt: { readonly reads: number },
): Promise<number> {
  const reads = Math.min(debt.reads + 1, MAX_READS);
  if (reads !== debt.reads)
    await deps.db.batch([
      {
        sql: "UPDATE connections SET apply_partial = (apply_partial & 1) | ? WHERE connection_id = ?",
        params: [mark(reads), connectionId],
      },
    ]);
  return reads;
}

/** End the debt, with the rows withdrawn for it (`settleWithdrawnRows`). */
export async function settleLogRead(
  deps: Pick<LocalSyncDeps, "db">,
  connectionId: string,
  { complete }: { readonly complete: boolean },
): Promise<void> {
  await deps.db.batch(
    withOrigin("purge", [
      settleWithdrawnRows(connectionId, complete),
      {
        // The read put rows under heads that were counted without them.
        sql: `UPDATE stream_versions SET record_count = (SELECT COUNT(*) FROM records r
                 WHERE r.connection_id = stream_versions.connection_id AND r.stream = stream_versions.stream)
               WHERE connection_id = ? AND version = (SELECT s.head_version FROM stream_state s
                 WHERE s.connection_id = stream_versions.connection_id AND s.stream = stream_versions.stream)`,
        params: [connectionId],
      },
      {
        sql: "UPDATE connections SET apply_partial = apply_partial & 1 WHERE connection_id = ?",
        params: [connectionId],
      },
    ]),
  );
}

type RefusedRow = {
  readonly run_id: string;
  readonly o: number;
  readonly stream: string;
  readonly end_response: string;
  readonly begin_request: string | null;
  readonly raw_end: string | null;
};

/** The runs a newer version refused at publish that a build before this one left. */
async function oldRefusals(
  db: SqlReader,
  connectionId: string,
): Promise<RefusedRow[]> {
  const rows = await db.query<RefusedRow>(
    `SELECT r.run_id, r.o, rs.stream, r.end_response, r.begin_request, r.raw_end
       FROM runs r JOIN run_streams rs ON rs.run_id = r.run_id
      WHERE r.connection_id = ? AND r.state = 'ended' AND r.admitting = 0
        AND rs.decision = 'refused' AND rs.reason = 'connector_update_required'
        AND r.end_response IS NOT NULL`,
    [connectionId],
  );
  return rows.filter((row) => {
    const receipt = JSON.parse(row.end_response) as Receipt;
    // `end` says `updateRequired` when it refuses any stream itself, and stores
    // no row of that stream. With it set, only a V1 answer still tells the
    // streams apart: it lists the ones `end` accepted.
    return (
      !receipt.updateRequired ||
      (receipt.streamStatus !== undefined &&
        (receipt.coveredStreams.includes(row.stream) ||
          receipt.keptStreams?.includes(row.stream) === true))
    );
  });
}

/**
 * Whether the run has the shape `owner-delete.ts` always gave a record delete:
 * one stream, resumed, one record, no cursor, no lease. Older builds did not
 * mark the run. An import can look the same, so this only ever keeps rows
 * hidden; it never sends a delete.
 */
function looksLikeOwnerDelete(row: RefusedRow): boolean {
  if (!row.begin_request || !row.raw_end) return false;
  const begin = JSON.parse(row.begin_request) as Partial<BeginRequest>;
  const end = JSON.parse(row.raw_end) as Partial<RawEndV1>;
  return (
    begin.owner?.leaseId === null &&
    begin.selectedStreams?.length === 1 &&
    begin.streams?.length === 1 &&
    begin.streams[0]!.name === row.stream &&
    begin.streams[0]!.resumed === true &&
    end.done?.recordsEmitted === 1 &&
    Object.keys(end.checkpoints ?? {}).length === 0
  );
}

/**
 * Streams where an older build refused a record delete of the person after the
 * app had said "deleted". The build kept no trace of which record it was, so
 * the log's row can neither be deleted there now nor told from a row that a
 * refused import removed. It must not come back here: the read of the log adds
 * no key to such a stream, it only brings the rows that are there up to date.
 */
export async function streamsWithHiddenDeletes(
  db: SqlReader,
  connectionId: string,
): Promise<ReadonlySet<string>> {
  return new Set(
    (await oldRefusals(db, connectionId))
      .filter(looksLikeOwnerDelete)
      .map(({ stream }) => stream),
  );
}

const checked = new WeakMap<object, Set<string>>();

/**
 * Builds before this one removed a refused run's rows and read nothing again,
 * so a device can hold a stream that is empty for that reason alone. Such a
 * run is recognised by its two records that disagree: the stream's decision is
 * `refused`, and the stored answer of `end` does not say so. The
 * device then owes the read, once: the answer is corrected with it. What such
 * a run left pending is forgotten first (`dropRunRows`). A run that looks like
 * a record delete of the person is left as it is, and its stream keeps what it
 * hides (`streamsWithHiddenDeletes`).
 *
 * An older build can also run over a debt of this one, and clears the mark
 * without the read. The rows it left withdrawn say so.
 *
 * Asked once per connection and process, since this build leaves neither behind.
 * Runs inside the caller's connection-queue turn.
 */
export async function oweReadForOldRefusals(
  deps: Pick<LocalSyncDeps, "db" | "logger">,
  connectionId: string,
): Promise<void> {
  let done = checked.get(deps.db);
  if (!done) checked.set(deps.db, (done = new Set()));
  if (done.has(connectionId)) return;
  const refused = await oldRefusals(deps.db, connectionId);
  const rows = refused.filter((row) => !looksLikeOwnerDelete(row));
  if (rows.length < refused.length)
    deps.logger.warn(
      { connectionId, deletes: refused.length - rows.length },
      "stream sync: an older version did not send a record delete; the record stays hidden here and is still in the cloud",
    );
  const byRun = new Map<string, string[]>();
  const forget: SqlStatement[] = [];
  for (const row of rows) {
    forget.push(...dropRunRows(connectionId, row.stream, row.o, row.run_id));
    const streams = byRun.get(row.run_id);
    if (streams) streams.push(row.stream);
    else byRun.set(row.run_id, [row.stream]);
  }
  const [left] = await deps.db.query<{ withdrawn: number }>(
    `SELECT ${HAS_WITHDRAWN_ROWS} AS withdrawn`,
    [connectionId],
  );
  if (
    byRun.size > 0 ||
    (left!.withdrawn === 1 && (await readDebt(deps.db, connectionId)) === null)
  ) {
    const receipts: SqlStatement[] = [];
    for (const [runId, streams] of byRun)
      receipts.push(
        ...(await refuseInReceipt(
          deps.db,
          runId,
          streams,
          "connector_update_required",
        )),
      );
    await deps.db.batch(
      withOrigin("purge", [...forget, oweLogRead(connectionId), ...receipts]),
    );
    deps.logger.info(
      { connectionId, runs: byRun.size },
      "stream sync: a refused run had removed rows of the log; reading the log again",
    );
  }
  done.add(connectionId);
}
