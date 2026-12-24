// What a device owes after its own run was accepted at `end` and refused at
// publish (`unwrite.ts`).
//
// The device had already applied the log past the version that refused the run.
// Where the run's row was the newer one, that apply kept the run's row and
// skipped the log's, and the position moved on. So taking the run's rows away
// is not enough: nothing would read the log's rows for those keys again, and
// the stream would stay empty here while the cloud and every other device hold
// it. The device therefore reads the log again from its base. Every operation
// merges per key by stamp, so that read only adds what is missing.
//
// The debt is durable, in columns that already exist:
// - `log_state`: a position with no refs above its base. No log a device
//   applied looks like that, and `applyLog` reads such a log from its base.
// - `connections.apply_partial`: the mark of an apply the next cycle owes.
// It is written in the batch that withdraws the rows and is settled by the
// apply that completes. Until then the publisher applies before it publishes.

import type { EndResponse } from "../stream-sync/intake.js";
import { compareConnectorVersions } from "../stream-sync/publish-plan.js";
import type { SqlReader, SqlStatement } from "./driver.js";
import type { LocalSyncDeps } from "./deps.js";

type Receipt = Omit<EndResponse, "stuck">;

/**
 * `end` said the stream was accepted; it no longer is. The stored answer says
 * what `end` itself says when it meets the newer version: the stream is not
 * covered, and the app needs an update. A host that asks again must not read
 * the old acceptance.
 */
function withoutStreams(
  receipt: Receipt,
  refused: ReadonlySet<string>,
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
    updateRequired: true,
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
): Promise<SqlStatement[]> {
  const [row] = await db.query<{ end_response: string | null }>(
    "SELECT end_response FROM runs WHERE run_id = ?",
    [runId],
  );
  if (!row?.end_response) return [];
  const receipt = withoutStreams(
    JSON.parse(row.end_response) as Receipt,
    new Set(streams),
  );
  return [
    {
      sql: "UPDATE runs SET end_response = ? WHERE run_id = ?",
      params: [JSON.stringify(receipt), runId],
    },
  ];
}

/**
 * Whether the log holds the run's stream from a newer connector version than
 * the run's. Only then can the run's rows have taken the place of the log's.
 * The planner's other refusal, a changed primary key at a version that is not
 * newer, has rows under other keys, which displace none.
 */
export async function belowLog(
  db: SqlReader,
  runId: string,
  stream: string,
): Promise<boolean> {
  // The version the log last gave the stream (`asPublished` in log-publish.ts):
  // the stream's own columns can be what this run's end wrote.
  const [row] = await db.query<{ mine: string; saved: string | null }>(
    `SELECT COALESCE(rs.profile_version, r.artifact_version) AS mine, v.profile_version AS saved
       FROM runs r JOIN run_streams rs ON rs.run_id = r.run_id
       JOIN stream_state s ON s.connection_id = r.connection_id AND s.stream = rs.stream
       JOIN stream_versions v ON v.connection_id = s.connection_id AND v.stream = s.stream
        AND v.version = s.head_version
      WHERE r.run_id = ? AND rs.stream = ?`,
    [runId, stream],
  );
  return (
    row !== undefined &&
    row.saved !== null &&
    compareConnectorVersions(row.mine, row.saved) === "lower"
  );
}

/** Owe a read of the whole log. A device that applied none has none to repeat. */
export function oweLogRead(connectionId: string): SqlStatement[] {
  return [
    {
      sql: `UPDATE log_state SET refs = '[]', snapshot = NULL, base = MIN(base, position - 1)
 WHERE connection_id = ? AND position > 0`,
      params: [connectionId],
    },
    {
      sql: "UPDATE connections SET apply_partial = 1 WHERE connection_id = ?",
      params: [connectionId],
    },
  ];
}

/**
 * Whether the connection still owes that read, or a row withdrawn for it is
 * not settled yet. The second only matters after a crash between the two, and
 * only then does the mark ask for the row to be looked for.
 */
export async function owesLogRead(
  db: SqlReader,
  connectionId: string,
): Promise<boolean> {
  const [row] = await db.query<{ owed: number }>(
    `SELECT EXISTS (SELECT 1 FROM log_state
        WHERE connection_id = c.connection_id AND refs = '[]' AND position > base)
      OR (c.apply_partial = 1 AND EXISTS (SELECT 1 FROM records
        WHERE connection_id = c.connection_id AND stamp_o < 0)) AS owed
      FROM connections c WHERE c.connection_id = ?`,
    [connectionId],
  );
  return row?.owed === 1;
}

const checked = new WeakMap<object, Set<string>>();

/**
 * Builds before this one removed a refused run's rows and read nothing again,
 * so a device can hold a stream that is empty for that reason alone. Such a
 * run is recognised by its two records that disagree: the stream's decision is
 * `refused`, and the stored answer of `end` does not say so. The
 * device then owes the read, once: the answer is corrected with it. Asked once
 * per connection and process, since this build leaves no such run behind.
 * Runs inside the caller's connection-queue turn.
 */
export async function oweReadForOldRefusals(
  deps: Pick<LocalSyncDeps, "db" | "logger">,
  connectionId: string,
): Promise<void> {
  let done = checked.get(deps.db);
  if (!done) checked.set(deps.db, (done = new Set()));
  if (done.has(connectionId)) return;
  const rows = await deps.db.query<{
    run_id: string;
    stream: string;
    end_response: string;
  }>(
    `SELECT r.run_id, rs.stream, r.end_response
       FROM runs r JOIN run_streams rs ON rs.run_id = r.run_id
      WHERE r.connection_id = ? AND r.state = 'ended' AND r.admitting = 0
        AND rs.decision = 'refused' AND r.end_response IS NOT NULL`,
    [connectionId],
  );
  const byRun = new Map<string, string[]>();
  for (const row of rows) {
    const receipt = JSON.parse(row.end_response) as Receipt;
    // `end` says `updateRequired` when it refuses any stream itself, and stores
    // no row of that stream. With it set, only a V1 answer still tells the
    // streams apart: it lists the ones `end` accepted.
    if (
      receipt.updateRequired &&
      !(
        receipt.streamStatus &&
        (receipt.coveredStreams.includes(row.stream) ||
          receipt.keptStreams?.includes(row.stream))
      )
    )
      continue;
    if (!(await belowLog(deps.db, row.run_id, row.stream))) continue;
    const streams = byRun.get(row.run_id);
    if (streams) streams.push(row.stream);
    else byRun.set(row.run_id, [row.stream]);
  }
  if (byRun.size > 0) {
    const receipts: SqlStatement[] = [];
    for (const [runId, streams] of byRun)
      receipts.push(...(await refuseInReceipt(deps.db, runId, streams)));
    await deps.db.batch([...oweLogRead(connectionId), ...receipts]);
    deps.logger.info(
      { connectionId, runs: byRun.size },
      "stream sync: a refused run had removed rows of the log; reading the log again",
    );
  }
  done.add(connectionId);
}
