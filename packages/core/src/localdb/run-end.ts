import { runOwnsConnectionState } from "./run-generation-guard.js";
import { normalizeRawEnd } from "../stream-sync/normalize-raw-end.js";
import { readRawRecordEvidence } from "./raw-end-evidence.js";
import { readEndReceipt } from "./run-receipts.js";
import {
  checkpointDecision,
  parseScope,
  type StreamRunResult,
} from "@opendatalabs/personal-server-ts-stream-sync";
import {
  RunIntakeError,
  type BeginResponse,
  type EndResponse,
} from "../stream-sync/intake.js";
import {
  parseEndRequest,
  pruneDownward,
  blockUpward,
  blockDownward,
  planRunFinish,
  type RunFinishPlan,
  type RunFinishStream,
} from "../stream-sync/run-finish-plan.js";
import {
  compareConnectorVersions,
  planStreamStep,
} from "../stream-sync/publish-plan.js";
import { announceRecordsCommitted, type LocalSyncDeps } from "./deps.js";
import {
  compactTombstones,
  replaceOwnRunRows,
  tombstoneRunDeletes,
} from "./admit.js";
import type { SqlStatement } from "./driver.js";
import {
  cursorDropped,
  cursorOwned,
  cursorSaved,
  foldAppliedCursors,
  stateDescendants,
} from "./cursor.js";
import { accountOfRun, takeSourceAccount } from "./source-account.js";
import { checkRunFence } from "./fence.js";
import { planInputs } from "./plan-inputs.js";
import {
  deleteRunRecords,
  markSeenAccount,
  mergeIncoming,
  withOrigin,
} from "./merge.js";
import { decideReplace } from "./replace.js";
import { UPSERT_RANK } from "./log-batch.js";

/**
 * Run end and abort, in the connection queue (C.1 "end"). Order: the run's
 * finish plan from the host's observations; fence; `planStreamStep` per stream
 * on local state (refused = drop its `run_rows`; deferred or publish/noop =
 * merge eligible upserts and only covered streams' deletes, store the
 * decision, advance the floor); then the checkpoint and retry rule in the
 * SAME batch (`retry_pending` merges accepted streams and saves only a
 * checkpoint that does not advance a refused stream); then the EndResult
 * table. `stuck` stays false until publish says otherwise.
 */
type RunEndResponse = Omit<EndResponse, "stuck">;

/**
 * A staged upsert `rr` is shadowed when a delete of its key, from this device
 * or another, is newer than the run. End never merges a shadowed upsert.
 * Params: connection id, run `o`, run id, then the same three again.
 */
const NEWER_TOMBSTONE = `SELECT 1 FROM record_tombstones t
   WHERE t.connection_id = ? AND t.stream = rr.stream
     AND t.pk_hash = rr.pk_hash AND (t.stamp_o, t.stamp_r) > (?, ?)
  UNION ALL
  SELECT 1 FROM log_tombstones t
   WHERE t.connection_id = ? AND t.stream = rr.stream AND t.pk_hash = rr.pk_hash
     AND (t.stamp_o, t.stamp_r, t.rank) > (?, ?, ${UPSERT_RANK})`;
const newerTombstoneParams = (
  connectionId: string,
  o: number,
  runId: string,
) => [connectionId, o, runId, connectionId, o, runId];

export interface RunEndStore {
  /** `body` is the host's `EndRequest`; its shape is checked here. */
  end(runId: string, body: unknown): Promise<RunEndResponse>;
  abort(runId: string, reason: "failed" | "cancelled"): Promise<void>;
  /**
   * The runs of a process that is gone: those `collecting` now. Run bindings
   * live in memory, so when a sync starts nothing can end them. Read once, at
   * start, before any run of this sync begins: a later read would also return
   * live runs. The host holds the database exclusively (`LiteDatabasePort`),
   * so no live run of another sync shares it.
   */
  orphans(): Promise<string[]>;
  /**
   * Ends each run of `ids` as failed (rows it admitted stay, as for any failed
   * run) and returns the ids it could not end. Never rejects.
   */
  endOrphans(ids: readonly string[]): Promise<string[]>;
}

type Run = {
  connection_id: string;
  o: number;
  generation: number | null;
  artifact_version: string;
  collection_mode: "full_refresh" | "incremental";
  state: "collecting" | "ended";
  last_batch: number;
  admitting: number;
  begin_response: string | null;
  selected_streams: string | null;
  /** The account its begin said it reads, until end; then `accountOfRun`. */
  account: string | null;
};

/** The run's START per declared stream. Runs stored no response before it existed. */
function declaredStreams(
  run: Run,
  streams: readonly { stream: string; coverage_strategy: string | null }[],
): Record<string, RunFinishStream> {
  const declared: Record<string, RunFinishStream> = Object.create(null);
  const begin = run.begin_response
    ? (JSON.parse(run.begin_response) as BeginResponse)
    : null;
  for (const stream of begin?.streams ?? [])
    declared[stream.name] = {
      mode: stream.mode,
      coverageStrategy: stream.coverageStrategy ?? null,
      stateParents: stream.stateParents ?? [],
    };
  for (const stream of streams)
    declared[stream.stream] ??= {
      mode: run.collection_mode,
      coverageStrategy:
        stream.coverage_strategy as RunFinishStream["coverageStrategy"],
      stateParents: [],
    };
  return declared;
}

function answer(
  plan: Pick<
    RunFinishPlan,
    "covered" | "provenFull" | "unconfirmed" | "streamStatus"
  > & {
    readonly outcome: EndResponse["outcome"];
  },
  result: EndResponse["result"],
  updateRequired: boolean,
  kept: readonly string[] = [],
): RunEndResponse {
  return {
    result,
    updateRequired,
    outcome: plan.outcome,
    coveredStreams: plan.covered,
    ...(kept.length > 0 ? { keptStreams: kept } : {}),
    provenFullStreams: plan.provenFull,
    ...(plan.streamStatus ? { streamStatus: plan.streamStatus } : {}),
    unconfirmed: plan.unconfirmed,
  };
}

type Stream = {
  stream: string;
  primary_key: string | null;
  profile_key: string | null;
  profile_version: string | null;
  full_read: number;
  coverage_strategy: string | null;
  semantics: string | null;
  foreign_checkpoint: number;
  seed: "none" | "merged" | "unresolved";
  local_primary_key: string | null;
  local_profile_key: string | null;
  local_profile_version: string | null;
  complete: number;
  head_version: number;
  head_generation: number | null;
  floor_version: string | null;
  floor_o: number | null;
  floor_r: string | null;
  upserts: number;
  /** 1 when at least one staged upsert is not shadowed by a newer delete. */
  unshadowed_upsert: number;
  deletes: number;
  /** Set by batch admission: the connector is below the head's version or key. */
  marked_reason: string | null;
  unadmitted: number;
  cursor_account: string | null;
  cursor_owed: string | null;
};

export function createRunEndStore(deps: LocalSyncDeps): RunEndStore {
  const { db, queue } = deps;
  /** `abort`: end the run as failed or cancelled, whatever the host saw. */
  const finish = async (
    runId: string,
    sent: unknown,
    abort?: "failed" | "cancelled",
  ): Promise<RunEndResponse> => {
    const [binding] = await db.query<{ connection_id: string }>(
      "SELECT connection_id FROM runs WHERE run_id = ?",
      [runId],
    );
    if (!binding) throw new RunIntakeError("gone");
    const { request: body, account: endAccount } = await takeSourceAccount(
      deps,
      parseScope(binding.connection_id)?.connector ?? "",
      sent,
    );
    return queue.run(
      binding.connection_id,
      "end",
      async function complete(skipZeroDeletes = true): Promise<RunEndResponse> {
        // Re-read after acquiring the queue: an earlier end or delete may have won.
        const [run] = await db.query<Run>(
          "SELECT * FROM runs WHERE run_id = ?",
          [runId],
        );
        if (!run) throw new RunIntakeError("gone");
        if (run.state !== "collecting") {
          const receipt = await readEndReceipt(db, runId);
          if (receipt) return receipt;
          throw new RunIntakeError("gone");
        }
        const { account, conflict } = accountOfRun(run.account, endAccount);
        const cleanup = (receipt: RunEndResponse): SqlStatement[] => [
          // Not the rows of a stream this end refused or discarded, unless they
          // were admitted as they arrived: those stay whatever the run's end.
          markSeenAccount(run.connection_id, account, {
            sql: `SELECT stream, pk_hash FROM run_rows WHERE run_id = ? AND op = 'upsert'
              AND stream NOT IN (SELECT stream FROM run_streams WHERE run_id = ?
                AND decision IN ('refused','discarded') AND (? <> 1 OR unadmitted = 1))`,
            params: [runId, runId, run.admitting],
          }),
          { sql: "DELETE FROM run_rows WHERE run_id = ?", params: [runId] },
          {
            sql: "DELETE FROM run_record_evidence WHERE run_id = ?",
            params: [runId],
          },
          {
            sql: "UPDATE runs SET state = 'ended',end_response=?,raw_end=?,account=? WHERE run_id = ?",
            params: [
              JSON.stringify(receipt),
              body !== null && typeof body === "object" && "wireDialect" in body
                ? JSON.stringify(body)
                : null,
              account,
              runId,
            ],
          },
          // This run no longer holds back older tombstones. Last, so the
          // compaction sees the run as ended.
          // Whatever the flag says now: tombstones outlive a flag that went off.
          ...compactTombstones(run.connection_id),
        ];
        const discard = async (
          reason: "failed" | "cancelled",
          unconfirmed: boolean,
          streamStatus?: EndResponse["streamStatus"],
        ): Promise<RunEndResponse> => {
          const response = answer(
            {
              outcome: reason,
              covered: [],
              provenFull: [],
              unconfirmed,
              ...(streamStatus ? { streamStatus } : {}),
            },
            "aborted",
            false,
          );
          await db.batch([
            {
              sql: "UPDATE run_streams SET decision = 'discarded', reason = ?, replace = 0, publication_state = 'superseded', publication_reason = ? WHERE run_id = ?",
              params: [reason, reason, runId],
            },
            ...cleanup(response),
          ]);
          return response;
        };
        if (abort) return discard(abort, false);
        const streams = await db.query<Stream>(
          `SELECT rs.stream, rs.primary_key, rs.profile_key, rs.profile_version,
                rs.full_read, rs.coverage_strategy, rs.semantics, rs.foreign_checkpoint, rs.seed,
                s.primary_key AS local_primary_key, s.profile_key AS local_profile_key,
                s.profile_version AS local_profile_version, s.complete,
                s.head_version, s.head_generation, s.floor_version, s.floor_o, s.floor_r,
                (SELECT COUNT(*) FROM run_rows rr WHERE rr.run_id = rs.run_id AND rr.stream = rs.stream AND rr.op = 'upsert') AS upserts,
                EXISTS (SELECT 1 FROM run_rows rr WHERE rr.run_id = rs.run_id AND rr.stream = rs.stream AND rr.op = 'upsert'
                          AND NOT EXISTS (${NEWER_TOMBSTONE})) AS unshadowed_upsert,
                (SELECT COUNT(*) FROM run_rows rr WHERE rr.run_id = rs.run_id AND rr.stream = rs.stream AND rr.op = 'delete') AS deletes,
                rs.reason AS marked_reason, rs.unadmitted, s.cursor_account, s.cursor_owed
           FROM run_streams rs LEFT JOIN stream_state s
             ON s.connection_id = ? AND s.stream = rs.stream
          WHERE rs.run_id = ? ORDER BY rs.stream`,
          [
            ...newerTombstoneParams(run.connection_id, run.o, runId),
            run.connection_id,
            runId,
          ],
        );
        const raw =
          body !== null && typeof body === "object" && "wireDialect" in body;
        const declarations = declaredStreams(run, streams);
        if (raw && run.selected_streams === null)
          throw new RunIntakeError(
            "invalid_request",
            "raw end requires explicit selection at begin",
          );
        if (!raw && run.selected_streams !== null)
          throw new RunIntakeError(
            "invalid_request",
            "explicit selection requires raw end",
          );
        const req = raw
          ? normalizeRawEnd(
              body,
              {
                selectedStreams: JSON.parse(run.selected_streams ?? "[]"),
                streams: Object.fromEntries(
                  streams.map((stream) => [
                    stream.stream,
                    {
                      ...declarations[stream.stream]!,
                      fullRead: stream.full_read === 1,
                    },
                  ]),
                ),
              },
              await readRawRecordEvidence(db, runId, streams),
            )
          : parseEndRequest(
              body,
              streams.map((stream) => stream.stream),
            );
        if (req.lastBatch !== run.last_batch) {
          throw new RunIntakeError(
            "batch_gap",
            "batch_gap",
            run.last_batch + 1,
          );
        }
        const plan = planRunFinish(
          req,
          declarations,
          raw ? "raw-v1" : "legacy",
        );
        const covered = new Set(plan.covered);
        const keepUnfinished = (stream: Stream) => {
          return (
            !covered.has(stream.stream) &&
            Object.hasOwn(req.streams, stream.stream) &&
            !req.streams[stream.stream]!.preflightExclusion &&
            stream.upserts > 0
          );
        };
        const settleFence = async (
          trips: Awaited<ReturnType<typeof checkRunFence>>,
        ) => {
          const fenced = answer(
            raw
              ? {
                  ...plan,
                  outcome: "failed",
                  unconfirmed: true,
                  covered: [],
                  provenFull: [],
                  streamStatus: Object.fromEntries(
                    Object.keys(req.streams).map((name) => [
                      name,
                      "held" as const,
                    ]),
                  ),
                }
              : plan,
            "discarded",
            false,
          );
          await db.batch([
            {
              sql: `UPDATE connections SET checkpoint = NULL WHERE ${runOwnsConnectionState("connections")}`,
              params: [runId],
            },
            {
              sql: "UPDATE run_streams SET decision = 'discarded', reason = 'fence', replace = 0, publication_state = 'superseded', publication_reason = 'fence' WHERE run_id = ?",
              params: [runId],
            },
            ...trips.map(({ stream, trip }) => ({
              sql: "UPDATE run_streams SET reason = ?, publication_reason = ? WHERE run_id = ? AND stream = ?",
              params: [trip, trip, runId, stream],
            })),
            {
              sql: `UPDATE stream_state SET needs_full = 1, complete = 0
              WHERE ${runOwnsConnectionState("stream_state")}
                AND stream IN (SELECT stream FROM run_streams WHERE run_id = ?)`,
              params: [runId, runId],
            },
            ...cleanup(fenced),
          ]);
          return fenced;
        };
        const trips = await checkRunFence(deps, runId, "end");
        if (trips.length > 0) return settleFence(trips);
        // An all-held run keeps its failure receipt even if it has rows to
        // save. A fence trip disposes of those rows before they can land.
        if (plan.outcome === "failed" && !streams.some(keepUnfinished))
          return discard("failed", plan.unconfirmed, plan.streamStatus);
        // A cursor applied during the run is the entry this run's own merges onto.
        try {
          await foldAppliedCursors(db, run.connection_id, runId);
        } catch (error) {
          if (String(error).includes("cursor_delete_epoch"))
            return settleFence(
              streams.map(({ stream }) => ({
                stream,
                trip: "control_deleted",
              })),
            );
          throw error;
        }
        const [connection] = await db.query<{
          connector: string;
          generation: number;
          control_state: string;
          checkpoint: string | null;
        }>(
          "SELECT connector, generation, control_state, checkpoint FROM connections WHERE connection_id = ?",
          [run.connection_id],
        );
        if (!connection)
          return settleFence(
            streams.map(({ stream }) => ({ stream, trip: "control_deleted" })),
          );
        const [before] = await db.query<{ seq: number }>(
          "SELECT COALESCE(MAX(seq),0) AS seq FROM record_changes",
        );
        // A completed run reads a covered stream whole even when the run is
        // partial, unless a stream it depends on was not: a held stream holds
        // back the parents whose cursor claims its rows and the streams read
        // through it, as it does for cursors. A failed DONE completes nothing.
        const notWhole = new Set(
          Object.keys(declarations).filter((name) => !covered.has(name)),
        );
        const stateDependencies = Object.entries(declarations).map(
          ([name, d]) => [name, d.stateParents ?? []] as const,
        );
        blockUpward(notWhole, stateDependencies);
        blockDownward(notWhole, stateDependencies);
        const ownerDelete =
          run.begin_response !== null &&
          (JSON.parse(run.begin_response) as { ownerDelete?: boolean })
            .ownerDelete === true;
        const op = deps.newOp();
        const statements: SqlStatement[] = [];
        const zeroDeleteStreams: string[] = [];
        const results: Record<string, StreamRunResult> = Object.create(null);
        // A run that began before its connection had a generation commits at
        // the publish. A stream it accepted whole can stage its cursor then.
        const stageable = new Set<string>();
        let queued = false;
        let lateAdmission = false;
        let updateRequired = false;
        const outcome = plan.outcome;
        const retry = outcome === "retry_pending";
        const observations = Object.values(req.streams);
        const retryableSkip = observations.some(
          (stream) => stream.retryableSkip,
        );
        // A detail retry also prevents whole-stream certification, without
        // changing the narrower skip-based checkpoint policy below.
        const hasRetryableWork =
          retryableSkip ||
          observations.some((stream) => stream.detailGap === "retryable");
        for (const stream of streams) {
          if (stream.local_primary_key === null) {
            throw new Error("Missing local stream state");
          }
          const { primaryKey, profile, head } = planInputs(
            { ...stream, local_primary_key: stream.local_primary_key },
            run,
            connection.connector,
          );
          // A partial run proves success per stream (r5 H), not for every
          // stream it initially requested whole. Publish must replay this
          // result, never the optimistic mode recorded at begin.
          const isCovered = covered.has(stream.stream);
          const keepUpserts = isCovered || keepUnfinished(stream);
          const kept =
            (keepUpserts ? stream.upserts : 0) +
            (isCovered ? stream.deletes : 0);
          const full =
            !retry &&
            !hasRetryableWork &&
            isCovered &&
            stream.full_read === 1 &&
            (outcome === "succeeded" ||
              plan.provenFull.includes(stream.stream) ||
              (req.finish === "completed" && !notWhole.has(stream.stream)));
          const decision = planStreamStep(
            {
              head,
              floor: {
                version: stream.floor_version,
                committed:
                  stream.floor_o !== null && stream.floor_r !== null
                    ? { observedAt: stream.floor_o, runId: stream.floor_r }
                    : null,
              },
            },
            {
              runId,
              observedAt: run.o,
              generation: run.generation,
              primaryKey,
              profile,
              full,
              upsertOnly: !isCovered,
              foreignCheckpoint: stream.foreign_checkpoint === 1,
              empty: kept === 0,
              seed: stream.seed,
              ownerDelete,
            },
          );
          updateRequired ||=
            stream.marked_reason === "connector_update_required" ||
            (decision.kind === "refused" &&
              decision.reason === "connector_update_required");
          const accepted = decision.kind !== "refused";
          const replace =
            accepted &&
            full &&
            decideReplace({
              stream: stream.stream,
              coverageStrategy: stream.coverage_strategy,
              semantics: stream.semantics,
              outcome,
              streamMode: declarations[stream.stream]!.mode,
              coveredStreams: plan.covered,
              provenFullStreams: plan.provenFull,
            });
          statements.push({
            sql: "UPDATE run_streams SET decision = ?, reason = ?, replace = ?, full_read = ?, publication_state = ?, publication_reason = ? WHERE run_id = ? AND stream = ?",
            params: [
              decision.kind,
              "reason" in decision ? decision.reason : null,
              replace ? 1 : 0,
              full ? 1 : 0,
              // Accepted work waits for a publication; refused work never gets one.
              accepted ? "pending" : "superseded",
              "reason" in decision ? decision.reason : null,
              runId,
              stream.stream,
            ],
          });
          if (!accepted) {
            results[stream.stream] = { state: "discarded" };
            continue;
          }
          // A run that admitted its batches has its upserts in `records` already,
          // except a stream with rows staged and not admitted. Admitted upserts
          // of an uncovered stream stay: publish while collecting shows rows
          // before the run ends. Singleton upserts always wait for end.
          // Held rows can reach end after another device deleted a key.
          if (keepUpserts && run.admitting === 1 && stream.unadmitted === 1)
            lateAdmission = true;
          if (
            keepUpserts &&
            (run.admitting !== 1 ||
              stream.unadmitted === 1 ||
              stream.coverage_strategy === "singleton_presence")
          )
            statements.push({
              sql: `INSERT INTO incoming (op, stream, pk_hash, record_key, stamp_o, stamp_r, body, body_sha256, first_o)
              SELECT ?, stream, pk_hash, record_key, ?, ?, body, body_sha256, ?
                FROM run_rows rr WHERE run_id = ? AND stream = ? AND op = 'upsert'
                  AND (? OR NOT EXISTS (${NEWER_TOMBSTONE}))`,
              params: [
                op,
                run.o,
                runId,
                run.o,
                runId,
                stream.stream,
                isCovered ? 1 : 0,
                ...newerTombstoneParams(run.connection_id, run.o, runId),
              ],
            });
          if (isCovered && skipZeroDeletes && stream.deletes === 0)
            zeroDeleteStreams.push(stream.stream);
          else if (isCovered)
            statements.push(
              ...deleteRunRecords(
                run.connection_id,
                stream.stream,
                runId,
                run.o,
                before!.seq,
              ),
              ...tombstoneRunDeletes(
                run.connection_id,
                stream.stream,
                runId,
                run.o,
                deps.publishWhileCollecting === true,
              ),
            );
          // A proven full inventory can publish a head even with zero rows.
          queued ||= kept > 0 || plan.provenFull.includes(stream.stream);
          const nextVersion =
            stream.floor_version === null ||
            compareConnectorVersions(profile.version, stream.floor_version) ===
              "higher"
              ? profile.version
              : stream.floor_version;
          const newer =
            stream.floor_o === null ||
            run.o > stream.floor_o ||
            (run.o === stream.floor_o &&
              (stream.floor_r === null || runId > stream.floor_r));
          statements.push({
            sql: "UPDATE stream_state SET floor_version = ?, floor_o = ?, floor_r = ? WHERE connection_id = ? AND stream = ?",
            params: [
              nextVersion,
              newer ? run.o : stream.floor_o,
              newer ? runId : stream.floor_r,
              run.connection_id,
              stream.stream,
            ],
          });
          if (decision.kind === "deferred") {
            results[stream.stream] = { state: "pending" };
          } else {
            const complete = retry
              ? stream.complete === 1
              : decision.head.complete;
            statements.push({
              sql: `UPDATE stream_state SET primary_key = ?, profile_key = ?, profile_version = ?, complete = ?
                    WHERE connection_id = ? AND stream = ?`,
              params: [
                JSON.stringify(decision.head.primaryKey),
                decision.head.profile.key,
                decision.head.profile.version,
                complete ? 1 : 0,
                run.connection_id,
                stream.stream,
              ],
            });
            if (
              run.generation === null &&
              complete &&
              stream.seed !== "unresolved"
            )
              stageable.add(stream.stream);
            results[stream.stream] =
              run.generation === null
                ? { state: "pending" }
                : {
                    state: decision.kind === "noop" ? "noop" : "committed",
                    generation: run.generation,
                    complete,
                  };
          }
        }
        // A later batch of the run wins over an earlier one admitted before.
        if (lateAdmission)
          statements.push(
            replaceOwnRunRows(op, run.connection_id, runId, run.o),
          );
        statements.push(...mergeIncoming(op, run.connection_id));
        let candidate = plan.candidate;
        if (raw) {
          const dependencies = Object.entries(declarations).map(
            ([name, d]) => [name, d.stateParents ?? []] as const,
          );
          const blocked = new Set(
            streams
              .filter((stream) =>
                run.generation === null
                  ? !stageable.has(stream.stream)
                  : checkpointDecision({
                      target: run.generation,
                      streams: Object.fromEntries([
                        [stream.stream, results[stream.stream]!],
                      ]),
                      control:
                        connection.control_state === "active"
                          ? {
                              kind: "active",
                              generation: connection.generation,
                            }
                          : { kind: "absent" },
                      seedReceiptsPending: stream.seed === "unresolved",
                    }).kind !== "save",
              )
              .map((stream) => stream.stream),
          );
          // A refused/deferred child is just as unsafe for its parent's cursor
          // as a child held by the source. Reapply both dependency directions.
          blockUpward(blocked, dependencies);
          const eligible = new Set(
            Object.keys(candidate).filter(
              (name) => plan.covered.includes(name) && !blocked.has(name),
            ),
          );
          pruneDownward(eligible, dependencies);
          candidate = Object.fromEntries(
            Object.entries(candidate).filter(([name]) => eligible.has(name)),
          );
        }
        const refused = Object.keys(results).filter(
          (stream) => results[stream]!.state === "discarded",
        );
        let stored =
          connection.checkpoint === null
            ? null
            : (JSON.parse(connection.checkpoint) as Record<string, unknown>);
        // A cursor says how far one account was read. A host may learn the
        // account only as the run ends, so the run can have started from
        // another account's cursor, or from one of unknown account. Its records
        // are kept, but the cursor it came to would hide what this account had
        // before it: the entry goes, the next run reads whole, and the account
        // is owed a whole read. Until it has one, another account's whole read
        // keeps no cursor either, or two accounts in turn would each time leave
        // this one to start from the other's.
        const notOurs = new Set(
          streams
            .filter((stream) => {
              if (conflict) return true;
              if (stream.full_read !== 1)
                return (
                  account !== null &&
                  stored !== null &&
                  Object.hasOwn(stored, stream.stream) &&
                  stream.cursor_account !== account
                );
              return (
                run.account === null &&
                stream.cursor_owed !== null &&
                stream.cursor_owed !== account
              );
            })
            .map((stream) => stream.stream),
        );
        if (notOurs.size > 0) {
          // A parent's cursor claims its children's rows, and a child is read
          // through its parents: they go together.
          blockUpward(notOurs, stateDependencies);
          blockDownward(notOurs, stateDependencies);
          const keep = <T>(entries: Record<string, T>): Record<string, T> =>
            Object.fromEntries(
              Object.entries(entries).filter(([name]) => !notOurs.has(name)),
            );
          candidate = keep(candidate);
          if (stored !== null) {
            stored = keep(stored);
            statements.push({
              sql: "UPDATE connections SET checkpoint = ? WHERE connection_id = ?",
              params: [JSON.stringify(stored), run.connection_id],
            });
          }
          const owed = conflict ? endAccount : account;
          for (const name of notOurs)
            statements.push(cursorDropped(run.connection_id, name, owed));
        }
        // Partial retries save the same dependency-safe candidate as an
        // all-pending retry, including finished streams' committed progress.
        const retryCheckpoint =
          retry ||
          (outcome === "partial" &&
            req.finish === "completed" &&
            retryableSkip);
        let retryCanSave = retryCheckpoint;
        if (retryCheckpoint && refused.length > 0) {
          // Cursors are opaque: only unchanged or absent refused-stream entries
          // prove that this candidate carries no progress for refused rows.
          retryCanSave =
            refused.length < streams.length &&
            refused.every(
              (stream) =>
                !Object.prototype.hasOwnProperty.call(candidate, stream) ||
                JSON.stringify(candidate[stream]) ===
                  JSON.stringify(stored?.[stream]),
            );
        }
        const canSave =
          retryCanSave ||
          (outcome === "succeeded" &&
            run.generation === null &&
            streams.every((stream) => stageable.has(stream.stream))) ||
          (outcome === "succeeded" &&
            run.generation !== null &&
            checkpointDecision({
              target: run.generation,
              streams: results,
              control:
                connection.control_state === "active"
                  ? { kind: "active", generation: connection.generation }
                  : { kind: "absent" },
              seedReceiptsPending: streams.some(
                (stream) => stream.seed === "unresolved",
              ),
            }).kind === "save");
        const saved = raw
          ? req.finish === "completed" && Object.keys(candidate).length > 0
          : canSave;
        if (saved) {
          // A refused stream's rows are dropped, so its entry stays as it was,
          // and so does every entry that reads through it (its state parents,
          // transitively), which claims those rows too. A child whose parent
          // keeps its old entry keeps its own.
          const dependencies = Object.entries(declarations).map(
            ([name, d]) => [name, d.stateParents ?? []] as const,
          );
          const blocked = new Set(refused);
          // The legacy retry exception only carries record-free job tokens.
          // Use the staged rows as well as the host's end observations.
          for (const stream of streams) {
            if (
              !covered.has(stream.stream) &&
              (stream.upserts > 0 || stream.deletes > 0)
            )
              blocked.add(stream.stream);
          }
          blockUpward(blocked, dependencies);
          const kept = new Set(
            Object.keys(candidate).filter((name) => !blocked.has(name)),
          );
          pruneDownward(kept, dependencies);
          candidate = Object.fromEntries(
            Object.entries(candidate).filter(([name]) => kept.has(name)),
          );
          // A stream the plan held back keeps the cursor it had. A run with no
          // generation yet has no committed rows: its cursor only waits to
          // travel, and the checkpoint takes it once the publication carries
          // it. A retryable partial run is no exception: the next begin reads
          // the checkpoint before any publication has carried these rows.
          if (run.generation !== null)
            statements.push({
              sql: "UPDATE connections SET checkpoint = ? WHERE connection_id = ?",
              params: [
                JSON.stringify({ ...stored, ...candidate }),
                run.connection_id,
              ],
            });
          // An entry this run changed waits to travel in the log. One it left
          // as it was says nothing new.
          const descendants = stateDescendants(
            Object.fromEntries(
              Object.entries(declarations).map(([name, d]) => [
                name,
                d.stateParents ?? [],
              ]),
            ),
          );
          statements.push(
            ...Object.keys(candidate).map((name) =>
              cursorOwned(run.connection_id, name, account),
            ),
            ...Object.entries(candidate)
              .filter(
                ([name, state]) =>
                  !(
                    stored !== null &&
                    Object.prototype.hasOwnProperty.call(stored, name) &&
                    JSON.stringify(stored[name]) === JSON.stringify(state)
                  ),
              )
              .map(([name, state]) =>
                cursorSaved(
                  run.connection_id,
                  name,
                  state,
                  run.artifact_version,
                  descendants[name] ?? [],
                ),
              ),
          );
        }
        const acceptedCovered = raw
          ? plan.covered.filter((name) => results[name]?.state !== "discarded")
          : plan.covered;
        const receiptPlan = raw
          ? {
              ...plan,
              covered: acceptedCovered,
              unconfirmed:
                plan.unconfirmed ||
                (plan.covered.length > 0 && acceptedCovered.length === 0),
              provenFull: plan.provenFull.filter((name) =>
                acceptedCovered.includes(name),
              ),
              outcome:
                acceptedCovered.length < plan.covered.length
                  ? acceptedCovered.length > 0
                    ? ("partial" as const)
                    : ("failed" as const)
                  : plan.outcome,
              streamStatus: Object.fromEntries(
                Object.keys(req.streams).map((name) => [
                  name,
                  acceptedCovered.includes(name)
                    ? ("succeeded" as const)
                    : ("held" as const),
                ]),
              ),
            }
          : plan;
        // Uncovered streams whose upserts this end merged (refused ones are
        // dropped). A stream whose every upsert a newer delete shadowed saved
        // nothing, so it is not kept.
        const keptStreams = streams
          .filter(
            (stream) =>
              keepUnfinished(stream) &&
              stream.unshadowed_upsert === 1 &&
              results[stream.stream]?.state !== "discarded",
          )
          .map((stream) => stream.stream);
        // Stored rows mean the run saved part of its data: a partial run, not
        // a failed or unconfirmed one. Only the reply changes; the decisions
        // above used the plan's outcome.
        const keptReceiptPlan =
          keptStreams.length === 0
            ? receiptPlan
            : {
                ...receiptPlan,
                unconfirmed: false,
                outcome:
                  receiptPlan.outcome === "failed"
                    ? ("partial" as const)
                    : receiptPlan.outcome,
              };
        const response = answer(
          keptReceiptPlan,
          queued ? "queued" : saved ? "checkpoint_only" : "no_checkpoint",
          updateRequired,
          keptStreams,
        );
        statements.push(...cleanup(response));
        // Counts above are a planning hint. Intake does not use the connection
        // queue, so prove zero again INSIDE the merge transaction before omitting
        // delete work. A raced delete rolls back everything and replans once,
        // with the skip disabled. No driver-specific transaction API is needed.
        const deleteCheck: SqlStatement[] =
          zeroDeleteStreams.length === 0
            ? []
            : [
                {
                  sql: "CREATE TEMP TABLE run_end_delete_check(ok INTEGER CONSTRAINT run_end_delete_count_changed CHECK(ok=1))",
                },
                ...zeroDeleteStreams.map((stream) => ({
                  sql: "INSERT INTO run_end_delete_check SELECT NOT EXISTS(SELECT 1 FROM run_rows WHERE run_id=? AND stream=? AND op='delete')",
                  params: [runId, stream],
                })),
                { sql: "DROP TABLE run_end_delete_check" },
              ];
        const intentCheck: SqlStatement[] = [
          {
            sql: "CREATE TEMP TABLE run_end_intent_check(ok INTEGER CONSTRAINT run_end_delete_intent CHECK(ok=1))",
          },
          {
            sql: `INSERT INTO run_end_intent_check SELECT EXISTS(
              SELECT 1 FROM runs r WHERE r.run_id=? AND r.delete_connector IS NOT NULL
              AND r.delete_epoch=COALESCE((SELECT epoch FROM connector_delete_epochs e WHERE e.connector=r.delete_connector),0)) AND NOT EXISTS(
              SELECT 1 FROM delete_intents d JOIN connections c ON c.connector=d.connector
              WHERE c.connection_id=?)`,
            params: [runId, run.connection_id],
          },
          { sql: "DROP TABLE run_end_intent_check" },
        ];
        const commitStartedAt = Date.now();
        try {
          await db.batch(
            withOrigin("local", [
              ...intentCheck,
              ...deleteCheck,
              ...statements,
            ]),
          );
        } catch (error) {
          if (
            error instanceof Error &&
            error.message.includes(
              "CHECK constraint failed: run_end_delete_intent",
            )
          )
            return settleFence(
              streams.map(({ stream }) => ({
                stream,
                trip: "control_deleted",
              })),
            );
          if (
            skipZeroDeletes &&
            error instanceof Error &&
            error.message.includes(
              "CHECK constraint failed: run_end_delete_count_changed",
            )
          )
            return complete(false);
          throw error;
        } finally {
          try {
            db.recordRunEndCommit?.(commitStartedAt, Date.now());
          } catch {
            // An optional host diagnostic cannot change end settlement.
          }
        }
        announceRecordsCommitted(deps);
        return response;
      },
    );
  };
  return {
    end: (runId, body) => finish(runId, body),
    async abort(runId, reason) {
      await finish(runId, undefined, reason);
    },
    async orphans() {
      const rows = await db.query<{ run_id: string }>(
        "SELECT run_id FROM runs WHERE state = 'collecting' ORDER BY o, run_id",
      );
      return rows.map((row) => row.run_id);
    },
    async endOrphans(ids) {
      const left: string[] = [];
      for (const runId of ids) {
        try {
          await finish(runId, undefined, "failed");
        } catch (error) {
          // Gone (deleted) or already ended: nothing left to end.
          if (error instanceof RunIntakeError && error.code === "gone")
            continue;
          left.push(runId);
          deps.logger.warn(
            { runId, error: String(error) },
            "could not end an orphaned run",
          );
        }
      }
      return left;
    },
  };
}
