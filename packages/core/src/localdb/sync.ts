import { connectionUsesReplication } from "./log-cutover-state.js";
import {
  createSeedReplicationLifetime,
  discoverReplicationCutovers,
  resumeSeedAttempts,
} from "./log-cutover.js";
import { createMoveOffers } from "./log-move-offers.js";
import { custodyInventoryIn } from "./log-custody-inventory.js";
import type { SeedReplicationLifetime } from "./replication-host.js";
import { localAcceptedRevision } from "./log-accepted-read.js";
import { adoptHeldGroup } from "./log-attempt.js";
import type { StreamLogSlot } from "./log-replication-evidence.js";
import { publishLog } from "./log-publish.js";
import { suppressOwnerRecord } from "./log-owner-suppression.js";
import { createOwnerRecordQuery, type OwnerRecord } from "./log-preview.js";
import {
  createStreamScopeResolver,
  manifestSourceStreams,
  type SourceStreamDeclaration,
} from "../stream-sync-read/scope-resolution.js";
import type { LegacyRetirePipelinePorts } from "./legacy-retire-pipeline.js";
import { createAccessActivity } from "../logging/activity-stream.js";
import { isReservedSystemConnector } from "../policy/reserved-scopes.js";
import type {
  DeltaApplyResult,
  RegistryChangeDelta,
  StreamSyncFiles,
} from "../stream-sync/ports.js";
import { applyRegistryDelta } from "./delta-apply.js";
import { captureDeleteEpochs } from "./delete-epoch.js";
import {
  readBeginReceipt,
  readEndReceipt,
  readPublicationStatus,
} from "./run-receipts.js";
import { createGrantHistory } from "./query.js";
import { sourceRecordReader } from "./source-record-reader.js";
import {
  createLinkedRecordQuery,
  linkRecordGetter,
  type ConnectionLink,
} from "./connection-link.js";
import {
  RunIntakeError,
  type ResolveArtifact,
  type RunIntake,
} from "../stream-sync/intake.js";
import { applyConnection } from "./device-apply.js";
import type { ApplyOutcome } from "./apply.js";
import {
  LogObservationChanged,
  outcomesAreCurrent,
} from "./log-observation.js";
import { bootstrapConnections } from "./bootstrap.js";
import { createBlobStore, type BlobStore } from "./blobs.js";
import {
  drainReplicationAttempts,
  runCycle,
  runPublish,
  runPublishConnection,
  syncConnection,
  type CycleReport,
  type CycleScope,
} from "./cycle.js";
import {
  createConnectionDeleter,
  RESUME_RETRY_FIRST_MS,
  RESUME_RETRY_MAX_MS,
  type ConnectionDeleter,
  type PendingDelete,
} from "./delete.js";
import {
  INTERRUPTED_PUBLICATION_PENDING,
  pendingInterruptedRuns,
  resolveInterruptedPublication,
} from "./log-publish-interrupted.js";
import type { LocalSyncDeps } from "./deps.js";
import {
  eraseDeletedConnectionLogs,
  retainedPiecesIn,
  type LogErasurePorts,
} from "./log-erase.js";
import { readerOf } from "./driver.js";
import { commitLocalHeads } from "./local-head-commit.js";
import {
  READABLE_STREAM_STATE,
  acceptedRecordMode,
  LOCAL_REPLICATION_VISIBLE_HEADS,
} from "./local-heads.js";
import { effectiveControl } from "./read-selection.js";
import { createLocalHistory, type LocalHistory } from "./history.js";
import { createCollectionResults } from "./collection-results.js";
import { createLocalListing, type LocalListing } from "./listing.js";
import {
  createCutoverRecordQuery,
  createRecordQuery,
  type RecordQuery,
} from "./query.js";
import { createLocalResolver } from "./device-resolve.js";
import type { LocalResolver, AliasScopes, AliasTargets } from "./resolve.js";
import type { LegacyDeletePorts } from "./legacy-delete.js";
import {
  createLegacyRetirer,
  type LegacyRetirer,
} from "./legacy-retire-intent.js";
import {
  closeCompactionMaintenance,
  maintainCompactions,
} from "./log-compact.js";
import { logPublicationInFlight } from "./log-publish.js";
import { onConnectionPurged } from "./purge.js";
import { ELIGIBLE_CHANGE, PENDING_RUN } from "./publication-work.js";
import { createRunEndStore } from "./run-end.js";
import { RUN_OWNS_CONNECTION_LIFETIME } from "./run-generation-guard.js";
import {
  shareBackgroundWaitBudget,
  startBackgroundPhase,
  type BackgroundWaitBudget,
  type SaveWorkAdmission,
} from "./save-work-admission.js";
import { lookupExactRunPublication } from "./exact-run-publication.js";
import { createRunIntakeStore } from "./run-intake.js";
import {
  createOwnerRecordDelete,
  type OwnerRecordDeleteDeps,
} from "./owner-delete.js";

/**
 * The one facade a host holds for a switched owner's stream sync on the
 * database. Node bootstrap and Lite sync build it from deps
 * and wire its parts to the existing routes; nothing else reaches the modules.
 */
export interface LocalSync {
  readonly intake: RunIntake;
  readonly accessActivity: ReturnType<typeof createAccessActivity>;
  readonly deleter: ConnectionDeleter;
  /**
   * Retires a connector's legacy copy alone, behind its own intent
   * (`legacy-retire-intent.ts`): the connection and its stream are not touched.
   */
  readonly legacyRetirer: LegacyRetirer;
  readonly resolver: LocalResolver;
  readonly listing: LocalListing;
  readonly query: RecordQuery;
  readonly ownerRecords: ReturnType<typeof createOwnerRecordQuery>;
  readonly seedReplicationLifetime: SeedReplicationLifetime;
  /** Repay attempts on a reopened writer. Pass the current leader fence
   * when ownership can change without closing the underlying database. */
  drainReplicationAttempts(assertLive?: () => Promise<unknown>): Promise<void>;
  reviveReplication(slot: StreamLogSlot, attemptId: string): Promise<boolean>;
  recordsFor(link: ConnectionLink): RecordQuery;
  ownerRecordsFor(link: ConnectionLink): {
    getRecord(
      input: Parameters<RecordQuery["getRecord"]>[0],
    ): Promise<OwnerRecord | null>;
    listRecords: ReturnType<typeof createGrantHistory>;
  };
  changesFor(link: ConnectionLink): ReturnType<typeof createGrantHistory>;
  recordsForSource(
    input: Parameters<typeof sourceRecordReader>[2],
  ): ReturnType<typeof sourceRecordReader>;
  /**
   * The owner's §8 record delete on this switched account, written as a run
   * so it reaches every device (owner-delete.ts).
   */
  ownerRecordDelete(
    link: ConnectionLink,
    artifactDigestFor: OwnerRecordDeleteDeps["artifactDigestFor"],
  ): ReturnType<typeof createOwnerRecordDelete>;
  readonly history: LocalHistory;
  /** What connections here declare: the one source both hosts read it from. */
  readonly declarations: {
    /**
     * The streams a connector has here: those of its active connections that
     * are not deleted, read from the synced stream state, so a device that
     * only synced answers as one that wrote.
     */
    streamsOf(connector: string): Promise<readonly string[]>;
    /** Connectors with an active connection in this database. */
    connectors(): Promise<readonly string[]>;
  };
  readonly blobs: BlobStore;
  /** The host runs with cloud sync off (`localOnly`): nothing publishes. */
  readonly localOnly: boolean;
  /**
   * With cloud sync off, make what finished runs and imports stored readable
   * here (`local-heads.ts`). Uses this database alone: no registry, no
   * storage. Does nothing on a host that syncs, whose publishes do this.
   */
  commitLocally(): Promise<void>;
  hasPendingPublication(budget?: BackgroundWaitBudget): Promise<boolean>;
  /** `/sync/trigger` and the timer: C.4 order, apply then publish. */
  cycle(
    scope?: CycleScope,
    budget?: BackgroundWaitBudget,
  ): Promise<CycleReport>;
  /** Publish pending work across the account, with a full cycle as fallback. */
  publish(awaited?: readonly string[]): Promise<CycleReport>;
  /** Publish the connection of a durably ended run. */
  publishRun(runId: string): Promise<CycleReport>;
  /** Apply remote logs without publishing (download hook). */
  apply(budget?: BackgroundWaitBudget): Promise<void>;
  /**
   * Apply a change delta without the cycle's registry reads, or say that a
   * cycle must run (`applyRegistryDelta`). The host serializes answers and
   * advances its cursor only after this promise or that cycle completes.
   */
  captureDeltaEpochs(): Promise<ReadonlyMap<string, number>>;
  applyDelta(
    delta: RegistryChangeDelta,
    epochs?: ReadonlyMap<string, number>,
    budget?: BackgroundWaitBudget,
  ): Promise<DeltaApplyResult>;
  /** `/sync/file/:id`: apply and publish that connection, then read. */
  syncConnection(
    connectionId: string,
  ): Promise<CycleReport["connections"][number]>;
  close(): Promise<void>;
}

export function createLocalSync(
  deps: LocalSyncDeps,
  options: {
    readonly aliasScopes?: AliasScopes;
    /** Admission for new account-wide work before taking a connection queue. */
    readonly saveWorkAdmission?: SaveWorkAdmission;
    readonly aliasTargets?: AliasTargets;
    readonly streamScopeManifests?: () => readonly string[];
    readonly streamScopeDeclarations?: readonly SourceStreamDeclaration[];
    /** A file space for the bodies of windowed aliases (`projectAlias`). */
    readonly aliasSpool?: StreamSyncFiles;
    readonly resolveArtifact: ResolveArtifact;
    /**
     * Cloud sync is off, so no cycle of this process publishes. A run's end
     * then commits the run's streams for this device's own readers. The work
     * stays unpublished: a later start with sync on publishes all of it.
     */
    readonly localOnly?: boolean;
    readonly eraseLegacy?: (connector: string) => Promise<void>;
    /**
     * The host's ports for erasing a deleted connection's log objects from
     * storage (`log-erase.ts`). Read when an erasure runs, so a host that
     * builds them after this sync can pass them late; `undefined` (a host
     * that cannot delete from storage) erases nothing.
     */
    readonly erasure?: () => LogErasurePorts | undefined;
    /**
     * The host's ports for retiring a deleted connection's legacy copy at the
     * gateway and in storage (`legacy-delete.ts`). Read when the stage runs,
     * like `erasure`; `undefined` (a host that cannot) retires nothing and the
     * delete status says another device must.
     */
    readonly legacyDelete?: () => LegacyDeletePorts | undefined;
    /** Standalone retirement, composed from its own transport and row leaves. */
    readonly legacyRetire?: () => LegacyRetirePipelinePorts | undefined;
    /**
     * The host's write authority for a legacy retirement; false while a
     * registration is held. Absent or undefined: not ready.
     */
    readonly legacyWriteReady?: () => boolean;
    readonly deleting?: (connector: string) => boolean | Promise<boolean>;
    readonly currentLease?: () => string | null;
    /** Waits between resumes of a delete that keeps failing (tests shorten). */
    readonly deleteRetryMs?: { readonly first: number; readonly max: number };
  },
): LocalSync {
  const admission = options.saveWorkAdmission;
  const background = <Result>(
    work: (accountDeps: LocalSyncDeps) => Promise<Result>,
    budget?: BackgroundWaitBudget,
  ): Promise<Result> => {
    const admit = shareBackgroundWaitBudget(admission?.background, budget);
    const accountDeps = admit ? { ...deps, admitBackgroundPhase: admit } : deps;
    return startBackgroundPhase(admit, () => work(accountDeps));
  };
  const retryFirst = options.deleteRetryMs?.first ?? RESUME_RETRY_FIRST_MS;
  const retryMax = options.deleteRetryMs?.max ?? RESUME_RETRY_MAX_MS;
  let intakeStore: ReturnType<typeof createRunIntakeStore> | undefined;
  const intake = () => (intakeStore ??= createRunIntakeStore(deps));
  const endStore = createRunEndStore(deps);
  const accessActivity = createAccessActivity(deps);
  const bindings = new Map<
    string,
    { readonly connector: string; readonly leaseId: string | null }
  >();
  const checkBinding = async (binding: {
    readonly connector: string;
    readonly leaseId: string | null;
  }) => {
    if (options.currentLease && options.currentLease() !== binding.leaseId) {
      throw new RunIntakeError("lease_lost");
    }
    if (await options.deleting?.(binding.connector)) {
      throw new RunIntakeError("connection_busy");
    }
  };
  // Runs live in `bindings`, which dies with the process: whatever the database
  // still holds as `collecting` when this sync starts has no one to end it. The
  // list is read once, before any run of this sync can begin, and only those
  // runs are ever ended here: a read at a later begin would also return live
  // runs. `begin` waits for the sweep. A run it could not end is retried at the
  // next `begin`; a failed read of the list fails `begin`, since without it no
  // run could be told from an orphan.
  let orphans: readonly string[] | undefined;
  let sweeping: Promise<void> = Promise.resolve();
  const sweepOnce = (): Promise<void> => {
    const sweep = sweeping.then(async () => {
      orphans ??= await endStore.orphans();
      if (orphans.length > 0) orphans = await endStore.endOrphans(orphans);
    });
    sweeping = sweep.catch(() => {});
    return sweep;
  };
  sweepOnce().catch((error) =>
    deps.logger.warn({ error: String(error) }, "orphaned-run sweep failed"),
  );
  const localOnly = options.localOnly === true;
  let localHeadsCommitted = false;
  let committingLocally: Promise<void> = Promise.resolve();
  let queuedLocally: Promise<void> | undefined;
  // One commit at a time. A call made while one waits to start shares it: that
  // one reads the database after every caller's own write.
  const commitLocally = (): Promise<void> => {
    if (!localOnly || closed) return Promise.resolve();
    if (queuedLocally) return queuedLocally;
    const commit = committingLocally.then(async () => {
      queuedLocally = undefined;
      await commitLocalHeads(deps.db);
      localHeadsCommitted = true;
    });
    queuedLocally = commit;
    committingLocally = commit.catch(() => undefined);
    return commit;
  };
  // The run's rows are durable whatever happens here, so a failure must not
  // fail its end: the next end or the next start commits the same heads.
  const commitEndedRun = () =>
    commitLocally().catch((error: unknown) =>
      deps.logger.warn(
        { error: String(error) },
        "stream sync: a finished run is stored but could not be made readable",
      ),
    );
  const checkRun = async (runId: string) => {
    const binding = bindings.get(runId);
    if (!binding) throw new RunIntakeError("gone");
    await checkBinding(binding);
  };
  const runIntake: RunIntake = {
    ...(admission && { prioritizeSave: admission.foreground }),
    async begin(runId, req) {
      if (
        !req ||
        !req.owner ||
        typeof req.owner.address !== "string" ||
        !/^0x[0-9a-fA-F]{40}$/.test(req.owner.address)
      ) {
        throw new RunIntakeError("invalid_request");
      }
      if (req.owner.address.toLowerCase() !== deps.ownerAddress.toLowerCase()) {
        throw new RunIntakeError("owner_mismatch");
      }
      if (isReservedSystemConnector(req.connector))
        throw new RunIntakeError(
          "invalid_request",
          "reserved system connector",
        );
      await sweepOnce();
      const receipt = await readBeginReceipt(deps.db, runId, req);
      if (receipt) return receipt;
      const binding = {
        connector: req.connector,
        leaseId: req.owner.leaseId,
      };
      await checkBinding(binding);
      const declarations = await options.resolveArtifact(req.artifactDigest);
      if (!declarations) throw new RunIntakeError("unknown_artifact");
      // Artifact resolution can yield while the owner changes the write lease.
      await checkBinding(binding);
      // An unfinished delete fences every run. Try to finish it first; if it
      // cannot finish, say so, so the host can show why the connection waits.
      const unfinished = await deps.db.query(
        "SELECT 1 FROM delete_intents WHERE connector=?",
        [req.connector],
      );
      if (req.connect === true || unfinished.length > 0) {
        const stuck = await deletes().resumeDelete(req.connector);
        kickRetryLoop();
        await checkBinding(binding);
        if (stuck)
          throw new RunIntakeError(
            "delete_pending",
            "delete_pending",
            undefined,
            stuck.why,
          );
      }
      const response = await intake().begin(runId, req, declarations);
      if (response.status === "collecting") bindings.set(runId, binding);
      return response;
    },
    async batch(runId, req) {
      await checkRun(runId);
      return intake().batch(runId, req);
    },
    async end(runId, req, originalBytes) {
      const receipt = await readEndReceipt(deps.db, runId);
      if (receipt) {
        await commitEndedRun();
        return { ...receipt, stuck: false };
      }
      await checkRun(runId);
      // The store owns the atomic merge/checkpoint rule, including retry_pending.
      const result = await endStore.end(runId, req, originalBytes);
      bindings.delete(runId);
      await commitEndedRun();
      return { ...result, stuck: false };
    },
    async abort(runId, reason) {
      await checkRun(runId);
      await endStore.abort(runId, reason);
      bindings.delete(runId);
    },
    checkpoint(connector) {
      return intake().checkpoint(connector);
    },
    exactRunPublication: (identity, signal) =>
      lookupExactRunPublication(deps, identity, signal),
    async publicationStatus(runId, binding) {
      if (
        binding?.owner !== undefined &&
        binding.owner.toLowerCase() !== deps.ownerAddress.toLowerCase()
      ) {
        throw new RunIntakeError("owner_mismatch");
      }
      return readPublicationStatus(readerOf(deps.db), runId, {
        connector: binding?.connector,
      });
    },
  };
  const finalized = deps.replication !== undefined;
  const query = createRecordQuery(deps.db, finalized);
  const readMode = (id: string) => connectionUsesReplication(deps, id);
  const grantMode = async (id: string, stream?: string) => {
    if (finalized) return acceptedRecordMode(readerOf(deps.db), id, stream);
    if (!(await readMode(id))) return false;
    return deps.cutover
      ? acceptedRecordMode(readerOf(deps.db), id, stream)
      : true;
  };
  const ownerRecords = createOwnerRecordQuery(
    deps,
    createCutoverRecordQuery(readerOf(deps.db), async () => false),
  );
  const makeDeleter = () =>
    createConnectionDeleter(deps, {
      ...(options.eraseLegacy && { eraseLegacy: options.eraseLegacy }),
      ...(options.erasure && {
        eraseLogs: async (connector, signal, gate) => {
          const ports = options.erasure!();
          return ports
            ? eraseDeletedConnectionLogs(
                {
                  registry: deps.registry,
                  blobs: deps.blobs,
                  keys: deps.keys,
                  streamCrypto: deps.streamCrypto,
                  logger: deps.logger,
                  retained: retainedPiecesIn(deps.db),
                  custodyInventory: custodyInventoryIn(deps.db),
                  ...ports,
                },
                {
                  connector,
                  signal,
                  ...(gate && {
                    skipNamespaces: gate.skipNamespaces,
                    tombstones: gate.tombstones,
                  }),
                },
              )
            : {
                connections: [],
                pending: false,
                skipped: [],
                unavailable: true as const,
              };
        },
      }),
      ...(options.legacyDelete && { legacy: options.legacyDelete }),
      ...((options.erasure || options.legacyDelete) && {
        erasureFinality: () =>
          options.erasure?.()?.finality ?? options.legacyDelete?.()?.finality,
      }),
      // A request waits for the fence no longer than the loop waits to look
      // at a delete that has not landed.
      fenceWaitMs: retryFirst,
      discoveryRetryMaxMs: retryMax,
      // A connector's run or landing that ends asks the retry loop to look
      // again: a sibling still waiting on storage does not delay it.
      onRetryStateChange: () => kickRetryLoop(),
    });
  let deleteStore: ReturnType<typeof createConnectionDeleter> | undefined;
  const deletes = () => (deleteStore ??= makeDeleter());
  // A delete that cannot land, and an erasure that is not finished, are
  // retried here, with backoff, until done: finishing them must not wait for a
  // begin or a sync cycle to ask.
  //
  // One loop owns the retry timer and every marker that decides it
  // (`resumeFailed`, `owed`); the deleter owns the erasure queue and the sweep
  // flag. Nothing else writes them. An event (a request, a landing's or a run's
  // end, a purge, a status read, a run intake, the timer, a resume) only sets
  // `dirty` and kicks the loop, and never decides anything itself. A pass
  // re-reads what is owed from its sources: the intent rows (the durable fact
  // of an undelivered delete) and the deleter's queue. It ends, with no event
  // since it began, by deciding the timer once. An event that arrives while it
  // runs makes it run again, so no decision is ever made from a read that
  // an event has overtaken, and two passes never run at once.
  let retryTimer: ReturnType<typeof setTimeout> | undefined;
  let retryDelay = retryFirst;
  let closed = false;
  // Pass state, written only by the loop.
  // The last pass failed (a database read, say): what it did not get to is not
  // in memory, so the loop comes back until a pass that runs the work succeeds.
  let resumeFailed = false;
  // Work is owed as of the last pass.
  let owed = false;
  // Set by every event; cleared when a pass starts.
  let dirty = false;
  // A publish can resume local deletes. Account discovery runs on sync,
  // explicit recovery, or a retry timer carrying work from one of those.
  type DeleteWork = "local" | "discovery";
  let workDue: DeleteWork | undefined;
  interface Waiter {
    readonly done: (pending: readonly PendingDelete[]) => void;
    readonly fail: (error: unknown) => void;
  }
  let waiters: Waiter[] = [];
  let looping: Promise<void> | undefined;
  const stopInterrupted = new AbortController();
  const interrupted = new Map<
    string,
    ReturnType<typeof resolveInterruptedPublication>
  >();
  function resolveInterrupted(runId: string) {
    const running = interrupted.get(runId);
    if (running) return running;
    const flight = resolveInterruptedPublication(
      deps,
      runId,
      options.erasure ?? (() => undefined),
      AbortSignal.any([
        stopInterrupted.signal,
        AbortSignal.timeout(retryFirst),
      ]),
    ).finally(() => interrupted.delete(runId));
    interrupted.set(runId, flight);
    return flight;
  }

  const queuedInterrupted = new Map<
    string,
    ReturnType<typeof resolveInterruptedPublication>
  >();
  // A foreground retry shares work only after admission. Sharing a queued
  // background phase would make the save wait for its own hold to end.
  function resolveInterruptedInBackground(
    runId: string,
    admit = admission?.background,
  ) {
    const queued = queuedInterrupted.get(runId);
    if (queued) return queued;
    const flight = startBackgroundPhase(admit, () =>
      resolveInterrupted(runId),
    ).finally(() => {
      queuedInterrupted.delete(runId);
      if (!closed) kickRetryLoop();
    });
    queuedInterrupted.set(runId, flight);
    return flight;
  }

  /**
   * The only place the timer is armed or cleared: from the state the pass that
   * just ended left, with nothing having changed since (`dirty` is false), or
   * from `closed`, which only ever turns on.
   */
  const syncRetryTimer = () => {
    if (closed || !(resumeFailed || owed)) {
      if (retryTimer) clearTimeout(retryTimer);
      retryTimer = undefined;
      retryDelay = retryFirst;
      return;
    }
    if (retryTimer) return;
    const delay = retryDelay;
    retryDelay = Math.min(retryDelay * 2, retryMax);
    retryTimer = setTimeout(() => {
      retryTimer = undefined;
      kickRetryLoop("discovery");
    }, delay);
    retryTimer.unref?.();
  };
  const handled = <T>(runs: readonly Promise<T>[]) => {
    for (const run of runs) run.catch(() => undefined);
    return runs;
  };
  /** Resolves once no loop is running: every pass has ended and decided the timer. */
  const idle = async () => {
    while (looping) await looping;
  };
  /**
   * One pass: start the work if it is due, then read what is owed. The pass
   * never waits for the work it starts: a landing stuck at the registry, or an
   * erasure on slow storage, must not hold back a retry that is due. Each
   * start's end is an event that kicks the loop. A resume (`takers`) answers
   * once what it started has ended and the loop has gone idle, so the timer it
   * reads is the one decided after that work ended.
   */
  const retryPass = async (
    due: DeleteWork | undefined,
    takers: readonly Waiter[],
  ) => {
    let landings: readonly Promise<PendingDelete | null>[] = [];
    let erasures: readonly Promise<void>[] = [];
    try {
      if (!closed) {
        if (due) {
          // A handler goes on each run the moment it is returned, before any
          // later read is awaited: a run that fails while one is pending must
          // not be reported unhandled.
          landings = handled(await deletes().startDeletes());
          erasures = handled(
            await deletes().startErasures({ discover: due === "discovery" }),
          );
        }
        const pending = await pendingInterruptedRuns(deps.db);
        if (due)
          for (const runId of pending) {
            if (queuedInterrupted.has(runId)) continue;
            void resolveInterruptedInBackground(runId).catch(
              (error: unknown) => {
                if (!closed)
                  deps.logger.warn(
                    { error },
                    "stream sync: interrupted publication retry failed",
                  );
              },
            );
          }
        owed = (await deletes().retryOwed()) || pending.length > 0;
        if (due) resumeFailed = false;
      }
    } catch (error) {
      resumeFailed = true;
      if (takers.length > 0) {
        // A failed read must not let resume return before the runs it started.
        // Keep the scheduler itself free to handle unrelated work.
        void Promise.allSettled([...landings, ...erasures])
          .then(idle)
          .then(() => takers.forEach((taker) => taker.fail(error)));
      }
      return;
    }
    if (takers.length === 0) return;
    void Promise.all([
      Promise.allSettled(landings),
      Promise.allSettled(erasures),
    ])
      .then(async ([results, erased]) => {
        await idle();
        const rejected = [...results, ...erased].find(
          (outcome) => outcome.status === "rejected",
        );
        if (rejected?.status === "rejected") throw rejected.reason;
        return results.flatMap((outcome) =>
          outcome.status === "fulfilled" && outcome.value !== null
            ? [outcome.value]
            : [],
        );
      })
      .then(
        (pending) => takers.forEach((taker) => taker.done(pending)),
        (error) => takers.forEach((taker) => taker.fail(error)),
      );
  };
  const kickRetryLoop = (due?: DeleteWork) => {
    dirty = true;
    if (due === "discovery" || workDue === undefined) workDue = due;
    if (looping) return;
    looping = (async () => {
      try {
        for (;;) {
          dirty = false;
          const takers = waiters;
          waiters = [];
          const due = workDue;
          workDue = undefined;
          await retryPass(due, takers);
          if (!dirty) break;
        }
        syncRetryTimer();
      } catch (error) {
        // A pass catches its own failures; this is a bug. The loop must not
        // die with the timer unarmed and the failure unhandled.
        resumeFailed = true;
        syncRetryTimer();
        deps.logger.warn(
          { error: String(error) },
          "stream sync: the delete retry loop failed",
        );
      } finally {
        looping = undefined;
      }
    })();
  };
  /** Run the owed work now; answers with the deletes still not landed. */
  const resume = async () => {
    await deps.resumeSourceDeletes?.();
    return new Promise<readonly PendingDelete[]>((done, fail) => {
      waiters.push({ done, fail });
      deletes().noteDiscoveryOwed("startup");
      kickRetryLoop("discovery");
    });
  };
  // A connection purged here, by a delete made here or one adopted from
  // another device, may be erased from storage once its delete has settled;
  // the retry loop runs the erasure (and decides whether it is time).
  const stopHearingPurges =
    options.erasure || options.legacyDelete
      ? onConnectionPurged(deps.db, (purged) => {
          if (purged === null) deletes().noteSweepOwed();
          else
            deletes().noteSettled(
              purged.connector,
              purged.confirmed
                ? { ns: purged.ns, version: purged.controlVersion }
                : undefined,
            );
          kickRetryLoop();
        })
      : () => {};
  // Start recovery without holding unrelated connections. The apply and
  // publish paths check their own connector's durable intent before work.
  const kickDeletes = async (discover = false) => {
    if (discover) deletes().noteDiscoveryOwed("sync");
    const rows = await deps.db.query<{ connector: string }>(
      "SELECT connector FROM delete_intents ORDER BY connector",
    );
    if (rows.length || deletes().erasureOwed())
      kickRetryLoop(discover ? "discovery" : "local");
    return rows;
  };
  const deleter: ConnectionDeleter = {
    readConnectionLifetime: (connector) =>
      deletes().readConnectionLifetime(connector),
    async requestConnectionDelete(connector, request) {
      const result = await deletes().requestConnectionDelete(
        connector,
        request,
      );
      // Its landing runs in the background; look again whether it landed.
      kickRetryLoop();
      return result;
    },
    resumeDeletes: resume,
    deletesOwed: () => deletes().deletesOwed(),
    deleteStatusSnapshot: (connector) =>
      deletes().deleteStatusSnapshot(connector),
    async deleteStatus(connector) {
      const status = await deletes().deleteStatus(connector);
      // A status that found a newer delete owes its erasure: the retry loop
      // is what runs it, so the read that found the work asks it to look.
      kickRetryLoop();
      return status;
    },
    erasureOwed: () => deletes().erasureOwed(),
  };
  const legacyRetirer = createLegacyRetirer(deps, {
    ports: () => options.legacyRetire?.(),
    ...(options.legacyWriteReady && { writeReady: options.legacyWriteReady }),
    retryMs: { first: retryFirst, max: retryMax },
  });
  const declarations = options.streamScopeDeclarations ?? [];
  let knownDocuments: readonly string[] = [];
  let streamScopes = createStreamScopeResolver(declarations);
  function currentStreamScopes() {
    const documents = options.streamScopeManifests?.() ?? [];
    if (
      documents.length !== knownDocuments.length ||
      documents.some((document, index) => document !== knownDocuments[index])
    ) {
      knownDocuments = [...documents];
      const retained = documents.flatMap(
        (document) => manifestSourceStreams(document) ?? [],
      );
      streamScopes = createStreamScopeResolver([...declarations, ...retained]);
    }
    return streamScopes;
  }
  const listingDeps = {
    ...deps,
    streamScopes: currentStreamScopes,
    aliasScopes: options.aliasScopes,
    aliasTargets: options.aliasTargets,
    aliasSpool: options.aliasSpool,
    collectionResults: createCollectionResults(readerOf(deps.db)),
  };
  // Completion belongs to this owner/network database runtime, not a UI read.
  // A local listing (including an empty one) says nothing about remote data.
  let accountHydrated = false;
  const listing = createLocalListing(listingDeps);
  let closing: Promise<void> | undefined;
  const seedReplicationLifetime = createSeedReplicationLifetime(deps);
  const offer = deps.cutover?.activateConnection;
  const offerMoves =
    offer &&
    createMoveOffers({
      unmoved: async () =>
        (
          await deps.db.query<{ connection_id: string }>(
            `SELECT connection_id FROM connections c WHERE control_state='active'
              AND NOT EXISTS (SELECT 1 FROM log_cutovers WHERE lifetime=c.connection_id)`,
          )
        ).map((row) => row.connection_id),
      offer,
      seed: seedReplicationLifetime,
      now: deps.now,
      stopped: () => closed,
      onError: (connectionId, error) =>
        deps.logger.warn(
          { connectionId, error },
          "Stream Sync cutover offer failed",
        ),
    });
  let offering: Promise<void> | undefined;
  /** Not awaited by the sync: a move can upload a whole source. */
  const kickMoves = () => {
    if (!offerMoves || closed) return;
    offering = offerMoves().catch((error: unknown) =>
      deps.logger.warn({ error }, "Stream Sync cutover offers deferred"),
    );
  };
  const startup = pendingInterruptedRuns(deps.db)
    .then(
      (pending) => {
        if (pending.length && !closed) kickRetryLoop("local");
      },
      (error: unknown) =>
        deps.logger.warn(
          { error },
          "stream sync: interrupted publication startup failed",
        ),
    )
    .then(async () => {
      if (!deps.cutover || closed) return;
      await resumeSeedAttempts(deps);
      await discoverReplicationCutovers(deps);
      await offerMoves?.();
    })
    .catch((error: unknown) =>
      deps.logger.warn({ error }, "Stream Sync cutover startup deferred"),
    );
  return {
    intake: runIntake,
    hasPendingPublication: (budget) =>
      background(async () => {
        const rows = await deps.db.query(`SELECT 1 FROM system_stream_outbox
        UNION ALL SELECT 1 FROM log_attempts
        UNION ALL SELECT 1 FROM record_changes JOIN stream_state s
          ON s.connection_id=record_changes.connection_id AND s.stream=record_changes.stream
          WHERE record_changes.seq>s.publish_watermark AND ${ELIGIBLE_CHANGE}
        UNION ALL SELECT 1 FROM runs r JOIN run_streams rs ON rs.run_id=r.run_id
          WHERE ${PENDING_RUN}
        UNION ALL SELECT 1 FROM run_streams
          WHERE ${INTERRUPTED_PUBLICATION_PENDING} LIMIT 1`);
        return rows.length > 0;
      }, budget),
    accessActivity,
    deleter,
    legacyRetirer,
    resolver: createLocalResolver(deps, {
      query,
      aliasQuery: query,
      streamScopes: currentStreamScopes,
      aliasScopes: options.aliasScopes,
      aliasTargets: options.aliasTargets,
      aliasSpool: options.aliasSpool,
    }),
    listing: {
      ...listing,
      async status(options) {
        const status = await listing.status(options);
        // With sync off this database is the whole account as far as this
        // device goes: it is read once its own runs are, not once a cycle ran.
        return {
          ...status,
          accountHydrated: localOnly ? localHeadsCommitted : accountHydrated,
        };
      },
    },
    query: createCutoverRecordQuery(readerOf(deps.db), readMode),
    ownerRecords,
    seedReplicationLifetime,
    async drainReplicationAttempts(assertLive) {
      await drainReplicationAttempts(deps, async () => {
        if (closed) throw new RunIntakeError("lease_lost");
        await assertLive?.();
      });
    },
    async reviveReplication(slot, attemptId) {
      const id = await adoptHeldGroup(deps, slot, attemptId);
      if (!id) return false;
      await publishLog(deps, id);
      return true;
    },
    recordsFor: (link) =>
      createLinkedRecordQuery(
        readerOf(deps.db),
        link,
        grantMode,
        finalized || deps.cutover
          ? (id) => localAcceptedRevision(deps, [id])
          : undefined,
      ),
    ownerRecordsFor: (link) => ({
      getRecord: linkRecordGetter(
        readerOf(deps.db),
        link,
        ownerRecords.getRecord,
      ),
      listRecords: createGrantHistory(
        readerOf(deps.db),
        link,
        finalized ? "accepted" : false,
        undefined,
        finalized || deps.cutover ? ownerRecords.listingView : undefined,
      ),
    }),
    changesFor: (link) =>
      createGrantHistory(
        readerOf(deps.db),
        link,
        grantMode,
        finalized || deps.cutover
          ? (ids) => localAcceptedRevision(deps, ids)
          : undefined,
      ),
    recordsForSource: (input) =>
      sourceRecordReader(deps, currentStreamScopes, input),
    ownerRecordDelete: (link, artifactDigestFor) =>
      createOwnerRecordDelete(
        {
          db: readerOf(deps.db),
          intake: runIntake,
          ownerAddress: deps.ownerAddress,
          newRunId: deps.newOp,
          now: deps.now,
          dropUpgradeBackup: deps.dropUpgradeBackup,
          artifactDigestFor,
          ownerView: {
            usesReplication: readMode,
            getRecord: linkRecordGetter(
              readerOf(deps.db),
              link,
              ownerRecords.getRecord,
            ),
            suppress: (target, record) =>
              suppressOwnerRecord(deps, target, record),
          },
        },
        link,
      ),
    history: createLocalHistory(deps, {
      streamScopes: currentStreamScopes,
      aliasScopes: options.aliasScopes,
      aliasTargets: options.aliasTargets,
    }),
    declarations: {
      streamsOf: async (connector) =>
        isReservedSystemConnector(connector)
          ? []
          : finalized
            ? (
                await readerOf(deps.db).query<{ stream: string }>(
                  `SELECT DISTINCT h.stream FROM ${LOCAL_REPLICATION_VISIBLE_HEADS} h JOIN connections c
                ON c.connection_id=h.connection_id AND c.generation=h.generation
                WHERE c.connector=? AND ${effectiveControl("c")}='active' AND c.deleted_at IS NULL
                ORDER BY h.stream`,
                  [connector],
                )
              ).map((row) => row.stream)
            : // A stream whose delete floor reaches its head is `tombstoned` for
              // reads (read-selection.ts), unless a load of a newer head of this
              // generation has applied parts (`partialReadable`). One with no head
              // yet and no floor is mid first load.
              (
                await readerOf(deps.db).query<{ stream: string }>(
                  `SELECT DISTINCT s.stream FROM ${READABLE_STREAM_STATE} s
               JOIN connections c ON c.connection_id = s.connection_id
              WHERE c.connector = ? AND ${effectiveControl("c")} = 'active'
                AND c.deleted_at IS NULL
                AND (s.last_delete_version = 0
                     OR s.head_version > s.last_delete_version
                     OR EXISTS (SELECT 1 FROM stream_partial p
                                 WHERE p.connection_id = s.connection_id
                                   AND p.stream = s.stream
                                   AND p.generation = c.generation
                                   AND p.version > s.last_delete_version))
              ORDER BY s.stream`,
                  [connector],
                )
              ).map((row) => row.stream),
      connectors: async () =>
        (
          await readerOf(deps.db).query<{ connector: string }>(
            `SELECT DISTINCT connector FROM connections WHERE ${effectiveControl("connections")}='active' ORDER BY connector`,
          )
        )
          .map((row) => row.connector)
          .filter((connector) => !isReservedSystemConnector(connector)),
    },
    blobs: createBlobStore(deps),
    localOnly,
    commitLocally,
    cycle: (scope, budget) =>
      background(async (accountDeps) => {
        await kickDeletes(true);
        // A restart resumes an open legacy retirement from its intent row.
        await legacyRetirer.resume().catch((error: unknown) => {
          deps.logger.warn(
            { error },
            "stream sync: the legacy retirement sweep failed",
          );
        });
        const outcomes: ApplyOutcome[] = [];
        const report = await runCycle(
          accountDeps,
          scope,
          undefined,
          (outcome) => outcomes.push(outcome),
        );
        // Maintenance stages activity for a later publish. It must not delay
        // the early publish between a collection's admitted batch and its end.
        await startBackgroundPhase(
          accountDeps.admitBackgroundPhase,
          async () => {
            await accessActivity.drain();
            await accessActivity.prune();
            await accessActivity.project();
            await maintainCompactions(
              accountDeps,
              () =>
                logPublicationInFlight(deps) ||
                admission?.hasForeground() === true,
            );
          },
        );
        if (!outcomesAreCurrent(outcomes))
          return {
            ...report,
            cycleError: "Registry evidence changed before the cycle completed",
          };
        if (
          !scope &&
          outcomes.length === report.connections.length &&
          outcomes.every((outcome) => outcome.kind === "applied") &&
          report.cycleError === undefined &&
          report.connections.every((connection) => connection.error === null)
        )
          accountHydrated = true;
        if (!scope) kickMoves();
        return report;
      }, budget),
    publish: (awaited) =>
      background(async (accountDeps) => {
        await kickDeletes();
        const pendingRuns = await pendingInterruptedRuns(deps.db, awaited);
        const recoveries = await Promise.all(
          pendingRuns.map((runId) =>
            resolveInterruptedInBackground(
              runId,
              accountDeps.admitBackgroundPhase,
            ),
          ),
        );
        const report = await runPublish(accountDeps, awaited);
        const connections = new Map(
          report.connections.map((entry) => [entry.connectionId, entry]),
        );
        // History from a deleted lifetime is exposed on the run status.
        // Report an unresolved write here without crediting an active save.
        for (const result of recoveries) {
          const pending = result?.published.filter(
            ({ outcome }) => outcome === "pending",
          );
          if (!result || !pending?.length) continue;
          const entry = connections.get(result.connectionId) ?? result;
          const streams = new Set(pending.map(({ stream }) => stream));
          connections.set(result.connectionId, {
            ...entry,
            published: [
              ...entry.published.filter(
                ({ stream, outcome }) =>
                  !streams.has(stream) ||
                  outcome === "published" ||
                  outcome === "refused" ||
                  outcome === "discarded",
              ),
              ...pending,
            ],
          });
        }
        await startBackgroundPhase(accountDeps.admitBackgroundPhase, () =>
          accessActivity.project(),
        );
        if (
          [...connections.values()].some((connection) =>
            connection.published.some(({ outcome }) => outcome === "pending"),
          )
        )
          kickRetryLoop();
        return { ...report, connections: [...connections.values()] };
      }),
    async publishRun(runId) {
      const prior = await resolveInterrupted(runId);
      if (prior) return { connections: [prior] };
      const assertLive = async () => {
        const [run] = await deps.db.query<{
          connection_id: string;
          stopped: number;
        }>(
          `SELECT r.connection_id,
                  (c.connection_id IS NULL OR c.control_state NOT IN ('absent', 'active')
                    OR NOT (${RUN_OWNS_CONNECTION_LIFETIME})
                    OR EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector)) AS stopped
             FROM runs r
             LEFT JOIN connections c ON c.connection_id=r.connection_id
            WHERE r.run_id=? AND r.state='ended'`,
          [runId],
        );
        if (!run) throw new RunIntakeError("gone");
        if (run.stopped) throw new RunIntakeError("connection_stopped");
        return run.connection_id;
      };
      const report = await runPublishConnection(
        deps,
        await assertLive(),
        assertLive,
      );
      if (
        report.connections.some((connection) =>
          connection.published.some(({ outcome }) => outcome === "pending"),
        )
      )
        kickRetryLoop();
      return report;
    },
    captureDeltaEpochs: () => background(() => captureDeleteEpochs(deps.db)),
    applyDelta: (delta, epochs, budget) =>
      background(async (accountDeps) => {
        if ((await kickDeletes()).length > 0)
          return { outcome: "cycle", reason: "a delete is pending" };
        if (accountDeps.cutover)
          return { outcome: "cycle", reason: "check for replication cutovers" };
        const result = await applyRegistryDelta(accountDeps, delta, epochs);
        await startBackgroundPhase(accountDeps.admitBackgroundPhase, () =>
          accessActivity.project(),
        );
        return result;
      }, budget),
    apply: (budget) =>
      background(async (accountDeps) => {
        await kickDeletes(true);
        const planned = {
          ...accountDeps,
          deleteEpochs: await captureDeleteEpochs(deps.db),
        };
        const listed = await deps.registry.listOwnerRows();
        await discoverReplicationCutovers(deps, listed);
        let failed = false;
        const outcomes: ApplyOutcome[] = [];
        let firstError: unknown;
        for (const connection of await bootstrapConnections(planned, listed)) {
          try {
            const outcome = await startBackgroundPhase(
              planned.admitBackgroundPhase,
              () =>
                applyConnection(
                  planned,
                  connection.connectionId,
                  listed,
                  listed.find((row) => row.scope === connection.connectionId)
                    ?.read,
                ),
            );
            outcomes.push(outcome);
          } catch (error) {
            if (!failed) firstError = error;
            failed = true;
          }
        }
        if (failed)
          throw firstError instanceof Error
            ? firstError
            : new Error(String(firstError));
        await startBackgroundPhase(accountDeps.admitBackgroundPhase, () =>
          accessActivity.project(),
        );
        if (!outcomesAreCurrent(outcomes)) throw new LogObservationChanged();
        if (outcomes.every((outcome) => outcome.kind === "applied"))
          accountHydrated = true;
      }, budget),
    async syncConnection(connectionId) {
      await kickDeletes();
      const report = await syncConnection(deps, connectionId);
      await accessActivity.project();
      return report;
    },
    close: () => {
      if (closing) return closing;
      closed = true;
      stopInterrupted.abort();
      admission?.close();
      stopHearingPurges();
      // Aborts now; resolves when no retirement pass is left on the database.
      const retirerClosed = legacyRetirer.close();
      const compactionClosed = closeCompactionMaintenance(deps);
      syncRetryTimer(); // closed (only ever turns on): clears the timer
      return (closing = (async () => {
        await retirerClosed;
        await compactionClosed;
        await deleteStore?.close();
        await startup;
        await offering;
        await committingLocally;
        await looping;
        await Promise.allSettled([
          ...queuedInterrupted.values(),
          ...interrupted.values(),
        ]);
        await deps.db.close();
      })());
    },
  };
}
