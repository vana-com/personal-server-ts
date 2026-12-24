import {
  connectionUsesReplication,
  isRetired,
  replicationForConnection,
} from "./log-cutover-state.js";
import { SourceWriteFencedError } from "./source-delete-admission.js";
import {
  classifyControl,
  classifyStreamRow,
  logScope,
  segmentBlobName,
  controlHashes,
  controlScope,
  deriveKeyCheck,
  isLogStream,
  isUnknownReservedStream,
  parseScope,
  type ControlHashes,
  type ControlRead,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { keccakOf } from "../stream-sync/crypto-port.js";
import type { OwnerRows } from "./bootstrap.js";
import type { ConnectionQueue, LocalReadDeps } from "./deps.js";
import { createApplyMeter } from "./apply-meter.js";
import { captureDeleteEpochs, fenceApply } from "./delete-epoch.js";
import { readLogState } from "./log-state.js";
import {
  forwardBatchChecks,
  submitBatch,
  type CheckedBatch,
} from "./driver.js";
import { applyLogWith } from "./log-apply.js";
import type { LogRecovery } from "./log-recovery.js";
import {
  ConnectionEvidence,
  type ValidatedOutcome,
  LogObservationChanged,
  observeLogGeneration,
  readCurrentLog,
  retryRegistryEvidence,
} from "./log-observation.js";
import { insideQueue } from "./slot.js";
import { installControl } from "./lifetime.js";
import { UpdateRequiredError } from "./update-required.js";
import { purgeConnection } from "./purge.js";
import { retireWithdrawnSuccessor } from "./log-withdrawn-retire.js";
import {
  RegistryUnavailableBeforeWriteError,
  RegistryUnavailableError,
} from "../stream-sync/ports.js";

type Connection = {
  connector: string;
  ns: string;
  generation: number;
  apply_partial: number;
};

/**
 * Apply has no rollback, so before a job's first write it records, in the
 * database, that the connection may be partly applied. The mark is committed
 * ahead of the write: a crash between the two leaves a mark with nothing
 * written, which only asks for a repair. It outlives the job and a restart. An
 * apply of the whole connection that completes clears it.
 */
async function markPartial(deps: LocalReadDeps, id: string, job: Reuse) {
  if (job.partial) return;
  job.partial = true;
  await deps.db.batch([
    {
      sql: "UPDATE connections SET apply_partial=1 WHERE connection_id=?",
      params: [id],
    },
  ]);
}

async function clearPartial(deps: LocalReadDeps, id: string, job: Reuse) {
  if (!job.partial) return;
  await deps.db.batch([
    {
      sql: "UPDATE connections SET apply_partial=0 WHERE connection_id=?",
      params: [id],
    },
  ]);
  job.partial = false;
}

// A connection's apply work runs in flights, one at a time. A flight answers
// only the callers admitted before it started: its registry reads are all
// taken after each of those calls began. A caller arriving while a flight runs
// joins the one pending next flight, which starts when this one exits and
// takes its own reads. A caller settles when its own flight ends, so a late
// caller's work or failure never reaches an earlier one, and no stream of
// arrivals can keep a flight open.
type ApplyDecision =
  | { readonly kind: "applied" }
  | {
      readonly kind: "deferred";
      readonly reason:
        "missing-connection" | "pending-delete" | "inactive-control";
    };

export type ApplyOutcome = ValidatedOutcome<ApplyDecision>;

type Flight = {
  /** Closed at the start of the job; later callers join the next flight. */
  closed: boolean;
  retry: boolean;
  promise: Promise<ApplyOutcome>;
  /**
   * The listing the flight reads its log row from, when every caller of the
   * flight brought this same one (`applyConnection`). A caller with another
   * listing, or none, joins and clears it: the flight then reads the row.
   */
  listed?: OwnerRows;
  /** Of the caller that started the flight; callers of one queue share it. */
  readonly recovery: LogRecovery;
  /** Control read taken by every caller before joining this flight. */
  observedControl?: ControlRead;
};
type Slot = { running: Flight; next?: Flight };
const slots = new WeakMap<ConnectionQueue, Map<string, Slot>>();
function request(
  deps: LocalReadDeps,
  id: string,
  listed: OwnerRows | undefined,
  observedControl: ControlRead | undefined,
  retry: boolean,
  recovery: LogRecovery,
): Promise<ApplyOutcome> {
  let byId = slots.get(deps.queue);
  if (!byId) {
    byId = new Map();
    slots.set(deps.queue, byId);
  }
  const join = (flight: Flight) => {
    if (flight.listed !== listed) flight.listed = undefined;
    if (flight.observedControl !== observedControl)
      flight.observedControl = undefined;
    return flight.promise;
  };
  const slot = byId.get(id);
  if (slot) {
    if (!slot.running.closed) return join(slot.running);
    if (slot.next) return join(slot.next);
    const next: Flight = {
      closed: false,
      retry,
      listed,
      observedControl,
      recovery,
      promise: slot.running.promise
        .catch(() => undefined)
        .then(() => launch(deps, id, next, byId, slot)),
    };
    slot.next = next;
    return next.promise;
  }
  // Start after the slot is installed so concurrent callers can join it.
  const flight: Flight = {
    closed: false,
    retry,
    listed,
    observedControl,
    recovery,
    promise: Promise.resolve().then(() =>
      launch(deps, id, flight, byId, created),
    ),
  };
  const created: Slot = { running: flight };
  byId.set(id, created);
  return flight.promise;
}
function launch(
  deps: LocalReadDeps,
  id: string,
  flight: Flight,
  byId: Map<string, Slot>,
  slot: Slot,
): Promise<ApplyOutcome> {
  return runFlight(deps, id, flight).finally(() => {
    if (slot.next) {
      slot.running = slot.next;
      slot.next = undefined;
    } else if (byId.get(id) === slot) byId.delete(id);
  });
}
function runFlight(deps: LocalReadDeps, id: string, flight: Flight) {
  const meter = createApplyMeter();
  const began = performance.now();
  const batch: CheckedBatch = (statements, check) =>
    meter.time("write", () => submitBatch(deps.db, statements, check));
  const db = new Proxy(deps.db, {
    get(target, prop) {
      if (prop === "batch") return batch;
      const member = Reflect.get(target, prop) as unknown;
      return typeof member === "function" ? member.bind(target) : member;
    },
  });
  const measured: LocalReadDeps = {
    ...deps,
    registry: {
      ...deps.registry,
      read: (scope) => meter.time("registry", () => deps.registry.read(scope)),
    },
    blobs: {
      ...deps.blobs,
      get: (key) => meter.time("fetch", () => deps.blobs.get(key)),
    },
    keys: {
      ...deps.keys,
      decrypt: (scope, cipher) =>
        meter.time("decrypt", () => deps.keys.decrypt(scope, cipher)),
    },
    db: forwardBatchChecks(db, batch),
  };
  const reuse: Reuse = { partial: false };
  return runJob(measured, id, flight, reuse)
    .catch((error: unknown) => {
      throw error instanceof RegistryUnavailableError && !reuse.partial
        ? new RegistryUnavailableBeforeWriteError(error)
        : error;
    })
    .finally(() => {
      const timing = meter.report(performance.now() - began);
      if (timing)
        deps.logger.info({ connectionId: id, ...timing }, "apply timing");
    });
}
async function runJob(
  deps: LocalReadDeps,
  id: string,
  flight: Flight,
  reuse: Reuse,
): Promise<ApplyOutcome> {
  const epochs = deps.deleteEpochs ?? (await captureDeleteEpochs(deps.db));
  return deps.queue.run(id, "apply", async () => {
    flight.closed = true;

    // Purge is a nested operation; this job already holds this connection.
    const replication = await replicationForConnection(deps, id);
    const locked = insideQueue(
      { ...deps, replication, deleteEpochs: epochs },
      id,
    );
    const localOutcome = new ConnectionEvidence(locked, id, id);
    if (await isRetired(deps.db, id))
      return localOutcome.settleWithoutRead("retired-connection", {
        kind: "deferred",
        reason: "inactive-control",
      });
    const [connection] = await deps.db.query<Connection>(
      "SELECT connector, ns, generation, apply_partial FROM connections WHERE connection_id = ?",
      [id],
    );
    if (!connection)
      return localOutcome.settleWithoutRead("missing-connection", {
        kind: "deferred",
        reason: "missing-connection",
      });
    reuse.partial = connection.apply_partial === 1;
    if (
      (
        await deps.db.query("SELECT 1 FROM delete_intents WHERE connector=?", [
          connection.connector,
        ])
      ).length
    ) {
      // Only the pinned delete owner may purge this intent. Another device
      // can have reconnected after its pins were captured.
      return localOutcome.settleWithoutRead("pending-delete", {
        kind: "deferred",
        reason: "pending-delete",
      });
    }
    const apply = async (): Promise<ApplyOutcome> => {
      const evidence = new ConnectionEvidence(
        locked,
        id,
        controlScope(connection.connector, connection.ns),
      );
      const keyCheck = await deriveKeyCheck((m) => deps.keys.namespaceHmac(m));
      const hashes = await controlHashes(keccakOf(deps.streamCrypto), keyCheck);
      // The control read admits writes; the log row and encrypted segment can
      // be fetched beside it. Nothing from that speculative fetch is applied
      // until control admits this lifetime. Every request settles with the job.
      const prefetched = new Map<string, Uint8Array | null>();
      const initialRead = control(
        locked,
        id,
        connection,
        hashes,
        evidence,
        reuse,
        flight.observedControl,
      );
      const logRead = (async () => {
        // A listing or delta may already show deletion. In that case wait for
        // fresh admission rather than fetching bytes that will be discarded.
        const hint =
          flight.observedControl ??
          flight.listed?.find(
            (row) =>
              row.scope === controlScope(connection.connector, connection.ns),
          )?.read;
        if (hint && classifyControl(hint, hashes).kind !== "active") {
          const { kind } = await initialRead;
          if (kind === "deleted" || kind === "foreign")
            return { found: false as const };
        }
        const scope = logScope(connection.connector, connection.ns);
        const read = await readCurrentLog(
          locked,
          id,
          scope,
          flight.listed && logRowOf(flight.listed, connection),
        );
        const local = await readLogState(deps, id);
        if (
          read.found &&
          classifyStreamRow(read, hashes) === "present" &&
          read.version >= local.position &&
          !(
            read.version === local.position &&
            local.refs.at(-1)?.dataHash.toLowerCase() ===
              read.dataHash.toLowerCase()
          ) &&
          // A moved source keeps its objects under another name.
          !(await connectionUsesReplication(deps, id))
        ) {
          const key = `${scope}/${segmentBlobName(read.dataHash)}`;
          prefetched.set(key, await deps.blobs.get(key));
        }
        return read;
      })();
      const [initialResult, logResult] = await Promise.allSettled([
        initialRead,
        logRead,
      ]);
      if (initialResult.status === "rejected") throw initialResult.reason;
      const initial = initialResult.value;
      // A concurrent first publish can land between the control and log reads.
      // Hydration can count this placeholder as empty only if both reads agree.
      if (
        initial.kind === "absent" &&
        logResult.status === "rejected" &&
        logResult.reason instanceof LogObservationChanged
      )
        throw logResult.reason;
      if (initial.kind === "absent" && logResult.status === "fulfilled") {
        const read = evidence.log(
          logScope(connection.connector, connection.ns),
          logResult.value,
        );
        if (!read.found) return evidence.settle({ kind: "applied" });
      }
      if (initial.kind === "deleted") {
        await clearPartial(
          fenceApply(
            deps,
            connection.connector,
            epochs.get(connection.connector) ?? 0,
          ),
          id,
          reuse,
        );
        // The authoritative tombstone has already purged this connection.
        return evidence.settle({ kind: "applied" });
      }
      if (initial.kind !== "active")
        return evidence.settle({
          kind: "deferred",
          reason: "inactive-control",
        });
      // A reserved row this build cannot read is the answer, whatever the
      // current log's fetch did: check the listing first.
      if (flight.listed) refuseReservedRows(flight.listed, connection, hashes);
      if (logResult.status === "rejected") throw logResult.reason;
      await applyLogWith(
        flight.recovery,
        fenceApply(
          {
            ...locked,
            blobs: {
              ...locked.blobs,
              get: (key) => {
                if (!prefetched.has(key)) return locked.blobs.get(key);
                const bytes = prefetched.get(key)!;
                prefetched.delete(key);
                return Promise.resolve(bytes);
              },
            },
          },
          connection.connector,
          epochs.get(connection.connector) ?? 0,
        ),
        id,
        {
          connector: connection.connector,
          ns: connection.ns,
          generation: initial.generation,
          keyCheck,
          hashes,
          read: logResult.value,
        },
        evidence,
      );
      // A pass that ran to its end has applied the log through the position it
      // read, which is what the mark waits for.
      await clearPartial(
        fenceApply(
          deps,
          connection.connector,
          epochs.get(connection.connector) ?? 0,
        ),
        id,
        reuse,
      );
      return evidence.settle({ kind: "applied" });
    };
    const runApply = () =>
      deps.sourceAdmission
        ? deps.sourceAdmission.write({ connector: connection.connector }, apply)
        : apply();
    try {
      if (!flight.retry) return await runApply();
      return await retryRegistryEvidence((fresh) => {
        if (fresh) {
          flight.listed = undefined;
          flight.observedControl = undefined;
        }
        return runApply();
      });
    } catch (error) {
      if (error instanceof SourceWriteFencedError)
        return localOutcome.settleWithoutRead("pending-delete", {
          kind: "deferred",
          reason: "pending-delete",
        });
      throw error;
    }
  });
}

/**
 * The connection's log row in a registry listing, or `undefined` when the
 * listing holds none (`applyLog` then reads it itself).
 */
function logRowOf(
  listed: OwnerRows,
  connection: Connection,
): ControlRead | undefined {
  for (const row of listed) {
    const scope = parseScope(row.scope);
    if (
      scope?.kind === "stream" &&
      scope.connector === connection.connector &&
      scope.ns === connection.ns &&
      isLogStream(scope.stream)
    )
      return row.read;
  }
  return undefined;
}

/**
 * A listed row of this connection under a reserved stream name this build does
 * not know belongs to a layout a later build wrote. It is never read as a
 * stream (nothing is fetched for it): the apply stops with `update_required`,
 * as for a log format it cannot read. A tombstoned row is gone and does not
 * count. Without a listing the apply has no row to see; the log row it reads
 * itself is the one reserved name it knows.
 */
function refuseReservedRows(
  listed: OwnerRows,
  connection: Connection,
  hashes: ControlHashes,
): void {
  for (const row of listed) {
    const scope = parseScope(row.scope);
    if (
      scope?.kind === "stream" &&
      scope.connector === connection.connector &&
      scope.ns === connection.ns &&
      isUnknownReservedStream(scope.stream) &&
      classifyStreamRow(row.read, hashes) === "present"
    )
      throw new UpdateRequiredError(
        `apply: unknown reserved stream ${scope.stream}`,
        undefined,
      );
  }
}

/**
 * Apply the connection's log; concurrent requests share one flight. `listed`
 * is a listing of the owner's rows the caller took for this apply (a sync
 * cycle's); without it the apply reads the connection's log row. A caller
 * already holding the connection slot may pass its control read as well.
 */
export function applyConnectionWith(
  recovery: LogRecovery,
  deps: LocalReadDeps,
  connectionId: string,
  listed?: OwnerRows,
  observedControl?: ControlRead,
  options: { readonly retry?: false } = {},
): Promise<ApplyOutcome> {
  return request(
    deps,
    connectionId,
    listed,
    observedControl,
    options.retry !== false,
    recovery,
  );
}

async function control(
  deps: LocalReadDeps,
  id: string,
  connection: Connection,
  hashes: ControlHashes,
  evidence: ConnectionEvidence,
  reuse: Reuse,
  observedControl?: ControlRead,
) {
  const writer = deps.deleteEpochs
    ? fenceApply(
        deps,
        connection.connector,
        deps.deleteEpochs.get(connection.connector) ?? 0,
      )
    : deps;
  // A cycle's listing already observed control. A local commit/reconnect
  // after that snapshot makes it stale; only that case needs a fresh read.
  if (observedControl) {
    const [basis] = await deps.db.query<{ control_version: number }>(
      "SELECT control_version FROM connections WHERE connection_id=?",
      [id],
    );
    if (
      (observedControl.found ? observedControl.version : 0) <
      (basis?.control_version ?? 0)
    )
      observedControl = undefined;
  }
  const read = await evidence.control(observedControl);
  const state = classifyControl(read, hashes);
  // A stale active read cannot undo a deletion this device already observed.
  const [local] = await deps.db.query<{
    control_state: string;
    control_version: number;
  }>(
    "SELECT control_state,control_version FROM connections WHERE connection_id=?",
    [id],
  );
  if ((read.found ? read.version : 0) < (local?.control_version ?? 0))
    throw new RegistryUnavailableError(
      "Registry control read is older than local control version",
    );
  if (
    state.kind === "active" &&
    local?.control_state === "deleted" &&
    state.generation <= local.control_version
  ) {
    // The local delete fence wins over this terminated generation. Use any
    // later registry receipt to decide whether there is a reconnect to apply.
    const latest = deps.registry.observedHead?.(
      controlScope(connection.connector, connection.ns),
    );
    if (latest) {
      const newer = classifyControl(latest, hashes);
      if (newer.kind === "active" && newer.generation > local.control_version)
        throw new LogObservationChanged();
      await evidence.control(latest);
    }
    return { kind: "deleted" as const, version: local.control_version };
  }
  const install = installControl(id, state, read.found ? read.version : 0);
  if (state.kind === "deleted") {
    await markPartial(writer, id, reuse);
    await purgeConnection(
      writer,
      id,
      { controlVersion: state.version },
      evidence,
      install,
    );
    await retireWithdrawnSuccessor(deps, id, state.version);
    return state;
  }
  const previousGeneration = connection.generation;
  let purged = false;
  if (state.kind === "active") {
    const old = await deps.db.query<{ generation: number }>(
      `SELECT head_generation AS generation FROM stream_state WHERE connection_id = ? AND head_generation IS NOT NULL AND head_generation <> ? LIMIT 1`,
      [id, state.generation],
    );
    if (connection.generation !== state.generation || old.length > 0) {
      await markPartial(writer, id, reuse);
      await purgeConnection(
        writer,
        id,
        {
          controlVersion: state.generation - 1,
        },
        evidence,
      );
      await submitBatch(
        writer.db,
        [
          {
            sql: `UPDATE stream_state SET head_version=0, head_generation=NULL, head_data_hash=NULL, head_blob=NULL, complete=0, last_delete_version=0, floor_version=NULL, floor_o=NULL, floor_r=NULL WHERE connection_id=?`,
            params: [id],
          },
        ],
        evidence.batchCheck(),
      );
      connection.generation = state.generation;
      purged = true;
    }
  }
  // The same install as `saveControl`: it ends the participation of a lifetime
  // whose generation this replaces.
  if (
    purged ||
    state.kind !== local?.control_state ||
    (read.found ? read.version : 0) !== local.control_version
  )
    await submitBatch(writer.db, install, evidence.batchCheck());
  if (state.kind === "active")
    observeLogGeneration(deps, id, state.generation, previousGeneration);
  evidence.continueInLifetime();
  return state;
}

/**
 * The job's own state. `partial`: local data may hold a partial apply: this
 * job has begun a write (a purge or a reset), or an earlier job did and no
 * apply of the whole connection has completed since
 * (`connections.apply_partial`). The control row's own bookkeeping update does
 * not count: it records what the registry said.
 */
interface Reuse {
  partial: boolean;
}
