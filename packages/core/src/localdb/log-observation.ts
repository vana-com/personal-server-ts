import {
  classifyControl,
  controlScope,
  type ControlRead,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { preserveScratchDriver } from "./delete-epoch.js";
import { submitBatch, type SqlStatement } from "./driver.js";
import type { LogApplyContext } from "./log-apply.js";
import {
  logObservationConflicts,
  markRegistryObservation,
  nextRegistryObservation,
  observationChangedSinceSelection,
  sameRegistryHead,
  registryObservation,
} from "../stream-sync/registry-observation.js";
import type { ConnectionQueue, LocalSyncDeps } from "./deps.js";
import { rootConnectionQueue } from "./slot.js";

// Hints and turns live in one process. The queue is owned by the open database,
// including its inline turns and the reader/writer wrappers used during apply.
interface ConnectionObservation {
  invalidatedBefore?: number;
  generation?: number;
}
const observations = new WeakMap<
  ConnectionQueue,
  Map<string, ConnectionObservation>
>();

function connectionObservation(
  deps: LocalSyncDeps,
  connectionId: string,
): ConnectionObservation {
  const queue = rootConnectionQueue(deps.queue);
  let connections = observations.get(queue);
  if (!connections) {
    connections = new Map();
    observations.set(queue, connections);
  }
  let observation = connections.get(connectionId);
  if (!observation) {
    observation = {};
    connections.set(connectionId, observation);
  }
  return observation;
}

export function invalidateLogHints(
  deps: LocalSyncDeps,
  connectionId: string,
): void {
  connectionObservation(deps, connectionId).invalidatedBefore =
    nextRegistryObservation();
}

export function knownLogGeneration(
  deps: LocalSyncDeps,
  connectionId: string,
): number | undefined {
  return connectionObservation(deps, connectionId).generation;
}

export function observeLogGeneration(
  deps: LocalSyncDeps,
  connectionId: string,
  generation: number,
  previous?: number,
): void {
  const observation = connectionObservation(deps, connectionId);
  if ((observation.generation ?? previous ?? generation) !== generation)
    invalidateLogHints(deps, connectionId);
  observation.generation = generation;
}

export function logHintIsStale(
  deps: LocalSyncDeps,
  connectionId: string,
  hint: ControlRead,
): boolean {
  const observed = registryObservation(hint);
  const boundary =
    connectionObservation(deps, connectionId).invalidatedBefore ?? 0;
  return (
    observed === undefined ||
    observed.started < boundary ||
    logObservationConflicts(hint)
  );
}

/** Called under the connection turn, including for ordinary non-admitted reads. */
export async function readCurrentLog(
  deps: LocalSyncDeps,
  connectionId: string,
  scope: string,
  hint?: ControlRead,
): Promise<ControlRead> {
  if (hint) {
    const received = observedRegistryHint(deps, scope, hint);
    if (!logHintIsStale(deps, connectionId, received)) return received;
  }
  const started = nextRegistryObservation();
  const read = await deps.registry.read(scope);
  const received = registryObservation(read)
    ? read
    : markRegistryObservation({ ...read }, started);
  assertRegistryObservation(deps, scope, received);
  if (
    started < (connectionObservation(deps, connectionId).invalidatedBefore ?? 0)
  )
    throw new LogObservationChanged();
  return received;
}

export class LogObservationChanged extends Error {
  constructor() {
    super("Registry log or control changed before apply could land");
  }
}

/** A point response can arrive last even when it sampled the older head. */
export function assertRegistryObservation(
  deps: LocalSyncDeps,
  scope: string,
  read: ControlRead,
): void {
  const latest = deps.registry.observedHead?.(scope);
  const basis = registryObservation(read);
  if (
    logObservationConflicts(read) ||
    (latest &&
      !sameRegistryHead(latest, read) &&
      (!basis || (registryObservation(latest)?.received ?? 0) > basis.started))
  )
    throw new LogObservationChanged();
}

/** Recover the original observation of a copied reply only when the adapter
 * can attest to the same received head. Unknown hints are read again. */
export function observedRegistryHint(
  deps: LocalSyncDeps,
  scope: string,
  hint: ControlRead,
): ControlRead {
  if (registryObservation(hint)) return hint;
  const current = deps.registry.observedHead?.(scope);
  return current && sameRegistryHead(current, hint) ? current : hint;
}

/** Guard all writes in an apply, including progressive and keyed cursor
 * writes. The synchronous check and atomic driver submission share a turn. */
export function guardLogWrites(
  deps: LocalSyncDeps,
  connectionId: string,
  scope: string,
  read: ControlRead,
  { connector, ns, generation, hashes, controlRead }: LogApplyContext,
): LocalSyncDeps {
  const selected =
    registryObservation(read)?.received ?? nextRegistryObservation();
  const boundary = connectionObservation(deps, connectionId).invalidatedBefore;
  const controlId = controlScope(connector, ns);
  const control = controlRead
    ? observedRegistryHint(deps, controlId, controlRead)
    : deps.registry.observedHead?.(controlId);
  const controlReceived = control && registryObservation(control)?.received;
  const check = () => {
    const latestLog = deps.registry.observedHead?.(scope);
    const latestControl = deps.registry.observedHead?.(controlId);
    const newControl =
      latestControl &&
      (controlRead && controlReceived === undefined
        ? !sameRegistryHead(latestControl, controlRead)
        : (registryObservation(latestControl)?.received ?? 0) >
          (controlReceived ?? selected));
    const state = newControl && classifyControl(latestControl, hashes);
    const controlChanged =
      (state && (state.kind !== "active" || state.generation !== generation)) ||
      (control &&
        controlReceived &&
        observationChangedSinceSelection(control, controlReceived));
    if (
      controlChanged ||
      connectionObservation(deps, connectionId).invalidatedBefore !==
        boundary ||
      logObservationConflicts(read) ||
      observationChangedSinceSelection(read, selected) ||
      (latestLog &&
        (registryObservation(latestLog)?.received ?? 0) > selected &&
        !sameRegistryHead(latestLog, read))
    )
      throw new LogObservationChanged();
  };
  const guarded = Object.assign(check, { afterCommit: check });
  const original = deps.db;
  const db = new Proxy(original, {
    get(target, property) {
      if (property === "batch")
        return (statements: readonly SqlStatement[]) =>
          submitBatch(target, statements, guarded);
      const value = Reflect.get(target, property) as unknown;
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  preserveScratchDriver(db, original);
  return { ...deps, db, assertLogObservation: check };
}
