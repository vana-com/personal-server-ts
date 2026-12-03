import type { ControlRead } from "@opendatalabs/personal-server-ts-stream-sync";
import {
  logObservationConflicts,
  markRegistryObservation,
  nextRegistryObservation,
  registryObservation,
} from "../stream-sync/registry-observation.js";
import type { ConnectionQueue, LocalSyncDeps } from "./deps.js";
import { rootConnectionQueue } from "./slot.js";

// Hints and turns live in one process. The queue is owned by the open database,
// including its inline turns and the reader/writer wrappers used during apply.
interface ConnectionObservation {
  processed?: number;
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
  connectionObservation(deps, connectionId).processed =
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
  const last = connectionObservation(deps, connectionId).processed;
  // Overlap leaves the registry order unknown. Reusing the very same
  // observation is safe until a different one has been processed.
  return (
    observed === undefined ||
    logObservationConflicts(hint) ||
    (last !== undefined &&
      observed.received !== last &&
      observed.started < last)
  );
}

/** Called under the connection turn, including for ordinary non-admitted reads. */
export async function readCurrentLog(
  deps: LocalSyncDeps,
  connectionId: string,
  scope: string,
  hint?: ControlRead,
): Promise<ControlRead> {
  if (hint && !logHintIsStale(deps, connectionId, hint)) return hint;
  const started = nextRegistryObservation();
  const read = await deps.registry.read(scope);
  return registryObservation(read)
    ? read
    : markRegistryObservation({ ...read }, started);
}

/** Advance the fence before writes, including on no-op or partial applies. */
export function rememberLogObservation(
  deps: LocalSyncDeps,
  connectionId: string,
  read: ControlRead,
): void {
  const observation = registryObservation(read);
  if (!observation) return;
  const connection = connectionObservation(deps, connectionId);
  connection.processed = Math.max(
    connection.processed ?? 0,
    observation.received,
  );
}
