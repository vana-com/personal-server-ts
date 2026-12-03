import type { ControlRead } from "@opendatalabs/personal-server-ts-stream-sync";
import {
  markRegistryObservation,
  nextRegistryObservation,
  registryObservation,
} from "../stream-sync/registry-observation.js";
import type { ConnectionQueue, LocalSyncDeps } from "./deps.js";
import { rootConnectionQueue } from "./slot.js";

// Hints and turns live in one process. The queue is owned by the open database,
// including its inline turns and the reader/writer wrappers used during apply.
const processed = new WeakMap<ConnectionQueue, Map<string, number>>();

export function logHintIsStale(
  deps: LocalSyncDeps,
  connectionId: string,
  hint: ControlRead,
): boolean {
  const observed = registryObservation(hint);
  const last = processed
    .get(rootConnectionQueue(deps.queue))
    ?.get(connectionId);
  // Overlap leaves the registry order unknown. Reusing the very same
  // observation is safe until a different one has been processed.
  return (
    observed === undefined ||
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
  return markRegistryObservation(
    { ...(await deps.registry.read(scope)) },
    started,
  );
}

/** Advance the fence before writes, including on no-op or partial applies. */
export function rememberLogObservation(
  deps: LocalSyncDeps,
  connectionId: string,
  read: ControlRead,
): void {
  const observation = registryObservation(read);
  if (!observation) return;
  const queue = rootConnectionQueue(deps.queue);
  let last = processed.get(queue);
  if (!last) {
    last = new Map();
    processed.set(queue, last);
  }
  last.set(connectionId, observation.received);
}
