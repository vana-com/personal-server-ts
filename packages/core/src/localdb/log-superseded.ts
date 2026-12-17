import type { ConnectionQueue, LocalReadDeps } from "./deps.js";
import { rootConnectionQueue } from "./slot.js";

type Listener = (deps: LocalReadDeps, connectionId: string) => Promise<void>;

// Loading a log ends any compaction planned on the head it replaces. The
// compaction registers here instead of being imported, so a reader can load a
// log without the code that writes one.
const listeners = new WeakMap<ConnectionQueue, Listener>();

export function onLogSuperseded(
  queue: ConnectionQueue,
  listener: Listener,
): void {
  listeners.set(rootConnectionQueue(queue), listener);
}

/** Another head, or the end of the lifetime, replaces what this device held. */
export async function logSuperseded(
  deps: LocalReadDeps,
  connectionId: string,
): Promise<void> {
  await listeners.get(rootConnectionQueue(deps.queue))?.(deps, connectionId);
}
