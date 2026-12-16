import type { ConnectionQueue, LocalReadDeps } from "./deps.js";

const parentQueues = new WeakMap<ConnectionQueue, ConnectionQueue>();

export function rootConnectionQueue(queue: ConnectionQueue): ConnectionQueue {
  return parentQueues.get(queue) ?? queue;
}

/**
 * Deps for work that already holds `connectionId`'s queue slot. The queue is
 * not reentrant: an operation that takes the slot itself (`applyConnection`,
 * `purgeConnection`) would wait for the holder, which is its own caller. Here
 * that connection's operations run inline; other connections still queue.
 */
export function insideQueue<Deps extends LocalReadDeps>(
  deps: Deps,
  connectionId: string,
): Deps {
  const queue: ConnectionQueue = {
    run: (id, kind, operation) =>
      id === connectionId ? operation() : deps.queue.run(id, kind, operation),
  };
  parentQueues.set(queue, rootConnectionQueue(deps.queue));
  return { ...deps, queue };
}
