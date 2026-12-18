import type { HostedSourcePosition } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { CallbackFailed, type CancellableCallbacks } from "./callbacks.js";

const CAPACITY = 4096;
const CONCURRENCY = 4;

interface Entry {
  position: HostedSourcePosition;
  permit: string;
  released: boolean;
  saving: boolean;
  failures: number;
  timer?: NodeJS.Timeout;
}

/**
 * One slot per source, including in-flight and delayed work. No answer waits
 * here. A crash before a save lands can lose the last advance, and two hosts
 * may briefly see different heads (PLAN §6.4).
 */
export function createPositionWriter(
  save: CancellableCallbacks["savePosition"],
  invalidate: (
    position: HostedSourcePosition,
    reason: "behind" | "conflict",
  ) => void,
) {
  const pending = new Map<string, Entry>();
  const ready = new Set<string>();
  const stop = new AbortController();
  let active = 0;
  let draining: Promise<void> | undefined;
  let finish: (() => void) | undefined;

  function schedule(key: string, entry: Entry) {
    if (entry.saving || !entry.released || entry.timer || stop.signal.aborted)
      return;
    ready.add(key);
    pump();
  }
  function pump() {
    while (active < CONCURRENCY && ready.size) {
      const next = ready.values().next().value!;
      ready.delete(next);
      const work = pending.get(next)!;
      if (work.released) void run(next, work);
    }
  }

  async function run(key: string, entry: Entry) {
    active++;
    entry.saving = true;
    const { position, permit } = entry;
    try {
      const result = await save({ position, permit }, stop.signal);
      if (stop.signal.aborted) return;
      entry.failures = 0;
      if (result !== "ok") {
        // A same-lifetime successor needs reconciliation against the store.
        // A delete or reconnect outranks the disputed log independently.
        if (entry.position.controlVersion === position.controlVersion)
          pending.delete(key);
        invalidate(position, result);
      } else if (entry.position === position) pending.delete(key);
    } catch (error) {
      if (stop.signal.aborted) return;
      if (error instanceof CallbackFailed && error.status === 409) {
        // Permanent source limit. Leave room for advances of existing sources.
        pending.delete(key);
      } else {
        const delay = Math.min(30000, 100 * 2 ** Math.min(entry.failures++, 9));
        entry.timer = setTimeout(() => {
          entry.timer = undefined;
          schedule(key, entry);
        }, delay).unref();
      }
    } finally {
      active--;
      entry.saving = false;
      if (pending.get(key) === entry) schedule(key, entry);
      pump();
      if (!pending.size) finish?.();
    }
  }

  /** Stage during validation. The request calls the returned function after
   * sending its answer, outside the request's async context. */
  function stage(position: HostedSourcePosition, permit: string): () => void {
    if (draining || stop.signal.aborted) return () => {};
    const key = controlScope(position.connector, position.namespace);
    let entry = pending.get(key);
    if (entry) {
      const previous = entry.position;
      if (
        previous.controlVersion > position.controlVersion ||
        (previous.controlVersion === position.controlVersion &&
          previous.logPosition >= position.logPosition)
      )
        return () => {};
      entry.position = position;
      entry.permit = permit;
      entry.released = false;
      ready.delete(key);
    } else {
      if (pending.size >= CAPACITY) return () => {};
      entry = { position, permit, released: false, saving: false, failures: 0 };
      pending.set(key, entry);
    }
    return () => {
      if (pending.get(key) !== entry || entry.position !== position) return;
      entry.released = true;
      schedule(key, entry);
    };
  }
  function stopNow() {
    stop.abort();
    for (const entry of pending.values()) clearTimeout(entry.timer);
    pending.clear();
    ready.clear();
    finish?.();
  }

  // The front door leaves the callback socket open while draining. A lost
  // session or expired budget makes any remaining progress unrecoverable.
  function close(ms = 0): Promise<void> {
    if (ms <= 0 || !pending.size) {
      stopNow();
      return Promise.resolve();
    }
    if (draining) return draining;
    draining = new Promise<void>((resolve) => {
      const timeout = setTimeout(stopNow, ms);
      finish = () => {
        clearTimeout(timeout);
        finish = undefined;
        resolve();
      };
    });
    // Give delayed retries one immediate chance, under the usual limit.
    for (const [key, entry] of pending) {
      clearTimeout(entry.timer);
      entry.timer = undefined;
      entry.released = true;
      schedule(key, entry);
    }
    return draining;
  }

  return {
    stage,
    close,
    get size() {
      return pending.size;
    },
  };
}
