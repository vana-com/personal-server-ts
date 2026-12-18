import type { HostedSourcePosition } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { CallbackFailed, type CancellableCallbacks } from "./callbacks.js";
import type { LiveRequest } from "./live-requests.js";

const SAVE_WAIT_MS = 2_000;
const CONCURRENCY = 8;
const BACKGROUND_CONCURRENCY = 2;

type Failure = "full" | "unavailable";
interface Pending extends HostedSourcePosition {
  previousLogHash?: string;
  logBase?: number;
  predecessors?: Map<number, string>;
}
interface Saving {
  signal: AbortSignal;
  done: Promise<void>;
}

export function createPositionWriter(
  callbacks: CancellableCallbacks,
  invalidate: (position: HostedSourcePosition) => void = () => {},
) {
  const unsaved = new Map<string, Pending>();
  function queue(
    key: string,
    position: HostedSourcePosition,
    previousLogHash?: string,
    logBase?: number,
  ) {
    const pending = unsaved.get(key);
    const next: Pending = { ...position, previousLogHash };
    if (logBase) next.logBase = logBase;
    if (
      pending &&
      previousLogHash &&
      pending.logPosition > (logBase ?? 0) &&
      pending.controlVersion === position.controlVersion &&
      pending.logHash === previousLogHash
    ) {
      // A prior PUT may have committed even if its reply never arrives.
      // Preserve both the last confirmed hash and each possible successor.
      next.previousLogHash = pending.previousLogHash;
      next.predecessors = pending.predecessors ?? new Map();
      // Only the uncompacted tail can require a hash comparison.
      if (logBase && logBase !== pending.logBase)
        for (const height of next.predecessors.keys())
          if (height <= logBase) next.predecessors.delete(height);
      next.predecessors.set(pending.logPosition, previousLogHash);
    }
    unsaved.set(key, next);
  }
  // The reader publishes one object per advance. A deletion or newer log
  // can be saved while the old callback is still outstanding. The front
  // door rejects stale saves even if the newer write arrived first.
  const saving = new Map<HostedSourcePosition, Saving>();

  let background = 0;
  // One foreground queue per sandbox. Transfer a released slot directly to the next
  // waiter, dropping requests that left before their turn.
  let active = 0;
  const waiting = new Set<() => void>();
  async function run<T>(
    signal: AbortSignal,
    work: () => Promise<T>,
  ): Promise<T> {
    signal.throwIfAborted();
    if (active < CONCURRENCY) active++;
    else
      await new Promise<void>((resolve, reject) => {
        const cancel = () => {
          waiting.delete(start);
          reject(signal.reason);
        };
        const start = () => {
          waiting.delete(start);
          signal.removeEventListener("abort", cancel);
          resolve();
        };
        waiting.add(start);
        signal.addEventListener("abort", cancel, { once: true });
      });
    try {
      signal.throwIfAborted();
      return await work();
    } finally {
      const next = waiting.values().next().value;
      if (next) next();
      else active--;
    }
  }

  async function save(key: string, requestId: string, signal: AbortSignal) {
    for (;;) {
      signal.throwIfAborted();
      const position = unsaved.get(key);
      if (!position) return;
      const other = saving.get(position);
      if (other) {
        try {
          return await other.done;
        } catch (error) {
          // A shared callback can lose its own live request. Retry under ours.
          if (!other.signal.aborted) throw error;
        }
        continue;
      }
      const write = async () => {
        const { predecessors, ...checkpoint } = position;
        if (predecessors) {
          const { connector, namespace } = position;
          const stored = await callbacks.loadPosition(
            { requestId, source: { connector, namespace } },
            signal,
          );
          if (
            stored?.controlVersion === position.controlVersion &&
            stored.logHash &&
            stored.logPosition < position.logPosition &&
            predecessors.get(stored.logPosition) === stored.logHash
          )
            checkpoint.previousLogHash = stored.logHash;
        }
        // The front door checks this hash again in the conditional write.
        await callbacks.savePosition(
          { requestId, position: checkpoint },
          signal,
        );
      };
      const done = run(signal, write)
        .then(() => {
          if (unsaved.get(key) === position) unsaved.delete(key);
        })
        .catch((error: unknown) => {
          if (error instanceof CallbackFailed && error.status === 412) {
            // Any successor queued from the rejected history is suspect too.
            unsaved.delete(key);
            invalidate(position);
          }
          throw error;
        })
        .finally(() => saving.delete(position));
      saving.set(position, { signal, done });
      return done;
    }
  }

  async function savePositions(
    request: LiveRequest,
  ): Promise<Failure | undefined> {
    const { access, positionKeys } = request;
    if (!access || !unsaved.size) return;
    const stop = new AbortController();
    const signal = AbortSignal.any([request.signal, stop.signal]);
    const timeout = setTimeout(() => stop.abort(), SAVE_WAIT_MS).unref();

    // Pull one key at a time. Even a wildcard answer needs only eight
    // workers, regardless of the number of pending checkpoints.
    const used: string[] = [];
    const pending: string[] = [];
    for (const [key, position] of unsaved) {
      if (!access.mayReadSource(position.connector)) continue;
      if (positionKeys.has(key)) used.push(key);
      else if (!saving.has(position)) pending.push(key);
    }
    const required = used.values();
    let failure: Failure | undefined;
    async function worker() {
      for (const key of required) {
        if (signal.aborted) {
          failure ??= "unavailable";
          return;
        }
        if (!unsaved.has(key)) continue;
        try {
          await save(key, request.id, signal);
        } catch (error) {
          failure ??=
            error instanceof CallbackFailed && error.status === 409
              ? "full"
              : "unavailable";
        }
      }
    }

    const needed = Promise.all(
      Array.from({ length: Math.min(CONCURRENCY, used.length) }, worker),
    );

    // Only a live, granted request can retry an unrelated checkpoint.
    // Never make the answer wait for these retries.
    async function retry() {
      // Use only spare slots. Foreground callbacks always queue first.
      if (active >= CONCURRENCY) await needed;
      for (const key of pending) {
        if (
          signal.aborted ||
          active >= CONCURRENCY ||
          background >= BACKGROUND_CONCURRENCY
        )
          return;
        const position = unsaved.get(key);
        if (!position || saving.has(position)) continue;
        // Move the attempted checkpoint to the tail before a short request
        // can cancel it. The next request starts with another source.
        unsaved.delete(key);
        unsaved.set(key, position);
        background++;
        try {
          await save(key, request.id, signal).catch(() => undefined);
        } finally {
          background--;
        }
      }
    }
    void Promise.allSettled([needed, retry()]).then(() =>
      clearTimeout(timeout),
    );
    await needed;
    request.signal.throwIfAborted();
    return failure;
  }

  const loadPosition: CancellableCallbacks["loadPosition"] = (input, signal) =>
    run(signal, () => callbacks.loadPosition(input, signal));
  const listPositions: CancellableCallbacks["listPositions"] = (
    input,
    signal,
  ) => run(signal, () => callbacks.listPositions(input, signal));
  return { queue, unsaved, savePositions, loadPosition, listPositions };
}
