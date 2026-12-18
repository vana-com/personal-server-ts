import type { HostedSourcePosition } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { CallbackFailed, type CancellableCallbacks } from "./callbacks.js";
import type { LiveRequest } from "./live-requests.js";

const SAVE_WAIT_MS = 2_000;
const CONCURRENCY = 8;
const BACKGROUND_CONCURRENCY = 2;

type Failure = "full" | "unavailable";
interface Pending {
  readonly position: HostedSourcePosition;
  readonly generation: number;
  saving?: Saving;
}

interface Saving {
  signal: AbortSignal;
  done: Promise<void>;
}

export function createPositionWriter(
  callbacks: CancellableCallbacks,
  invalidate: (
    position: HostedSourcePosition,
    reason: "behind" | "conflict",
  ) => void = () => {},
) {
  const generations = new Map<string, number>();
  const generation = (key: string) => generations.get(key) ?? 0;
  const unsaved = new Map<string, Pending>();
  function queue(key: string, position: HostedSourcePosition) {
    unsaved.set(key, { position, generation: generation(key) });
  }
  function setGeneration(key: string, value: number) {
    generations.set(key, value);
    unsaved.delete(key);
  }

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
      const pending = unsaved.get(key);
      if (!pending) return;
      const { position, generation: started, saving: other } = pending;
      if (other) {
        try {
          return await other.done;
        } catch (error) {
          // A shared callback can lose its own live request. Retry under ours.
          if (!other.signal.aborted) throw error;
        }
        continue;
      }
      const done = run(signal, async () => {
        // A reset can also happen while this attempt waits for a slot.
        if (started !== generation(key)) return;
        try {
          const behind = await callbacks.savePosition(
            { requestId, position },
            signal,
          );
          if (behind) {
            invalidate(position, "behind");
          } else if (unsaved.get(key) === pending) {
            unsaved.delete(key);
          }
        } catch (error) {
          // Even an old attempt can tell us the store rejected our history.
          if (error instanceof CallbackFailed && error.status === 412) {
            invalidate(position, "conflict");
          } else if (started !== generation(key)) return;
          throw error;
        }
      }).finally(() => {
        pending.saving = undefined;
      });
      pending.saving = { signal, done };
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
    for (const [key, { position, saving }] of unsaved) {
      if (!access.mayReadSource(position.connector)) continue;
      if (positionKeys.has(key)) used.push(key);
      else if (!saving) pending.push(key);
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
        const entry = unsaved.get(key);
        if (!entry || entry.saving) continue;
        // Move the attempted checkpoint to the tail before a short request
        // can cancel it. The next request starts with another source.
        unsaved.delete(key);
        unsaved.set(key, entry);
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
  return {
    queue,
    setGeneration,
    unsaved,
    savePositions,
    loadPosition,
    listPositions,
  };
}
