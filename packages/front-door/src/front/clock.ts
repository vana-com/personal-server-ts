/** Time for everything that waits, so that tests can move it by hand. */
export interface Clock {
  /** Milliseconds that only go forward. Not a date. */
  now(): number;
  /** Runs `task` once, later. Returns a function that takes it back. */
  after(ms: number, task: () => void): () => void;
}

export const systemClock: Clock = {
  now: () => performance.now(),
  after(ms, task) {
    const timer = setTimeout(task, ms);
    return () => clearTimeout(timer);
  },
};

/** Rejects when `signal` aborts, with its reason. Never stays pending after. */
export function pause(
  clock: Clock,
  ms: number,
  signal?: AbortSignal,
): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const stop = () => {
      cancel();
      reject(signal!.reason);
    };
    const cancel = clock.after(ms, () => {
      signal?.removeEventListener("abort", stop);
      resolve();
    });
    signal?.addEventListener("abort", stop, { once: true });
  });
}

/** `work`, or the reason of `signal` if that comes first. */
export function untilAborted<T>(
  work: Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  return new Promise((resolve, reject) => {
    const stop = () => reject(signal.reason);
    if (signal.aborted) stop();
    signal.addEventListener("abort", stop, { once: true });
    void work
      .then(resolve, reject)
      .finally(() => signal.removeEventListener("abort", stop));
  });
}

/** A lost RPC cannot hold a place forever. A timed-out operation can still
 * create a resource, so its eventual owner must dispose of a late reply. */
export function bounded<T>(
  clock: Clock,
  work: Promise<T>,
  options: {
    ms?: number;
    signal?: AbortSignal;
    late?: (result: T) => void;
    timeout?: Error;
  } = {},
): Promise<T> {
  return new Promise((resolve, reject) => {
    let finished = false;
    const { signal } = options;
    const stop = () => {
      finished = true;
      cancel();
      signal?.removeEventListener("abort", abort);
    };
    const abort = () => {
      stop();
      reject(signal!.reason);
    };
    const cancel = clock.after(options.ms ?? 10000, () => {
      stop();
      reject(options.timeout ?? new Error("Timed out"));
    });
    if (signal?.aborted) abort();
    else signal?.addEventListener("abort", abort, { once: true });
    void work.then(
      (value) => {
        if (finished) {
          options.late?.(value);
          return;
        }
        stop();
        resolve(value);
      },
      (error) => {
        stop();
        reject(error);
      },
    );
  });
}
