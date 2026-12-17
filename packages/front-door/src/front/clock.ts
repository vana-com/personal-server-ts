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
  let cancel!: () => void;
  const elapsed = new Promise<void>((resolve) => {
    cancel = clock.after(ms, resolve);
  });
  return signal ? untilAborted(elapsed, signal).finally(cancel) : elapsed;
}

/** Dispose of a successful reply if cancellation won the race. */
export function untilAborted<T>(
  work: Promise<T>,
  signal: AbortSignal,
  late?: (value: T) => void,
): Promise<T> {
  return new Promise((resolve, reject) => {
    const stop = () => reject(signal.reason);
    if (signal.aborted) stop();
    else signal.addEventListener("abort", stop, { once: true });
    void work
      .then((value) => {
        if (signal.aborted) late?.(value);
        else resolve(value);
      }, reject)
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
  const deadline = new AbortController();
  const signal = options.signal
    ? AbortSignal.any([deadline.signal, options.signal])
    : deadline.signal;
  const cancel = clock.after(options.ms ?? 10000, () =>
    deadline.abort(options.timeout ?? new Error("Timed out")),
  );
  return untilAborted(work, signal, options.late).finally(cancel);
}
