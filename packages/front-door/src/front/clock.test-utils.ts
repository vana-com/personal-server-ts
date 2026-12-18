import type { Clock } from "./clock.js";

export interface FakeClock extends Clock {
  pending(): number;
  /** Synchronous work consumes time without yielding to queued timers. */
  elapse(ms: number): void;
  /** Moves the time, runs what is due in order, and lets promises settle. */
  advance(ms: number): Promise<void>;
}

/** Real sockets go on meanwhile, so a step waits for them as well. */
export async function settle(realMs = 0): Promise<void> {
  if (realMs) await new Promise((resolve) => setTimeout(resolve, realMs));
  for (let turn = 0; turn < 5; turn++)
    await new Promise((resolve) => setImmediate(resolve));
}

/** `realMs`: given to real sockets at each step. A busy machine needs more. */
export function createFakeClock(realMs = 0): FakeClock {
  let now = 1_000;
  const timers = new Set<{ at: number; task: () => void }>();
  return {
    now: () => now,
    pending: () => timers.size,
    elapse(ms) {
      now += ms;
    },
    after(ms, task) {
      const timer = { at: now + ms, task };
      timers.add(timer);
      return () => void timers.delete(timer);
    },
    async advance(ms) {
      await settle(realMs);
      const end = now + ms;
      for (;;) {
        const [next] = [...timers]
          .filter(({ at }) => at <= end)
          .sort((a, b) => a.at - b.at);
        if (!next) break;
        timers.delete(next);
        now = Math.max(now, next.at);
        next.task();
        await settle(realMs);
      }
      now = end;
      await settle(realMs);
    },
  };
}

/** Compatible with Node 20. */
export function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}
