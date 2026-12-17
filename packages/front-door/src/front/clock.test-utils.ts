import type { Clock } from "./clock.js";

export interface FakeClock extends Clock {
  pending(): number;
  /** Moves the time, runs what is due in order, and lets promises settle. */
  advance(ms: number): Promise<void>;
}

/** Real sockets go on meanwhile, so a step waits for them as well. */
export async function settle(): Promise<void> {
  for (let turn = 0; turn < 5; turn++)
    await new Promise((resolve) => setImmediate(resolve));
}

export function createFakeClock(): FakeClock {
  let now = 1_000;
  const timers = new Set<{ at: number; task: () => void }>();
  return {
    now: () => now,
    pending: () => timers.size,
    after(ms, task) {
      const timer = { at: now + ms, task };
      timers.add(timer);
      return () => void timers.delete(timer);
    },
    async advance(ms) {
      await settle();
      const end = now + ms;
      for (;;) {
        const [next] = [...timers]
          .filter(({ at }) => at <= end)
          .sort((a, b) => a.at - b.at);
        if (!next) break;
        timers.delete(next);
        now = Math.max(now, next.at);
        next.task();
        await settle();
      }
      now = end;
      await settle();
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
