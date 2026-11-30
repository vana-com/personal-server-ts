/** A process-local epoch anchored only by trusted registry response time. */
export interface StampClock {
  now(): number | null;
  refresh(registryMs: number): void;
  /** Resolve at a valid estimate strictly above `after`, or fail after a bounded wait. */
  waitUntil(after?: number): Promise<number>;
}

export class StampClockUnavailableError extends Error {
  constructor() {
    super("registry clock unavailable; retry after contacting the registry");
    this.name = "StampClockUnavailableError";
  }
}

export function createRegistryStampClock(
  options: {
    monotonicNow?: () => number;
    waitTimeoutMs?: number;
  } = {},
): StampClock {
  const monotonicNow = options.monotonicNow ?? (() => performance.now());
  const timeout = options.waitTimeoutMs ?? 5000;
  let anchorRegistryMs: number | null = null;
  let anchorMonotonic = 0;
  const estimate = (): number | null =>
    anchorRegistryMs === null
      ? null
      : anchorRegistryMs + Math.max(0, monotonicNow() - anchorMonotonic);
  return {
    now: () => {
      const e = estimate();
      return e === null ? null : Math.floor(e);
    },
    refresh(registryMs) {
      if (!Number.isSafeInteger(registryMs) || registryMs < 0) return;
      anchorRegistryMs = Math.max(estimate() ?? 0, registryMs);
      anchorMonotonic = monotonicNow();
    },
    async waitUntil(after = -1) {
      const started = monotonicNow();
      // The timer budget also bounds a suspended/lagging monotonic source.
      let waited = 0;
      for (;;) {
        const e = estimate();
        if (e !== null && Math.floor(e) > after) return Math.floor(e);
        if (waited >= timeout || monotonicNow() - started >= timeout)
          throw new StampClockUnavailableError();
        const delay = Math.min(5, timeout - waited);
        await new Promise<void>((resolve) => setTimeout(resolve, delay));
        waited += delay;
      }
    },
  };
}
