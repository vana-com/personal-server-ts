type AdmissionTimer = ReturnType<typeof setTimeout>;

interface AdmissionClock {
  now(): number;
  setTimeout(callback: () => void, ms: number): AdmissionTimer;
  clearTimeout(timer: AdmissionTimer): void;
}

interface ForegroundOptions {
  maxHoldMs: number;
  signal?: AbortSignal;
}

const systemClock: AdmissionClock = {
  now: () => performance.now(),
  setTimeout: (callback, ms) => setTimeout(callback, ms),
  clearTimeout: (timer) => clearTimeout(timer),
};

export class SaveWorkAdmissionClosed extends Error {
  constructor() {
    super("Save work admission is closed");
  }
}

interface WaitingPhase {
  eligibleAt: number;
  start(): void;
  reject(error: Error): void;
}

/** Defers entry to new background phases during a bounded save hold.
 * Admitted work uses the existing connection and storage queues.
 */
export function createSaveWorkAdmission({
  maxBackgroundWaitMs = 10_000,
  clock = systemClock,
}: { maxBackgroundWaitMs?: number; clock?: AdmissionClock } = {}) {
  const releaseHolds = new Set<() => void>();
  const waiting: WaitingPhase[] = [];
  let wakeup: AdmissionTimer | undefined;
  let closed: Error | undefined;

  function clearWakeup() {
    if (wakeup === undefined) return;
    clock.clearTimeout(wakeup);
    wakeup = undefined;
  }

  function admitWaiting() {
    clearWakeup();
    if (closed) return;

    const now = clock.now();
    let count = 0;
    for (const phase of waiting) {
      if (releaseHolds.size > 0 && phase.eligibleAt > now) break;
      phase.start();
      count++;
    }
    waiting.splice(0, count);
    const oldest = waiting[0];
    if (oldest) {
      wakeup = clock.setTimeout(
        admitWaiting,
        Math.ceil(oldest.eligibleAt - clock.now()),
      );
    }
  }

  return {
    hasForeground: () => releaseHolds.size > 0,
    async foreground<T>(
      work: () => Promise<T>,
      { maxHoldMs, signal }: ForegroundOptions,
    ): Promise<T> {
      if (closed) throw closed;
      signal?.throwIfAborted();

      const release = () => {
        if (!releaseHolds.delete(release)) return;
        clock.clearTimeout(expiry);
        signal?.removeEventListener("abort", release);
        admitWaiting();
      };
      releaseHolds.add(release);
      const expiry = clock.setTimeout(release, maxHoldMs);
      signal?.addEventListener("abort", release, { once: true });
      try {
        return await work();
      } finally {
        release();
      }
    },

    background<T>(work: () => Promise<T>): Promise<T> {
      if (closed) return Promise.reject(closed);
      return new Promise((resolve, reject) => {
        waiting.push({
          eligibleAt: clock.now() + maxBackgroundWaitMs,
          // Invoke caller code after admission has updated the queue. This
          // also forwards a synchronous throw as a promise rejection.
          start: () => resolve(Promise.resolve().then(work)),
          reject,
        });
        admitWaiting();
      });
    },

    close(): void {
      if (closed) return;
      closed = new SaveWorkAdmissionClosed();
      for (const release of releaseHolds) release();
      clearWakeup();
      for (const phase of waiting.splice(0)) phase.reject(closed);
    },
  };
}

export type SaveWorkAdmission = ReturnType<typeof createSaveWorkAdmission>;

export function startBackgroundPhase<T>(
  admit: SaveWorkAdmission["background"] | undefined,
  work: () => Promise<T>,
): Promise<T> {
  return admit ? admit(work) : work();
}
