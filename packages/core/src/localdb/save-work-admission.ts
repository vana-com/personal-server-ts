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

interface BackgroundDeadline {
  eligibleAt?: number;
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
  const waiting = new Set<WaitingPhase>();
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
    let next = Infinity;
    for (const phase of waiting) {
      if (releaseHolds.size > 0 && phase.eligibleAt > now) {
        next = Math.min(next, phase.eligibleAt);
        continue;
      }
      waiting.delete(phase);
      phase.start();
    }
    // A continuation can have an earlier deadline than a newer queued phase.
    if (waiting.size > 0) {
      wakeup = clock.setTimeout(admitWaiting, Math.ceil(next - clock.now()));
    }
  }

  return {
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

    background<T>(
      work: () => Promise<T>,
      deadline?: BackgroundDeadline,
    ): Promise<T> {
      if (closed) return Promise.reject(closed);
      const eligibleAt =
        deadline?.eligibleAt ?? clock.now() + maxBackgroundWaitMs;
      if (deadline && releaseHolds.size > 0) deadline.eligibleAt = eligibleAt;
      return new Promise((resolve, reject) => {
        waiting.add({
          eligibleAt,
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
      for (const phase of waiting) phase.reject(closed);
      waiting.clear();
    },
  };
}

export type SaveWorkAdmission = ReturnType<typeof createSaveWorkAdmission>;

/** Give each phase of this operation the deadline set at its first deferral.
 * If the caller already bound a deadline, its outer scope still applies.
 */
export function shareBackgroundDeadline(
  admit: SaveWorkAdmission["background"] | undefined,
): SaveWorkAdmission["background"] | undefined {
  if (!admit) return undefined;
  const deadline: BackgroundDeadline = {};
  return (work) => admit(work, deadline);
}

export function startBackgroundPhase<T>(
  admit: SaveWorkAdmission["background"] | undefined,
  work: () => Promise<T>,
): Promise<T> {
  return admit ? admit(work) : work();
}
