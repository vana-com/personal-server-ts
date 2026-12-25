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

export interface BackgroundWaitBudget {
  waitedMs: number;
  waitingPhases: number;
  waitingSince?: number;
}

interface WaitingPhase {
  eligibleAt: number;
  budget?: BackgroundWaitBudget;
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
    let through: WaitingPhase | undefined;
    let next = Infinity;
    for (const phase of waiting) {
      if (releaseHolds.size === 0 || phase.eligibleAt <= now) {
        through = phase;
        next = Infinity;
      } else {
        next = Math.min(next, phase.eligibleAt);
      }
    }
    // Admit the due phase along with every predecessor, in queue order.
    if (through) {
      for (const phase of waiting) {
        finishWaiting(phase, now);
        phase.start();
        if (phase === through) break;
      }
    }
    if (waiting.size > 0) {
      wakeup = clock.setTimeout(admitWaiting, Math.ceil(next - clock.now()));
    }
  }

  function finishWaiting(phase: WaitingPhase, now: number) {
    waiting.delete(phase);
    const { budget } = phase;
    if (!budget) return;
    budget.waitingPhases--;
    if (budget.waitingSince !== undefined) {
      // Charge the shared interval once, even if the admitted prefix leaves
      // a parallel phase from this operation in the queue.
      budget.waitedMs += now - budget.waitingSince;
      budget.waitingSince = budget.waitingPhases > 0 ? now : undefined;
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

    background<T>(
      work: () => Promise<T>,
      budget?: BackgroundWaitBudget,
    ): Promise<T> {
      if (closed) return Promise.reject(closed);
      const now = clock.now();
      if (budget) {
        budget.waitingPhases++;
        if (releaseHolds.size > 0) budget.waitingSince ??= now;
      }
      const eligibleAt =
        (budget?.waitingSince ?? now) +
        Math.max(0, maxBackgroundWaitMs - (budget?.waitedMs ?? 0));
      return new Promise((resolve, reject) => {
        waiting.add({
          eligibleAt,
          budget,
          // Run caller code after admission has updated the queue.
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
      const now = clock.now();
      for (const phase of waiting) {
        finishWaiting(phase, now);
        phase.reject(closed);
      }
    },
  };
}

export type SaveWorkAdmission = ReturnType<typeof createSaveWorkAdmission>;

export function createBackgroundWaitBudget(): BackgroundWaitBudget {
  return { waitedMs: 0, waitingPhases: 0 };
}

/** Give an operation's phases one budget for time spent waiting for saves.
 * If the caller already bound a budget, its outer scope still applies.
 */
export function shareBackgroundWaitBudget(
  admit: SaveWorkAdmission["background"] | undefined,
  shared?: BackgroundWaitBudget,
): SaveWorkAdmission["background"] | undefined {
  if (!admit) return undefined;
  const budget = shared ?? createBackgroundWaitBudget();
  return (work) => admit(work, budget);
}

export function startBackgroundPhase<T>(
  admit: SaveWorkAdmission["background"] | undefined,
  work: () => Promise<T>,
): Promise<T> {
  return admit ? admit(work) : work();
}
