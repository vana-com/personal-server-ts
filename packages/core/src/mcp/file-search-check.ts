/**
 * A search of old files checks its access to a file once, not at every page.
 * This is what its answer still owes before it may leave: its log entries
 * written, and then the same access checks made again. The read client checks
 * once only when it is given one of these, so neither comes without the other.
 */
export interface FileSearchCheck {
  /** Aborts when nobody waits for the answer any more. */
  readonly signal: AbortSignal;
  /** The read client: an access check that passed, and a log entry begun. */
  passed(check: () => Promise<unknown>): void;
  logging(written: Promise<void>): void;
  /** The answer: rejects unless every log entry was written. */
  allLogged(): Promise<void>;
  /** The answer: rejects unless every access check passes again. */
  checkAgain(): Promise<void>;
}

export function createFileSearchCheck(signal: AbortSignal): FileSearchCheck {
  const checks: (() => Promise<unknown>)[] = [];
  const writes: Promise<void>[] = [];
  return {
    signal,
    passed: (check) => void checks.push(check),
    logging: (written) => void writes.push(written),
    allLogged: async () => void (await Promise.all(writes)),
    checkAgain: async () =>
      void (await Promise.all(checks.map((check) => check()))),
  };
}
