/**
 * Loads of old files by name, for a server that holds only what requests ask
 * for. Nothing is uploaded or deleted there, so a load waits only for another
 * load of the same scope, and each has a deadline.
 */
import type { ScopeLoad } from "../scope-load.js";
import {
  createDownloadRetryMemory,
  type DownloadRetryMemory,
} from "../retry-memory.js";
import {
  downloadScopes,
  unlessAborted,
  type DownloadScopesOptions,
  type DownloadWorkerDeps,
} from "./download.js";
import { createFileRoom, type FileLimits } from "./file-room.js";

const DEFAULT_LIMIT_MS = 20_000;

/** What one call asks of a load. */
export interface HydrateScopesOptions {
  /** Download at most this many scopes (see `DownloadScopesOptions.limit`). */
  limit?: number;
  /** The caller's: once aborted, the work ends and stores nothing. */
  signal?: AbortSignal;
  /** How long `canSync` may take, if less than the load itself may. */
  checkWithinMs?: number;
  /**
   * Aborts when the caller has read what it loaded. Until then, or until
   * `signal` aborts, its files make no room for others. See
   * `SyncManagerOptions.requestedFileLimits`.
   */
  heldUntil?: AbortSignal;
}

export interface RequestedScopeLoads {
  /** Aborts with `stop`. */
  readonly stopped: AbortSignal;
  /** The time one call has, less if `caller` aborts or the loads stop. */
  deadline(caller?: AbortSignal): AbortSignal;
  /** One outcome per scope, as `downloadScopes`. */
  load(
    deps: DownloadWorkerDeps,
    scopes: string[],
    signal: AbortSignal,
    options?: Pick<HydrateScopesOptions, "limit" | "heldUntil" | "signal"> &
      Pick<DownloadScopesOptions, "onLoad">,
  ): Promise<ScopeLoad[]>;
  /** For an account that reads no files any more. */
  forgetRefusals(): void;
  stop(): void;
  /** Loads run again after a `stop`. */
  reopen(): void;
  /** Resolves when no load is past its last check and still storing a file. */
  settled(): Promise<void>;
}

/** People ask again, so an outage never ends the tries. */
export const createRequestedRetryMemory = (): DownloadRetryMemory =>
  createDownloadRetryMemory({
    maxTransientAttempts: Infinity,
    backoffBaseMs: 5_000,
    backoffMaxMs: 60_000,
  });

export function createRequestedScopeLoads(options: {
  readonly storage: DownloadWorkerDeps["storage"];
  readonly retryMemory: DownloadRetryMemory;
  /** Most time one call may take. Default 20 s. */
  readonly limitMs?: number;
  /** Absent: no limit on the files. */
  readonly files?: FileLimits;
}): RequestedScopeLoads {
  const { limitMs = DEFAULT_LIMIT_MS, retryMemory } = options;
  const newestSeen = new Map<string, number>();
  const turns = new Map<string, Promise<unknown>>();
  const room = options.files && createFileRoom(options.files, options.storage);
  let stopping = new AbortController();

  async function inTurn<T>(
    scope: string,
    signal: AbortSignal,
    work: () => Promise<T>,
  ): Promise<T> {
    const before = turns.get(scope);
    const turn = (async () => {
      await before;
      signal.throwIfAborted();
      return work();
    })();
    const ended = turn.then(
      () => undefined,
      () => undefined,
    );
    turns.set(scope, ended);
    void ended.then(() => {
      if (turns.get(scope) === ended) turns.delete(scope);
    });
    return unlessAborted(turn, signal);
  }

  return {
    get stopped() {
      return stopping.signal;
    },
    deadline: (caller) =>
      AbortSignal.any([
        stopping.signal,
        AbortSignal.timeout(limitMs),
        ...(caller ? [caller] : []),
      ]),
    load(
      deps,
      scopes,
      signal,
      { limit, heldUntil, signal: caller, onLoad } = {},
    ) {
      const done =
        heldUntil && caller ? AbortSignal.any([heldUntil, caller]) : heldUntil;
      return downloadScopes(deps, scopes, {
        retryMemory,
        limit,
        onLoad,
        current: {
          newestSeen,
          inTurn,
          signal,
          files: room?.forCall(signal, done),
        },
      });
    },
    forgetRefusals: () => room?.forgetRefusals(),
    stop: () => stopping.abort(new Error("Sync stopped")),
    reopen() {
      if (stopping.signal.aborted) stopping = new AbortController();
    },
    async settled() {
      await Promise.all(turns.values());
    },
  };
}
