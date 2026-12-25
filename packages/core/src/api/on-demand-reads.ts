import type { LocalHistory } from "../localdb/history.js";
import type { ListedScope, LocalListing } from "../localdb/listing.js";
import type { ScopeLoad } from "../sync/scope-load.js";
import type {
  ReadDecision,
  ResolveInput,
  StreamedReadDecision,
} from "../stream-sync-read/index.js";

/** How one source a caller may read stands on a server that loads on demand. */
export interface StreamSourceNotice {
  /** The connector, and the name a person knows it by. */
  readonly source: string;
  readonly name: string;
  /**
   * `ready`, `absent` (the owner has no such source), or why it is neither.
   * `incomplete`: its last import did not finish, so a scope is not listed.
   */
  readonly state: string;
  readonly message?: string;
  readonly retryable?: boolean;
  /** The scopes asked for that read from this source. */
  readonly scopes: readonly string[];
}

/** Stream reads limited to the sources some scopes name. */
export interface OnDemandGrantReads {
  resolve(input: ResolveInput): Promise<ReadDecision>;
  resolveStreaming(input: ResolveInput): Promise<StreamedReadDecision>;
  /** `sources` names every source asked for, so a missing one is not "empty". */
  list(input: Parameters<LocalListing["listScopes"]>[0]): Promise<{
    readonly scopes: readonly ListedScope[];
    readonly sources: readonly StreamSourceNotice[];
  }>;
  readonly history: Pick<LocalHistory, "versions" | "lineage">;
}

/**
 * Stream reads of a server that holds no data until a request needs it. The
 * caller checks the grant first, and passes the scopes the grant covers.
 */
export interface OnDemandStreamReads {
  /**
   * Load what some scopes or patterns read from, and say what each came to. A
   * pattern answers for each scope under it. Never rejects.
   *
   * At most `limit` scopes load, chosen by `takePlaces`; the others are
   * `over_limit`. Once `signal` aborts nothing more is begun.
   */
  load(
    scopes: readonly string[],
    options?: { limit?: number; signal?: AbortSignal },
  ): Promise<ScopeLoad[]>;
  /** `null` is the owner: every source. Each read waits as `load` does. */
  forGrant(scopes: readonly string[] | null): OnDemandGrantReads;
  /**
   * Wait for a turn to hold a whole scope in memory; only a few do at a time.
   * Resolves with what gives the turn back. An abort ends only the wait: the
   * scope is in memory until its reader is done. `load` and check the grant
   * first, because a wait inside a turn keeps every other read out.
   */
  takeTurn(signal?: AbortSignal): Promise<() => void>;
  /**
   * The same reads for one request that loads and then reads, from now: all
   * its waits together end at `deadlineAt`. A read of it only confirms what
   * `load` loaded, so it waits a few seconds at most, however much is left.
   */
  forRequest(): OnDemandRequestReads;
  /**
   * The same reads for one request that reads without `load`, and that began
   * at `startedAt` (epoch milliseconds): all its waits end together.
   */
  since(startedAt: number): OnDemandRequestReads;
}

export interface OnDemandRequestReads extends OnDemandStreamReads {
  /** Epoch milliseconds. */
  readonly deadlineAt: number;
  /**
   * Is every source these reads answered from still at the newest position this
   * process has seen, and those that a pattern was expanded to still all there
   * are? Ask right before the answer leaves.
   */
  isNewest(): boolean;
  /**
   * For an answer that is not the newest and cannot be made again: bring its
   * sources up to date, within a few seconds. Then `isStillHeld` can tell
   * whether anything it was made from was deleted since. Never rejects.
   */
  catchUp(): Promise<void>;
  isStillHeld(): boolean;
  /**
   * The same reads, with the same deadline, for one answer of the request. They
   * keep what was loaded for it; `afresh`, for an answer that is made again,
   * keeps nothing.
   */
  forAnswer(options?: { afresh?: boolean }): OnDemandRequestReads;
}
