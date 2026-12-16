import type { LocalHistory } from "../localdb/history.js";
import type { ListedScope, LocalListing } from "../localdb/listing.js";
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
  /** `ready`, `absent` (the owner has no such source), or why it is neither. */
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
  /** The longest one read waits for its sources. */
  readonly waitMs: number;
  /** `null` is the owner: every source. */
  forGrant(scopes: readonly string[] | null): OnDemandGrantReads;
  /** Run work that holds a whole scope in memory, a few at a time. */
  inTurn<T>(work: () => Promise<T>): Promise<T>;
}
