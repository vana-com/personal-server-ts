// Cross-cycle download retry memory.
//
// downloadAll re-lists the owner's data points every sync cycle (the cursor
// only advances past fully-successful pages, and a single-page listing has no
// nextCursor at all), so without memory a record whose blob fails to download
// is re-fetched on every cycle. With the DCR page triggering a sync per
// readiness poll, one missing blob produced a 700+ request 404 storm against
// storage (2026-07-08 prod incident).
//
// Policy:
//   - non-retryable failures (deterministic — e.g. HTTP 404: the blob is not
//     there and waiting cannot heal it): never attempt again for the lifetime
//     of this memory (one attempt per boot session).
//   - retryable failures (transient — 5xx, network): exponential backoff,
//     capped at DEFAULT_MAX_TRANSIENT_ATTEMPTS attempts, then give up for the
//     session.
//
// Keys pair the record id with its expectedVersion (`downloadRetryKey`), so a
// re-registered version — new bytes under a new blob key — always gets a
// fresh set of attempts.

export type DownloadAttemptDecision = "attempt" | "backoff" | "give-up";

export interface DownloadRetryMemoryOptions {
  /** Attempt cap for retryable failures (default 5). */
  maxTransientAttempts?: number;
  /** Base backoff, doubled per failed attempt (default 30s). */
  backoffBaseMs?: number;
  /** Longest backoff between two attempts (default: no limit). */
  backoffMaxMs?: number;
  /** Clock override for tests. */
  now?: () => number;
}

export const DEFAULT_MAX_TRANSIENT_ATTEMPTS = 5;
export const DEFAULT_BACKOFF_BASE_MS = 30_000;

export interface DownloadRetryMemory {
  /** Whether the next download of `key` should run, wait, or never happen. */
  decide(key: string): DownloadAttemptDecision;
  /** The last failure of `key`, when it keeps the next download from running. */
  blockedBy(key: string): DownloadFailure | null;
  /** Record a failed attempt; `retryable` follows the issue classification. */
  recordFailure(key: string, retryable: boolean, stage?: string): void;
  /** Clear the failure history after a successful download. */
  recordSuccess(key: string): void;
  /**
   * The listing restarted from the beginning (repair pass / full
   * reconcile) — give transient failures a fresh attempt budget so the
   * reset can actually re-fetch what it re-lists. Deterministic (404)
   * entries stay dead: re-listing doesn't make missing bytes appear.
   */
  onListingReset(): void;
}

export interface DownloadFailure {
  retryable: boolean;
  /**
   * Where the download failed, as the issue classification names it, or
   * `too_large` for a file above this server's limit.
   */
  stage?: string;
}

/** Retry-memory key for a data-point record: id + version. */
export function downloadRetryKey(record: {
  id: string;
  expectedVersion: string;
}): string {
  return `${record.id}@${record.expectedVersion}`;
}

interface RetryEntry {
  attempts: number;
  nextRetryAtMs: number;
  permanent: boolean;
  stage?: string;
}

export function createDownloadRetryMemory(
  options: DownloadRetryMemoryOptions = {},
): DownloadRetryMemory {
  const maxTransientAttempts =
    options.maxTransientAttempts ?? DEFAULT_MAX_TRANSIENT_ATTEMPTS;
  const backoffBaseMs = options.backoffBaseMs ?? DEFAULT_BACKOFF_BASE_MS;
  const backoffMaxMs = options.backoffMaxMs ?? Infinity;
  const now = options.now ?? Date.now;
  // DPv2 keys one record per (owner, scope), so the map stays small — no
  // eviction needed.
  const entries = new Map<string, RetryEntry>();

  function decide(key: string): DownloadAttemptDecision {
    const entry = entries.get(key);
    if (!entry) return "attempt";
    if (entry.permanent || entry.attempts >= maxTransientAttempts) {
      return "give-up";
    }
    return now() < entry.nextRetryAtMs ? "backoff" : "attempt";
  }

  return {
    decide,

    blockedBy(key) {
      const entry = entries.get(key);
      if (!entry || decide(key) === "attempt") return null;
      return { retryable: !entry.permanent, stage: entry.stage };
    },

    recordFailure(key, retryable, stage) {
      if (!retryable) {
        entries.set(key, {
          attempts: 0,
          nextRetryAtMs: 0,
          permanent: true,
          stage,
        });
        return;
      }
      const attempts = (entries.get(key)?.attempts ?? 0) + 1;
      entries.set(key, {
        attempts,
        nextRetryAtMs:
          now() + Math.min(backoffBaseMs * 2 ** (attempts - 1), backoffMaxMs),
        permanent: false,
        stage,
      });
    },

    recordSuccess(key) {
      entries.delete(key);
    },

    onListingReset() {
      for (const [key, entry] of entries) {
        if (!entry.permanent) {
          entries.delete(key);
        }
      }
    },
  };
}
