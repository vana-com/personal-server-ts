export interface RecordReadRatePolicy {
  /** Maximum immediate requests charged to one active grant. */
  burstRequests: number;
  /** Requests credited to one grant each second. */
  requestsPerSecond: number;
  maxGrants?: number;
}

interface Bucket {
  available: number;
  atMs: number;
}

/** Returns whole seconds to retry, or null after consuming a request. */
export type RecordReadGrantLimiter = (grantId: string) => number | null;

// The limiter is per process, with one bucket per GRANT (not per app: an app
// with N grants has N budgets). A fully recovered bucket is discarded, since
// one born again is full too. The table holds at most `maxGrants` buckets and
// a full table is never a reason to refuse a grant: a new grant evicts the
// bucket closest to full. That forgives the evicted grant its debt, which is
// the smallest debt in the table, so the most any admission can forgive is
// that amount; with fewer than `maxGrants` grants active at once nothing is
// ever forgiven. Requests (refused ones too) never keep a bucket alive; only
// an unrecovered balance does.
export function recordReadGrantLimiter(
  policy: RecordReadRatePolicy,
  nowMs: () => number,
): RecordReadGrantLimiter {
  const { burstRequests, requestsPerSecond, maxGrants = 4096 } = policy;
  if (
    !Number.isSafeInteger(burstRequests) ||
    burstRequests < 1 ||
    !Number.isFinite(requestsPerSecond) ||
    requestsPerSecond < 1 ||
    !Number.isSafeInteger(maxGrants) ||
    maxGrants < 1
  ) {
    throw new RangeError("Invalid record read rate policy");
  }
  const buckets = new Map<string, Bucket>();
  const tokensPerMs = requestsPerSecond / 1000;
  // How often the whole map is swept for recovered buckets.
  const sweepEveryMs = Math.max(60_000, Math.ceil(burstRequests / tokensPerMs));
  let highWater = Number.NEGATIVE_INFINITY;
  let sweepAfter = Number.NEGATIVE_INFINITY;
  const retrySeconds = (waitMs: number) =>
    Math.max(1, Math.ceil(waitMs / 1000));
  const availableAt = (bucket: Bucket, now: number) =>
    Math.min(
      burstRequests,
      bucket.available + (now - bucket.atMs) * tokensPerMs,
    );

  return (grantId) => {
    // A backwards wall clock does not issue credit or move expiry earlier.
    const now = Math.max(highWater, nowMs());
    if (!Number.isFinite(now)) return 1;
    highWater = now;
    // Drops every recovered bucket, at most once per sweep interval.
    if (now >= sweepAfter) {
      for (const [id, bucket] of buckets)
        if (availableAt(bucket, now) >= burstRequests) buckets.delete(id);
      sweepAfter = now + sweepEveryMs;
    }

    let bucket = buckets.get(grantId);
    if (!bucket) {
      if (buckets.size >= maxGrants) {
        // Full: evict the bucket closest to full (smallest debt forgiven).
        let evict: string | undefined;
        let most = Number.NEGATIVE_INFINITY;
        for (const [id, held] of buckets) {
          const available = availableAt(held, now);
          if (available > most) {
            most = available;
            evict = id;
          }
        }
        if (evict !== undefined) buckets.delete(evict);
      }
      bucket = { available: burstRequests, atMs: now };
      buckets.set(grantId, bucket);
    }
    bucket.available = availableAt(bucket, now);
    bucket.atMs = now;
    if (bucket.available < 1) {
      return retrySeconds((1 - bucket.available) / tokensPerMs);
    }
    bucket.available -= 1;
    return null;
  };
}
