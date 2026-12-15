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

// The limiter is per process. Only discard a bucket when it has fully
// recovered; evicting a depleted bucket would silently give its grant a burst.
// A fully recovered bucket is discarded however recently it was used: one
// born again is full too, so dropping it grants nothing extra. Requests
// (refused ones too) never keep a bucket alive; only an unrecovered balance
// does, so a full table of busy grants cannot lock a new grant out for good.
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
  const retrySeconds = (waitMs: number) => Math.max(1, Math.ceil(waitMs / 1000));
  const availableAt = (bucket: Bucket, now: number) =>
    Math.min(burstRequests, bucket.available + (now - bucket.atMs) * tokensPerMs);

  return (grantId) => {
    // A backwards wall clock does not issue credit or move expiry earlier.
    const now = Math.max(highWater, nowMs());
    if (!Number.isFinite(now)) return 1;
    highWater = now;
    // Drops every recovered bucket. Returns the milliseconds until the
    // first remaining bucket recovers, or Infinity when none remain.
    const sweep = () => {
      let soonest = Number.POSITIVE_INFINITY;
      for (const [id, bucket] of buckets) {
        const available = availableAt(bucket, now);
        if (available >= burstRequests) {
          buckets.delete(id);
        } else {
          soonest = Math.min(soonest, (burstRequests - available) / tokensPerMs);
        }
      }
      sweepAfter = now + sweepEveryMs;
      return soonest;
    };
    if (now >= sweepAfter) sweep();

    let bucket = buckets.get(grantId);
    if (!bucket) {
      if (buckets.size >= maxGrants) {
        const soonest = sweep();
        // Every bucket is still depleted. A slot opens when the first one
        // recovers, so that is the earliest a new grant can be admitted.
        if (buckets.size >= maxGrants) return retrySeconds(soonest);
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
