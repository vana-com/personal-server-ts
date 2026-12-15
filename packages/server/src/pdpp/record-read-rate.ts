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
  lastRequestMs: number;
}

/** Returns whole seconds to retry, or null after consuming a request. */
export type RecordReadGrantLimiter = (grantId: string) => number | null;

// The limiter is per process. Only discard a bucket when it has fully
// recovered; evicting a depleted bucket would silently give its grant a burst.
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
  const idleMs = Math.max(60_000, Math.ceil(burstRequests / tokensPerMs));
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
    const sweep = () => {
      for (const [id, bucket] of buckets) {
        if (
          now - bucket.lastRequestMs >= idleMs &&
          availableAt(bucket, now) >= burstRequests
        ) {
          buckets.delete(id);
        }
      }
      sweepAfter = now + idleMs;
    };
    if (now >= sweepAfter) sweep();

    let bucket = buckets.get(grantId);
    if (!bucket) {
      if (buckets.size >= maxGrants) sweep();
      if (buckets.size >= maxGrants) {
        // Every bucket is busy or not yet recovered. The retry is a lower
        // bound, not a promise that one of them will be free by then.
        return retrySeconds(sweepAfter - now);
      }
      bucket = { available: burstRequests, atMs: now, lastRequestMs: now };
      buckets.set(grantId, bucket);
    }
    bucket.available = availableAt(bucket, now);
    bucket.atMs = now;
    bucket.lastRequestMs = now;
    if (bucket.available < 1) {
      return retrySeconds((1 - bucket.available) / tokensPerMs);
    }
    bucket.available -= 1;
    return null;
  };
}
