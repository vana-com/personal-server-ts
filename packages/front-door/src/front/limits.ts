/**
 * How often anyone may do what costs the front door something before it knows
 * who they are. The counters live here and never in the sign-in table: a flood
 * of addresses must not be able to fill what real sign-ins need.
 */

import { isIPv6 } from "node:net";
import type { Clock } from "./clock.js";

const SECOND = 1_000;
const HOUR = 3_600 * SECOND;
const DAY = 24 * HOUR;
export const MAX_SOURCES = 10_000;

interface Rate {
  /** At once, after a pause. */
  burst: number;
  /** Then this many, evenly, in `perMs`. */
  count: number;
  perMs: number;
}
export interface Limit {
  source: Rate;
  total: Rate;
}

/**
 * A registration is kept for 24 h and a sign-in, two records, for 70 minutes.
 * Both totals together stay below half of the sign-in table, in records and in
 * bytes; `limits.test.ts` does the sum with the largest ones. Claude registers
 * from a few addresses for all of its users, so one address may do much there.
 */
export const LIMITS = {
  register: {
    source: { burst: 100, count: 1_000, perMs: DAY },
    total: { burst: 300, count: 2_000, perMs: DAY },
  },
  authorize: {
    source: { burst: 20, count: 60, perMs: HOUR },
    total: { burst: 150, count: 600, perMs: HOUR },
  },
  /** Asks the Gateway about an owner that anyone may name. */
  readiness: {
    source: { burst: 120, count: 1_800, perMs: HOUR },
    total: { burst: 500, count: 20_000, perMs: HOUR },
  },
} as const satisfies Record<string, Limit>;

/** What a caller may make the sign-in table keep, per record. */
export const MAX_REGISTER_BYTES = 4 * 1024;
export const MAX_AUTHORIZE_QUERY = 2 * 1024;

export interface Limiter {
  /** 0 to go on, or the seconds after which it is worth another try. */
  take(address: string | undefined): number;
  sources(): number;
}

export interface Bucket {
  left: number;
  at: number;
}

export function createLimiter(limit: Limit, clock: Clock): Limiter {
  const { source, total } = limit;
  const all: Bucket = { left: total.burst, at: clock.now() };
  /** Oldest use first. */
  const sources = new Map<string, Bucket>();
  const fullAfterMs = (source.burst * source.perMs) / source.count;

  return {
    sources: () => sources.size,
    take(address) {
      const now = clock.now();
      for (const [name, { at }] of sources) {
        if (now - at < fullAfterMs) break;
        sources.delete(name);
      }
      const name = sourceOf(address);
      const own = refill(
        { left: source.burst, at: now, ...sources.get(name) },
        source,
        now,
      );
      refill(all, total, now);
      const wait = Math.max(waitFor(own, source), waitFor(all, total));
      if (wait > 0) return Math.ceil(wait / SECOND);
      own.left--;
      all.left--;
      // Only here: a refused address costs no memory.
      sources.delete(name);
      sources.set(name, own);
      if (sources.size > MAX_SOURCES)
        sources.delete(sources.keys().next().value as string);
      return 0;
    },
  };
}

export function refill(
  bucket: Bucket,
  { burst, count, perMs }: Rate,
  now: number,
) {
  const added = ((now - bucket.at) * count) / perMs;
  bucket.left = Math.min(burst, bucket.left + added);
  bucket.at = now;
  return bucket;
}

export function waitFor({ left }: Bucket, { count, perMs }: Rate): number {
  return left >= 1 ? 0 : ((1 - left) * perMs) / count;
}

/** One IPv6 customer has a /64, so its addresses count as one. */
export function sourceOf(address = ""): string {
  const mapped = /^::ffff:([0-9.]+)$/i.exec(address)?.[1];
  if (mapped) return mapped;
  if (!isIPv6(address)) return address;
  const [head = "", tail] = address.toLowerCase().split("%")[0]!.split("::");
  const left = head === "" ? [] : head.split(":");
  const right = tail ? tail.split(":").length : 0;
  const zeros = tail === undefined ? 0 : 8 - left.length - right;
  const groups = [
    ...left,
    ...Array<string>(Math.max(0, zeros)).fill("0"),
    ...(tail ? tail.split(":") : []),
  ];
  return groups
    .slice(0, 4)
    .map((group) => parseInt(group, 16).toString(16))
    .join(":");
}
