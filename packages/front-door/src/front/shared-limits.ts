import { setTimeout as sleep } from "node:timers/promises";
import { lookup } from "../state/lookup.js";
import type { RecordCodec } from "../state/record-codec.js";
import {
  ConditionFailed,
  type Item,
  type Key,
  type WriteOp,
} from "../state/state-table.js";
import {
  refill,
  sourceOf,
  waitFor,
  MAX_SOURCES,
  type Limit,
  type Bucket,
} from "./limits.js";

/** Separate from the sign-in store. No unbounded counters or address keys. */
export interface BucketStore {
  get(key: Key): Promise<Item | null>;
  write(ops: WriteOp[]): Promise<void>;
}

/** One total and a fixed number of address slots per route. On a hash
 * collision two sources share a budget. Neither gets an extra burst. */
export function createSharedLimiter(
  route: string,
  limit: Limit,
  buckets: BucketStore,
  codec: RecordCodec,
  lookupKey: Uint8Array,
  now = Date.now,
) {
  const pk = "R#" + route;
  return {
    async take(address?: string) {
      const hash = lookup(lookupKey, "address", route, sourceOf(address));
      const slot = Buffer.from(hash, "base64url").readUInt32BE() % MAX_SOURCES;
      const keys = [
        { pk, sk: "all" },
        { pk, sk: String(slot) },
      ];
      for (let attempt = 0; attempt < 12; attempt++) {
        const rows = await Promise.all(keys.map((key) => buckets.get(key)));
        const at = now();
        let wait = 0;
        const ops = keys.map((key, i): WriteOp => {
          const rate = i === 0 ? limit.total : limit.source;
          const row = rows[i];
          const stored = row
            ? (codec.open(row) as Bucket)
            : { left: rate.burst, at };
          const value = refill(stored, rate, Math.max(at, stored.at));
          wait = Math.max(wait, waitFor(value, rate));
          value.left--;
          const ttl = Math.ceil(
            (value.at + (rate.burst * rate.perMs) / rate.count) / 1000,
          );
          return {
            op: "put",
            if: row ? { rev: row.rev, body: row.body } : "absent",
            item: codec.seal({ ...key, rev: (row?.rev ?? 0) + 1, value, ttl }),
          };
        });
        if (wait > 0) return Math.ceil(wait / 1000);
        try {
          await buckets.write(ops);
          return 0;
        } catch (error) {
          if (!(error instanceof ConditionFailed)) throw error;
          await sleep(Math.random() * Math.min(100, 2 ** attempt));
        }
      }
      return 1;
    },
  };
}
