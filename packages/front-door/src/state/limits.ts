import { ownerPk } from "./lookup.js";
import type { RecordCodec } from "./record-codec.js";
import { ConditionFailed, type StateTable } from "./state-table.js";

const DAILY_CALLS = 200;

/** Charge once per call, including retries. The refund belongs to that UTC day. */
export function createDailyLimit(
  table: StateTable,
  codec: RecordCodec,
  lookupKey: Uint8Array,
  now = () => new Date(),
) {
  return async (owner: string) => {
    const pk = ownerPk(lookupKey, owner);
    const trial = { pk, sk: "trial" };
    const at = now();
    const time = at.toISOString();
    const started = await table.get(trial);
    if (started) codec.open(started);
    else {
      try {
        await table.write([
          {
            op: "put",
            item: codec.seal({ ...trial, rev: 1, value: time }),
            if: "absent",
          },
        ]);
      } catch (error) {
        if (!(error instanceof ConditionFailed)) throw error;
      }
    }
    const key = { pk, sk: "D#" + time.slice(0, 10) };
    const ttl = Math.ceil(at.getTime() / 1000) + 3 * 86400;
    if ((await table.add(key, 1, DAILY_CALLS, ttl)) === null) return null;
    return async () => {
      await table.add(key, -1, DAILY_CALLS, ttl);
    };
  };
}
