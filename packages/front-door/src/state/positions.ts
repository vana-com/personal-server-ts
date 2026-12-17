import type { HostedSourcePosition } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { isFurther, type Positions } from "../front/positions.js";
import { lookup } from "./lookup.js";
import type { RecordCodec } from "./record-codec.js";
import { ConditionFailed, type StateTable } from "./state-table.js";

// One base64url digit selects one of 64 independently updated lists. At
// 8 KiB each, even a full set leaves half the keeper's 1 MiB for other fields.
const PREFIX = "P#v2#";
const LIST_BYTES = 8 * 1024;

/** The handoff and callbacks use the same identity and epoch as the pool. */
export function createStoredPositions(
  table: StateTable,
  codec: RecordCodec,
  lookupKey: Uint8Array,
): Positions {
  const partition = (identity: string) =>
    "O#" + lookup(lookupKey, "identity", identity);
  return {
    async of(identity) {
      const rows = await table.query(partition(identity), PREFIX);
      return rows.flatMap((row) => codec.open(row) as HostedSourcePosition[]);
    },
    async save(identity, value) {
      const key = {
        pk: partition(identity),
        sk:
          PREFIX +
          lookup(lookupKey, "source", value.connector, value.namespace)[0],
      };
      for (;;) {
        const old = await table.get(key);
        const list = old ? (codec.open(old) as HostedSourcePosition[]) : [];
        const index = list.findIndex(
          (p) =>
            p.connector === value.connector && p.namespace === value.namespace,
        );
        if (index >= 0) {
          if (!isFurther(value, list[index]!)) return;
          list.splice(index, 1);
        }
        // Keep the most recently advanced sources. The revision check covers
        // both the eviction and the new position, including across hosts.
        list.push(value);
        while (Buffer.byteLength(JSON.stringify(list)) > LIST_BYTES)
          list.shift();
        try {
          await table.write([
            {
              op: "put",
              item: codec.seal({
                ...key,
                rev: (old?.rev ?? 0) + 1,
                value: list,
              }),
              if: old ? { rev: old.rev } : "absent",
            },
          ]);
          return;
        } catch (error) {
          if (!(error instanceof ConditionFailed)) throw error;
        }
      }
    },
  };
}
