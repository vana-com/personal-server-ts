import type { HostedSourcePosition } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { isFurther, type Positions } from "../front/positions.js";
import { lookup } from "./lookup.js";
import type { RecordCodec } from "./record-codec.js";
import { ConditionFailed, type StateTable } from "./state-table.js";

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
      const rows = await table.query(partition(identity), "P#");
      return rows.map((row) => codec.open(row) as HostedSourcePosition);
    },
    async save(identity, value) {
      const key = {
        pk: partition(identity),
        sk:
          "P#" + lookup(lookupKey, "source", value.connector, value.namespace),
      };
      for (;;) {
        const old = await table.get(key);
        if (old && !isFurther(value, codec.open(old) as HostedSourcePosition))
          return;
        try {
          await table.write([
            {
              op: "put",
              item: codec.seal({ ...key, rev: (old?.rev ?? 0) + 1, value }),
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
