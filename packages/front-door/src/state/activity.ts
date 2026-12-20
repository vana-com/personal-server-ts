import { randomUUID } from "node:crypto";
import type { ActivityResult } from "../contracts/index.js";
import { ownerPk } from "./lookup.js";
import type { RecordCodec } from "./record-codec.js";
import type { StateTable } from "./state-table.js";

const KEEP_MS = 90 * 86400000;
interface ActivityRecord extends Omit<ActivityResult, "reason"> {
  time: string;
  connectionId: string;
  appName: string;
}

export function createActivity(
  table: StateTable,
  codec: RecordCodec,
  lookupKey: Uint8Array,
  now = () => new Date(),
) {
  return {
    async record(
      owner: string,
      connection: { id: string; displayName: string },
      { tool, sources, outcome, count }: ActivityResult,
    ) {
      const at = now();
      const time = at.toISOString();
      const value: ActivityRecord = {
        time,
        connectionId: connection.id,
        appName: connection.displayName,
        tool,
        sources,
        outcome,
        count,
      };
      await table.write([
        {
          op: "put",
          if: "absent",
          item: codec.seal({
            pk: ownerPk(lookupKey, owner),
            sk: `L#${time}#${randomUUID()}`,
            rev: 1,
            ttl: Math.ceil((at.getTime() + KEEP_MS) / 1000),
            value,
          }),
        },
      ]);
    },
    async list(owner: string) {
      const rows = await table.query(ownerPk(lookupKey, owner), "L#", 100);
      const since = now().getTime() - KEEP_MS;
      return rows
        .reverse()
        .map((row) => codec.open(row) as ActivityRecord)
        .filter((record) => Date.parse(record.time) > since);
    },
  };
}
