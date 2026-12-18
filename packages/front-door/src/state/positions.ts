import type {
  HostedSourceId,
  HostedSourcePosition,
} from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { POSITION_PAGE_SIZE, parsePosition } from "../contracts/person.js";
import {
  rank,
  unchanged,
  PositionLimit,
  type Positions,
} from "../front/positions.js";
import { lookup } from "./lookup.js";
import type { RecordCodec } from "./record-codec.js";
import {
  ConditionFailed,
  type StateTable,
  type WriteOp,
} from "./state-table.js";

export const MAX_SOURCES = 4096;

/** One permanent high-water mark per identity, epoch and source. */
export function createStoredPositions(
  table: StateTable,
  codec: RecordCodec,
  lookupKey: Uint8Array,
): Positions {
  const partition = (identity: string) =>
    "O#" + lookup(lookupKey, "identity", identity);
  const keyOf = (
    identity: string,
    { connector, namespace }: HostedSourceId,
  ) => ({
    pk: partition(identity),
    sk: "P#" + lookup(lookupKey, "source", connector, namespace),
  });
  return {
    async list(identity, cursor, signal) {
      if (cursor !== null && !/^P#[A-Za-z0-9_-]{43}$/.test(cursor))
        throw new Error("Invalid cursor");
      const rows = await table.query(
        partition(identity),
        "P#",
        POSITION_PAGE_SIZE,
        cursor ?? undefined,
        signal,
      );
      return {
        sources: rows.map((row) => {
          const position = parsePosition(codec.open(row));
          if (!position) throw new Error("Invalid stored position");
          return {
            connector: position.connector,
            namespace: position.namespace,
          };
        }),
        next: rows.length === POSITION_PAGE_SIZE ? rows[0]!.sk : null,
      };
    },
    async load(identity, source, signal) {
      const row = await table.get(keyOf(identity, source), signal);
      return row ? (codec.open(row) as HostedSourcePosition) : null;
    },
    async save(identity, position, options) {
      // Strict field and length limits keep even escaped JSON below 2 KiB.
      const value = parsePosition(position);
      if (!value) throw new Error("Invalid source position");
      const key = keyOf(identity, value);
      const checkLive = () => {
        options?.checkLive?.();
        options?.signal?.throwIfAborted();
      };
      const item = {
        ...codec.seal({ ...key, rev: 1, value }),
        rank: rank(value),
      };
      const countKey = { pk: key.pk, sk: "position-count" };
      for (;;) {
        checkLive();
        const old = await table.advance(item, options?.signal, checkLive);
        if (old === undefined) return { status: "ok" };
        const ops: WriteOp[] = [];
        if (old) {
          const result = unchanged(
            value,
            codec.open(old) as HostedSourcePosition,
          );
          if (result) return result;
          // Older encrypted rows lack a rank. Install it once on advance,
          // only if the exact row we opened is still there.
          if (old.rank !== undefined)
            throw new Error("Invalid checkpoint rank");
          ops.push({ op: "put", item, if: { rev: old.rev, body: old.body } });
        } else {
          // Only creation reserves a slot. A racing creator sends us back
          // to the conditional update, even when it took the last slot.
          checkLive();
          const counter = await table.get(countKey, options?.signal);
          const count = counter ? (codec.open(counter) as number) : 0;
          if (count >= MAX_SOURCES) {
            checkLive();
            if (await table.get(key, options?.signal)) continue;
            throw new PositionLimit();
          }
          ops.push(
            { op: "put", item, if: "absent" },
            {
              op: "put",
              item: codec.seal({
                ...countKey,
                rev: (counter?.rev ?? 0) + 1,
                value: count + 1,
              }),
              if: counter ? { rev: counter.rev } : "absent",
            },
          );
        }
        try {
          checkLive();
          await table.write(ops, options?.signal, checkLive);
          return { status: "ok" };
        } catch (error) {
          if (!(error instanceof ConditionFailed)) throw error;
        }
      }
    },
  };
}
