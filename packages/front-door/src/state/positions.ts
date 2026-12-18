import type {
  HostedSourceId,
  HostedSourcePosition,
} from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { POSITION_PAGE_SIZE, parsePosition } from "../contracts/person.js";
import {
  isFurther,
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
      const get = (row: typeof key) => {
        checkLive();
        return table.get(row, options?.signal);
      };
      for (;;) {
        const old = await get(key);
        if (
          old &&
          !isFurther(value, codec.open(old) as HostedSourcePosition, options)
        )
          return;
        const ops: WriteOp[] = [
          {
            op: "put",
            item: codec.seal({ ...key, rev: (old?.rev ?? 0) + 1, value }),
            if: old ? { rev: old.rev } : "absent",
          },
        ];
        if (!old) {
          // A slot is consumed only if this transaction creates a source.
          // Updates never need another slot, even at the limit.
          const countKey = { pk: key.pk, sk: "position-count" };
          const counter = await get(countKey);
          const count = counter ? (codec.open(counter) as number) : 0;
          if (count >= MAX_SOURCES) {
            if (await get(key)) continue;
            throw new PositionLimit();
          }
          ops.push({
            op: "put",
            item: codec.seal({
              ...countKey,
              rev: (counter?.rev ?? 0) + 1,
              value: count + 1,
            }),
            if: counter ? { rev: counter.rev } : "absent",
          });
        }
        try {
          checkLive();
          await table.write(ops, options?.signal, checkLive);
          return;
        } catch (error) {
          if (!(error instanceof ConditionFailed)) throw error;
        }
      }
    },
  };
}
