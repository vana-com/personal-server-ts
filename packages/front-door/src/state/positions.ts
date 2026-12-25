import type {
  HostedSourceId,
  HostedSourcePosition,
} from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import {
  POSITION_PAGE_SIZE,
  parsePosition,
  type PositionPage,
} from "../contracts/person.js";
import { lookup } from "./lookup.js";
import type { RecordCodec } from "./record-codec.js";
import { ConditionFailed, type StateTable } from "./state-table.js";

export type SaveResult =
  | { status: "ok" }
  | { status: "behind"; position: HostedSourcePosition }
  | { status: "conflict" };

export interface Positions {
  list(
    key: string,
    cursor: string | null,
    signal?: AbortSignal,
  ): Promise<PositionPage>;
  load(
    key: string,
    source: HostedSourceId,
    signal?: AbortSignal,
  ): Promise<HostedSourcePosition | null>;
  /** Advances monotonically within an identity and epoch. */
  save(
    key: string,
    position: HostedSourcePosition,
    signal?: AbortSignal,
  ): Promise<SaveResult>;
}

export class PositionLimit extends Error {
  constructor() {
    super("Source position limit reached");
  }
}

/** Fixed-width decimal fields preserve the reader's lifetime-then-log order
 * for every nonnegative safe integer, including in DynamoDB string comparisons. */
function rank({ controlVersion, logPosition }: HostedSourcePosition): string {
  return (
    String(controlVersion).padStart(16, "0") +
    String(logPosition).padStart(16, "0")
  );
}

function unchanged(
  next: HostedSourcePosition,
  stored: HostedSourcePosition,
): SaveResult | undefined {
  const current = rank(stored),
    proposed = rank(next);
  if (current > proposed) return { status: "behind", position: stored };
  if (current < proposed) return;
  return { status: stored.logHash === next.logHash ? "ok" : "conflict" };
}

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
    async save(identity, position, signal) {
      // Strict field and length limits keep even escaped JSON below 2 KiB.
      const value = parsePosition(position);
      if (!value) throw new Error("Invalid source position");
      const key = keyOf(identity, value);
      const item = {
        ...codec.seal({ ...key, rev: 1, value }),
        rank: rank(value),
      };
      if (item.body.byteLength > 2048) throw new PositionLimit();
      const countKey = { pk: key.pk, sk: "position-count" };
      for (;;) {
        signal?.throwIfAborted();
        const old = await table.advance(item, signal);
        if (old === undefined) return { status: "ok" };

        if (old) {
          const result = unchanged(
            value,
            codec.open(old) as HostedSourcePosition,
          );
          if (result) return result;
          throw new Error("Invalid checkpoint rank");
        }
        // Only creation reserves a slot. A racing creator sends us back
        // to the conditional update, even when it took the last slot.
        signal?.throwIfAborted();
        const counter = await table.get(countKey, signal);
        const count = counter ? (codec.open(counter) as number) : 0;
        if (count >= MAX_SOURCES) {
          signal?.throwIfAborted();
          if (await table.get(key, signal)) continue;
          throw new PositionLimit();
        }
        try {
          signal?.throwIfAborted();
          await table.write(
            [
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
            ],
            signal,
          );
          return { status: "ok" };
        } catch (error) {
          if (!(error instanceof ConditionFailed)) throw error;
        }
      }
    },
  };
}
