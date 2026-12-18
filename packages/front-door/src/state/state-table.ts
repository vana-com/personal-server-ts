/**
 * The one table all front doors share. It moves opaque bytes; encryption,
 * tokens and limits sit above it, written once for every implementation.
 * state-table-contract.test-utils.ts holds what an implementation must pass.
 *
 * - Snapshots. A strongly consistent query sees every write finished before
 *   it, but is not a snapshot: its pages, and the reads that follow it, can
 *   show different moments, and half of a transaction under way.
 */
export interface StateTable {
  /** Replace an existing ranked item only at a strictly higher rank.
   * Return its prior value on refusal, null if absent, undefined on success. */
  advance(
    item: Item & { rank: string },
    signal?: AbortSignal,
    checkLive?: () => void,
  ): Promise<Item | null | undefined>;
  /** Strongly consistent. */
  get(key: Key, signal?: AbortSignal): Promise<Item | null>;
  /**
   * Strongly consistent, every match, ordered by `sk`; not one snapshot.
   * `skPrefix` is not empty. Optional `last` keeps the final N matches
   * before the exclusive sort key `before`.
   */
  query(
    pk: string,
    skPrefix: string,
    last?: number,
    before?: string,
    signal?: AbortSignal,
  ): Promise<Item[]>;
  /**
   * All or nothing: 1 to MAX_WRITE_OPS operations, each on another key. Throws
   * `ConditionFailed` when a condition did not hold; then nothing was written.
   * Meeting another write under way is not that: the table waits or retries.
   * Any other error leaves open whether the write happened.
   */
  write(
    ops: WriteOp[],
    signal?: AbortSignal,
    checkLive?: () => void,
  ): Promise<void>;
  /**
   * Counts up or down in one step. Returns the new value, or null without a
   * change when that would be above `max` or below 0. After an error it may or
   * may not have counted. A counter's key is used with `add` only.
   */
  add(key: Key, by: 1 | -1, max: number, ttl: number): Promise<number | null>;
}

export interface Key {
  pk: string;
  sk: string;
}

export interface Item extends Key {
  /** Monotonic records use rank for ordering and a fixed codec revision. */
  rank?: string;
  /** For revisioned records: 1 for a new item, one more for each change. */
  rev: number;
  body: Uint8Array;
  /**
   * Unix seconds. The table may drop the item at any time after it, or never.
   * It is not authenticated, so nothing may depend on it: a record that
   * expires says so inside its encrypted body too.
   */
  ttl?: number;
}

export type WriteOp =
  | {
      op: "put";
      item: Item; /** Include the previous ciphertext when a key can expire and restart at revision one. */
      if: "absent" | { rev: number; body?: Uint8Array } | "always";
    }
  | { op: "delete"; key: Key }
  | { op: "check"; key: Key; rev: number };

export const MAX_WRITE_OPS = 25;

export class ConditionFailed extends Error {
  override readonly name = "ConditionFailed";
  /** `index` is the first operation whose condition did not hold. */
  constructor(readonly index: number) {
    super("A condition of the write did not hold");
  }
}

export function keyOf(op: WriteOp): Key {
  return op.op === "put" ? op.item : op.key;
}

export function validateWrite(ops: WriteOp[]): void {
  if (ops.length < 1 || ops.length > MAX_WRITE_OPS)
    throw new Error(`A write takes 1 to ${MAX_WRITE_OPS} operations`);
  const keys = ops.map((op) => {
    const { pk, sk } = keyOf(op);
    return JSON.stringify([pk, sk]);
  });
  if (new Set(keys).size !== ops.length)
    throw new Error("A write may name each key once");
}
