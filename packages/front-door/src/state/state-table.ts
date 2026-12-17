/**
 * The one table all front doors share. It moves opaque bytes; encryption,
 * tokens and limits sit above it, written once for every implementation.
 * testing/state-table-contract.ts holds what an implementation must pass.
 */
export interface StateTable {
  /** Strongly consistent. */
  get(key: Key): Promise<Item | null>;
  /** Strongly consistent, every match, ordered by `sk`. `skPrefix` is not empty. */
  query(pk: string, skPrefix: string): Promise<Item[]>;
  /**
   * All or nothing: 1 to MAX_WRITE_OPS operations, each on another key. Throws
   * `ConditionFailed` when a condition did not hold; then nothing was written.
   * Meeting another write under way is not that: the table waits or retries.
   * Any other error leaves open whether the write happened.
   */
  write(ops: WriteOp[]): Promise<void>;
  /**
   * Counts up or down in one step. Returns the new value, or null without a
   * change when that would be above `max` or below 0. A counter's key is used
   * with `add` only.
   */
  add(key: Key, by: 1 | -1, max: number, ttl: number): Promise<number | null>;
}

export interface Key {
  pk: string;
  sk: string;
}

export interface Item extends Key {
  /** Set by the writer: 1 for a new item, one more for each change. */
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
  | { op: "put"; item: Item; if: "absent" | { rev: number } | "always" }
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
