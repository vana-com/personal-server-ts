import {
  ConditionFailed,
  keyOf,
  validateWrite,
  type Item,
  type Key,
  type StateTable,
  type WriteOp,
} from "./state-table.js";

const SWEEP_EVERY_MS = 60_000;

export interface MemoryTableLimits {
  /** Default 50,000. A sign-in takes 2, then 3 once approved. */
  maxRecords?: number;
  /** Keys and bodies together. Default 64 MiB. */
  maxBytes?: number;
}

/** No room for another record. Says nothing about the records already there. */
export class StateTableFullError extends Error {
  override readonly name = "StateTableFullError";
  constructor() {
    super("The sign-in table is full");
  }
}

/**
 * For one front door: a restart forgets everyone, who then signs in again.
 *
 * Anyone may start a sign-in, so at the limits a write that only adds records
 * throws `StateTableFullError`. A write that changes an existing record always
 * goes through, and nothing is dropped to make room: otherwise a flood of
 * sign-ins could stop a revoke or sign people out. So the limits are exact for
 * strangers. Beyond them the table grows only by the link of each sign-in
 * approved while full, by access that verified owners add, and by counters.
 */
export function createMemoryStateTable(
  options: { now?: () => Date } & MemoryTableLimits = {},
): StateTable {
  const { maxRecords = 50_000, maxBytes = 64 * 1024 * 1024 } = options;
  const now = () => (options.now?.() ?? new Date()).getTime();
  const items = new Map<string, Item>();
  const counters = new Map<string, { value: number; ttl: number }>();
  let bytes = 0;
  let sweptAt = now();

  const remove = (id: string) => {
    const item = items.get(id);
    if (item) bytes -= sizeOf(item);
    items.delete(id);
  };
  const set = (item: Item) => {
    remove(idOf(item));
    bytes += sizeOf(item);
    items.set(idOf(item), copy(item));
  };
  // Abandoned sign-ins must not keep their room.
  const sweep = () => {
    if (now() - sweptAt < SWEEP_EVERY_MS) return;
    sweptAt = now();
    const isOver = (ttl?: number) => ttl !== undefined && ttl * 1000 <= sweptAt;
    for (const [id, { ttl }] of items) if (isOver(ttl)) remove(id);
    for (const [id, { ttl }] of counters) if (isOver(ttl)) counters.delete(id);
  };
  const holds = (op: WriteOp) => {
    const current = items.get(idOf(keyOf(op)));
    const rev = current?.rev;
    if (op.op === "check") return rev === op.rev;
    if (op.op === "delete" || op.if === "always") return true;
    if (op.if === "absent") return !current;
    return (
      current?.rev === op.if.rev &&
      (op.if.body === undefined ||
        Buffer.compare(current.body, op.if.body) === 0)
    );
  };
  const isRefusedAsFull = (ops: WriteOp[]) => {
    const exists = (op: WriteOp) => items.has(idOf(keyOf(op)));
    if (ops.some((op) => op.op !== "check" && exists(op))) return false;
    const added = ops.flatMap((op) => (op.op === "put" ? [op.item] : []));
    const addedBytes = added.reduce((sum, item) => sum + sizeOf(item), 0);
    return (
      added.length > 0 &&
      (items.size + counters.size + added.length > maxRecords ||
        bytes + addedBytes > maxBytes)
    );
  };

  // No `await` between check and change, so each call is one step.
  return {
    async advance(item, signal) {
      signal?.throwIfAborted();
      const old = items.get(idOf(item));
      if (!old) return null;
      if (!old.rank || old.rank >= item.rank) return copy(old);
      set(item);
    },
    async get(key, signal) {
      signal?.throwIfAborted();
      const item = items.get(idOf(key));
      return item ? copy(item) : null;
    },

    async query(pk, skPrefix, last, before, signal) {
      signal?.throwIfAborted();
      return [...items.values()]
        .filter(
          (item) =>
            item.pk === pk &&
            item.sk.startsWith(skPrefix) &&
            (!before || item.sk < before),
        )
        .sort((a, b) => (a.sk < b.sk ? -1 : 1))
        .slice(last ? -last : 0)
        .map(copy);
    },

    async write(ops, signal) {
      signal?.throwIfAborted();
      validateWrite(ops);
      sweep();
      const failed = ops.findIndex((op) => !holds(op));
      if (failed >= 0) throw new ConditionFailed(failed);
      if (isRefusedAsFull(ops)) throw new StateTableFullError();
      for (const op of ops) {
        if (op.op === "put") set(op.item);
        if (op.op === "delete") remove(idOf(op.key));
      }
    },

    async add(key, by, max, ttl) {
      sweep();
      const id = idOf(key);
      const value = (counters.get(id)?.value ?? 0) + by;
      if (value < 0 || (by > 0 && value > max)) return null;
      counters.set(id, { value, ttl });
      return value;
    },
  };
}

function idOf({ pk, sk }: Key): string {
  return JSON.stringify([pk, sk]);
}

function sizeOf({ pk, sk, body, rank }: Item): number {
  return (
    Buffer.byteLength(pk) +
    Buffer.byteLength(sk) +
    body.length +
    (rank?.length ?? 0)
  );
}

function copy(item: Item): Item {
  return { ...item, body: Uint8Array.from(item.body) };
}
