import {
  ConditionFailed,
  keyOf,
  MAX_WRITE_OPS,
  type Item,
  type Key,
  type StateTable,
  type WriteOp,
} from "./state-table.js";

const SWEEP_EVERY_MS = 60_000;

/** For one front door: a restart forgets everyone, who then signs in again. */
export function createMemoryStateTable(
  options: { now?: () => Date } = {},
): StateTable {
  const now = () => (options.now?.() ?? new Date()).getTime();
  const items = new Map<string, Item>();
  const counters = new Map<string, { value: number; ttl: number }>();
  let sweptAt = now();

  // Anyone may start a sign-in, so abandoned ones must not pile up.
  const sweep = () => {
    if (now() - sweptAt < SWEEP_EVERY_MS) return;
    sweptAt = now();
    for (const entries of [items, counters])
      for (const [id, { ttl }] of entries)
        if (ttl !== undefined && ttl * 1000 <= sweptAt) entries.delete(id);
  };
  const holds = (op: WriteOp) => {
    const rev = items.get(idOf(keyOf(op)))?.rev;
    if (op.op === "check") return rev === op.rev;
    if (op.op === "delete" || op.if === "always") return true;
    return op.if === "absent" ? rev === undefined : rev === op.if.rev;
  };

  // No `await` between check and change, so each call is one step.
  return {
    async get(key) {
      const item = items.get(idOf(key));
      return item ? copy(item) : null;
    },

    async query(pk, skPrefix) {
      return [...items.values()]
        .filter((item) => item.pk === pk && item.sk.startsWith(skPrefix))
        .sort((a, b) => (a.sk < b.sk ? -1 : 1))
        .map(copy);
    },

    async write(ops) {
      if (ops.length < 1 || ops.length > MAX_WRITE_OPS)
        throw new Error(`A write takes 1 to ${MAX_WRITE_OPS} operations`);
      if (new Set(ops.map((op) => idOf(keyOf(op)))).size !== ops.length)
        throw new Error("A write may name each key once");
      sweep();
      const failed = ops.findIndex((op) => !holds(op));
      if (failed >= 0) throw new ConditionFailed(failed);
      for (const op of ops) {
        if (op.op === "put") items.set(idOf(op.item), copy(op.item));
        if (op.op === "delete") items.delete(idOf(op.key));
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

function copy(item: Item): Item {
  return { ...item, body: Uint8Array.from(item.body) };
}
