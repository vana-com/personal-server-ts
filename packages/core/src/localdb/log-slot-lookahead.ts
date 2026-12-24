import type {
  StreamLogCommitment,
  StreamLogSlot,
  StreamLogSlotEvidence,
} from "./log-replication-evidence.js";

const MAX_AHEAD = 7;
const MAX_BYTES = 16 * 1024 * 1024;

type Receipt = Extract<StreamLogSlotEvidence, { kind: "receipt" }>;
type Prepared = {
  readonly size: number;
  download(): Promise<Uint8Array | null>;
};

function settled(result: StreamLogSlotEvidence): result is Receipt {
  return (
    result.kind === "receipt" &&
    !result.retryable &&
    result.receipt.disposition !== undefined &&
    result.receipt.disposition.kind !== "conflict"
  );
}

type Entry = {
  slot: StreamLogSlot;
  done: Promise<void>;
  result?: Receipt;
  cipher?: Uint8Array;
  reserved: number;
  discarded: boolean;
  served: boolean;
};

/** Keep only sealed bytes ahead of the ordered reader. */
export function createLogSlotLookahead<T>(options: {
  maxPosition: number;
  readSlot(slot: StreamLogSlot): Promise<StreamLogSlotEvidence>;
  prepare(slot: StreamLogSlot, result: Receipt): Promise<Prepared | undefined>;
  segment(
    member: StreamLogCommitment,
    metadata: unknown,
    cipher?: Uint8Array,
  ): Promise<T>;
}) {
  const entries = new Map<number, Entry>();
  const active = new Set<Promise<void>>();
  let reserved = 0;
  let stopAt = Infinity;
  let closed = false;

  const release = (entry: Entry) => {
    reserved -= entry.reserved;
    entry.reserved = 0;
    entry.cipher = undefined;
  };
  const discard = (entry: Entry) => {
    entry.discarded = true;
    entries.delete(entry.slot.position);
    if (entry.cipher) release(entry);
  };
  const stop = (position: number) => {
    stopAt = Math.min(stopAt, position);
    for (const entry of entries.values())
      if (entry.slot.position >= stopAt) discard(entry);
  };

  const start = (slot: StreamLogSlot) => {
    const entry: Entry = {
      slot,
      done: Promise.resolve(),
      reserved: 0,
      discarded: false,
      served: false,
    };
    entries.set(slot.position, entry);
    const work = (async () => {
      try {
        const result = await options.readSlot(slot);
        if (closed || entry.discarded) return;
        if (!settled(result)) {
          stop(slot.position);
          return;
        }
        entry.result = result;
        const prepared = await options.prepare(slot, result);
        if (
          !prepared ||
          closed ||
          entry.discarded ||
          !Number.isSafeInteger(prepared.size) ||
          prepared.size <= 0 ||
          reserved + prepared.size > MAX_BYTES
        )
          return;
        entry.reserved = prepared.size;
        reserved += prepared.size;
        const cipher = await prepared.download();
        if (!closed && !entry.discarded && cipher?.length === prepared.size)
          entry.cipher = cipher;
      } catch {
        // A failed speculative read or download is not an apply failure.
        if (!entry.result && !closed && !entry.discarded) stop(slot.position);
      } finally {
        if (!entry.cipher) release(entry);
      }
    })();
    entry.done = work;
    active.add(work);
    void work.then(() => active.delete(work));
  };

  return {
    async readSlot(slot: StreamLogSlot): Promise<StreamLogSlotEvidence> {
      for (const entry of entries.values())
        if (entry.slot.position < slot.position) discard(entry);
      const current = entries.get(slot.position);
      const direct = current ? undefined : options.readSlot(slot);
      // Seven speculative operations leave one place for the ordered reader.
      for (
        let position = slot.position + 1;
        !closed &&
        position < stopAt &&
        position <= options.maxPosition &&
        position <= slot.position + MAX_AHEAD &&
        active.size < MAX_AHEAD;
        position++
      ) {
        if (!entries.has(position)) start({ ...slot, position });
      }
      if (current) {
        await current.done;
        if (!current.discarded && current.result) {
          current.served = true;
          return current.result;
        }
      }
      const result = await (direct ?? options.readSlot(slot));
      if (!settled(result)) stop(slot.position);
      return result;
    },

    async segment(
      slot: StreamLogSlot,
      member: StreamLogCommitment,
      metadata: unknown,
    ): Promise<T> {
      const entry = entries.get(slot.position);
      const cipher = entry?.served ? entry.cipher : undefined;
      if (entry) {
        release(entry);
        entries.delete(slot.position);
      }
      return options.segment(member, metadata, cipher);
    },

    async close(): Promise<void> {
      closed = true;
      for (const entry of entries.values()) discard(entry);
      await Promise.all(active);
    },
  };
}
