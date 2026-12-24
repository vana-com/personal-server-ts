import { afterEach, expect, it, vi } from "vitest";
import { ciphertextLogMetadata } from "../../../core/src/stream-sync/log-metadata.js";
import { createLogSlotLookahead } from "../../../core/src/localdb/log-slot-lookahead.js";
import type {
  StreamLogAcceptance,
  StreamLogSlot,
  StreamLogSlotEvidence,
} from "../../../core/src/localdb/log-replication-evidence.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";
import {
  closeWorldDrivers,
  CONTROL,
  tempDbFile,
} from "./log-world.test-utils.js";

afterEach(() => {
  vi.restoreAllMocks();
  return closeWorldDrivers();
});

const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 1));
const slot = (position: number): StreamLogSlot => ({
  owner: "0x00",
  scope: "synthetic",
  generation: 1,
  position,
});
const member = (position: number) => ({
  scope: "synthetic",
  position,
  dataHash: "synthetic",
  metadataHash: "synthetic",
});

// These minimal values exercise scheduling only, not receipt verification.
function outcome(
  position: number,
  final: boolean,
  label: string,
): StreamLogSlotEvidence {
  return {
    kind: "receipt",
    receipt: {
      position,
      attemptId: label,
      ...(final && { disposition: { kind: "finalized" } }),
    } as StreamLogAcceptance,
  };
}

it("keeps the ordered read bounded and asks final slots once", async () => {
  const calls: number[] = [];
  let active = 0;
  let peak = 0;
  const observe = async <T>(value: T) => {
    peak = Math.max(peak, ++active);
    try {
      await tick();
      return value;
    } finally {
      active--;
    }
  };
  const lookahead = createLogSlotLookahead({
    maxPosition: 20,
    async readSlot(s) {
      calls.push(s.position);
      return observe(outcome(s.position, true, "final"));
    },
    async prepare(s) {
      return { size: 1, download: () => observe(new Uint8Array([s.position])) };
    },
    segment: async (m, _metadata, cipher) => cipher?.[0] ?? m.position,
  });
  try {
    for (let p = 1; p <= 20; p++) {
      expect((await lookahead.readSlot(slot(p))).kind).toBe("receipt");
      expect(await lookahead.segment(slot(p), member(p), null)).toBe(p);
    }
  } finally {
    await lookahead.close();
  }
  expect(calls.sort((a, b) => a - b)).toEqual(
    Array.from({ length: 20 }, (_, i) => i + 1),
  );
  expect(peak).toBeGreaterThanOrEqual(4);
  expect(peak).toBeLessThanOrEqual(8);
  expect(active).toBe(0);
});

it("discards a speculative preview and uses the current read instead", async () => {
  let previewReads = 0;
  const lookahead = createLogSlotLookahead({
    maxPosition: 3,
    async readSlot(s) {
      if (s.position === 3)
        return outcome(3, false, ++previewReads === 1 ? "old" : "current");
      return outcome(s.position, true, "final");
    },
    prepare: async () => undefined,
    segment: async () => null,
  });
  try {
    await lookahead.readSlot(slot(1));
    await lookahead.readSlot(slot(2));
    const current = await lookahead.readSlot(slot(3));
    expect(current).toMatchObject({
      kind: "receipt",
      receipt: { attemptId: "current" },
    });
  } finally {
    await lookahead.close();
  }
  expect(previewReads).toBe(2);
});

it("falls back to the ordinary segment read after a speculative download failure", async () => {
  let fallback = 0;
  const lookahead = createLogSlotLookahead({
    maxPosition: 2,
    readSlot: async (s) => outcome(s.position, true, "final"),
    async prepare() {
      return {
        size: 1,
        async download() {
          throw new Error("synthetic read failure");
        },
      };
    },
    segment: async (_m, _metadata, cipher) => {
      if (!cipher) fallback++;
      return 2;
    },
  });
  try {
    await lookahead.readSlot(slot(1));
    await lookahead.readSlot(slot(2));
    expect(await lookahead.segment(slot(2), member(2), null)).toBe(2);
    expect(fallback).toBe(1);
  } finally {
    await lookahead.close();
  }
});

it("drains already-started speculative work when the ordered reader stops", async () => {
  let release!: () => void;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  let active = 0;
  const lookahead = createLogSlotLookahead({
    maxPosition: 5,
    async readSlot(s) {
      if (s.position > 1) {
        active++;
        try {
          await held;
        } finally {
          active--;
        }
      }
      return outcome(s.position, true, "final");
    },
    prepare: async () => undefined,
    segment: async () => null,
  });
  await lookahead.readSlot(slot(1));
  let drained = false;
  const closing = lookahead.close().then(() => {
    drained = true;
  });
  try {
    await tick();
    expect(drained).toBe(false);
  } finally {
    release();
    await closing;
  }
  expect(active).toBe(0);
});

it("does not schedule a segment whose declared size exceeds the ahead budget", async () => {
  const downloads: number[] = [];
  const lookahead = createLogSlotLookahead({
    maxPosition: 4,
    readSlot: async (s) => outcome(s.position, true, "final"),
    async prepare(s) {
      const size = s.position === 4 ? 17 * 1024 * 1024 : 10 * 1024 * 1024;
      return {
        size,
        async download() {
          downloads.push(s.position);
          await tick();
          return new Uint8Array(size);
        },
      };
    },
    segment: async (m) => m.position,
  });
  try {
    await lookahead.readSlot(slot(1));
    await lookahead.readSlot(slot(2));
    // The first two reservations cannot both fit while neither is consumed.
    await lookahead.readSlot(slot(3));
    await lookahead.readSlot(slot(4));
  } finally {
    await lookahead.close();
  }
  expect(downloads).toHaveLength(1);
  expect(downloads).not.toContain(4);
});

async function finalizedLog(count: number) {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "seed" }]);
  await fx.writer.cycle();
  const moved = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (moved.kind !== "activated") throw new Error("Cutover did not activate");
  await fx.writer.sync.apply();
  for (let p = 2; p <= count; p++) {
    await fx.writer.run("run-" + p, [{ stream: "s0", id: "row-" + p }], {
      full: false,
    });
    await fx.writer.cycle();
  }
  return { fx, lifetime: moved.lifetime };
}

it("a new device folds the same finalized log while slot lookups overlap", async () => {
  const { fx, lifetime } = await finalizedLog(20);
  const replication = fx.writer.deps.cutover!.replication;
  const read = replication.readSlot.bind(replication);
  let active = 0;
  let peak = 0;
  const calls: number[] = [];
  vi.spyOn(replication, "readSlot").mockImplementation(async (...args) => {
    calls.push(args[0].position);
    peak = Math.max(peak, ++active);
    try {
      await tick();
      return await read(...args);
    } finally {
      active--;
    }
  });
  const peer = await fx.peer({ dbFile: tempDbFile() });
  await peer.sync.apply();
  const rows = (db: typeof peer.db) =>
    db.query(
      "SELECT stream,record_key,body,stamp_o,stamp_r,stamp_n,first_o FROM records WHERE connection_id=? ORDER BY stream,record_key",
      [lifetime],
    );
  expect(await rows(peer.db)).toEqual(await rows(fx.writer.db));
  expect(peak).toBeGreaterThanOrEqual(4);
  expect(peak).toBeLessThanOrEqual(8);
  expect(active).toBe(0);
  expect(calls.sort((a, b) => a - b)).toEqual(
    Array.from({ length: 20 }, (_, i) => i + 1),
  );
});

it.each(["conflict", "unverifiable"] as const)(
  "stops before a %s receipt and drains speculative requests",
  async (kind) => {
    const { fx, lifetime } = await finalizedLog(5);
    const replication = fx.writer.deps.cutover!.replication;
    if (kind === "conflict") {
      const third = fx.attempts.find((attempt) => attempt.position === 3);
      if (!third) throw new Error("No third finalized slot in fixture");
      fx.conflicted.add(fx.slotKey(third.scope, 3));
    } else {
      const verify = replication.verifyReceipt.bind(replication);
      vi.spyOn(replication, "verifyReceipt").mockImplementation((receipt) =>
        receipt.position === 3 ? Promise.resolve(false) : verify(receipt),
      );
    }
    const read = replication.readSlot.bind(replication);
    let active = 0;
    vi.spyOn(replication, "readSlot").mockImplementation(async (...args) => {
      active++;
      try {
        await tick();
        return await read(...args);
      } finally {
        active--;
      }
    });
    const peer = await fx.peer({ dbFile: tempDbFile() });
    await peer.sync.apply();
    expect(
      await peer.db.query(
        "SELECT position FROM log_state WHERE connection_id=?",
        [lifetime],
      ),
    ).toEqual([{ position: 2 }]);
    expect(active).toBe(0);
  },
);

it("re-reads a speculative preview at the end and applies the current receipt", async () => {
  const { fx, lifetime } = await finalizedLog(5);
  const replication = fx.writer.deps.cutover!.replication;
  const read = replication.readSlot.bind(replication);
  let lastReads = 0;
  vi.spyOn(replication, "readSlot").mockImplementation(async (...args) => {
    const result = await read(...args);
    if (
      args[0].position === 5 &&
      result.kind === "receipt" &&
      ++lastReads === 1
    )
      return {
        ...result,
        receipt: {
          ...result.receipt,
          disposition: undefined,
          attemptId: "synthetic-old-preview",
        },
      };
    return result;
  });
  const peer = await fx.peer({ dbFile: tempDbFile() });
  await peer.sync.apply();
  expect(lastReads).toBe(2);
  expect(
    await peer.db.query(
      "SELECT position FROM log_state WHERE connection_id=?",
      [lifetime],
    ),
  ).toEqual([{ position: 5 }]);
  const rows = (db: typeof peer.db) =>
    db.query(
      "SELECT stream,record_key,body FROM records WHERE connection_id=? ORDER BY stream,record_key",
      [lifetime],
    );
  expect(await rows(peer.db)).toEqual(await rows(fx.writer.db));
});

it("retries a failed speculative sealed download in the ordered apply", async () => {
  const { fx, lifetime } = await finalizedLog(5);
  const replication = fx.writer.deps.cutover!.replication;
  const third = fx.attempts.find((attempt) => attempt.position === 3);
  if (!third) throw new Error("No third finalized slot in fixture");
  const row = third.request.rows.find((item) => item.scope === third.scope);
  const locator = row && ciphertextLogMetadata(row.metadata, row.scope);
  if (!locator) throw new Error("No ciphertext locator for third slot");
  const custody = replication.custody!.bind(replication);
  let downloads = 0;
  vi.spyOn(replication, "custody").mockImplementation((scope) => {
    const port = custody(scope);
    return {
      ...port,
      async get(ref, signal) {
        if (ref.cipherSha256 === locator.cipherSha256 && ++downloads === 1)
          throw new Error("synthetic first download failure");
        return port.get(ref, signal);
      },
    };
  });
  const peer = await fx.peer({ dbFile: tempDbFile() });
  await peer.sync.apply();
  expect(downloads).toBe(2);
  expect(
    await peer.db.query(
      "SELECT position FROM log_state WHERE connection_id=?",
      [lifetime],
    ),
  ).toEqual([{ position: 5 }]);
});
