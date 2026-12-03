// A compaction is the fold of the history it replaces: the parts it spools
// hold the entries `foldLog` gives for the same segments, and name the same
// streams. `foldLog` (stream-sync `log.ts`) is the oracle; the compaction
// builds the same fold on disk (`log-compact.ts`, `log-fold-workspace.ts`).
import { afterEach, describe, expect, it } from "vitest";
import {
  decodeSnapshotPart,
  deriveKeyCheck,
  foldLog,
  type LogEntry,
  type Segment,
  type WireSegment,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { compactLog } from "../../../core/src/localdb/log-compact.js";
import { openSpool } from "../../../core/src/localdb/log-spool.js";
import { readLogState } from "../../../core/src/localdb/log-state.js";
import {
  CONNECTION_ID,
  CONNECTOR,
  LOG,
  closeWorldDrivers,
  sName,
  world,
} from "./log-world.test-utils.js";
import {
  frameLimited,
  SQL_FRAME_BYTES,
} from "./frame-limited-driver.test-utils.js";

afterEach(closeWorldDrivers);

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("a compaction is the fold of its history", () => {
  for (const seed of [1, 2, 3, 4, 5]) {
    it(`agrees with foldLog on random runs of two devices (seed ${seed})`, async () => {
      const next = rng(seed);
      const int = (n: number) => Math.floor(next() * n);
      const w = await world({ streams: 2, partTargetBytes: 600 });
      const a = await w.device("a");
      const b = await w.device("b");
      for (let i = 0; i < 10; i += 1) {
        const device = i % 2 === 0 ? a : b;
        await device.cycle();
        const records = Array.from({ length: 2 + int(8) }, () => ({
          stream: sName(int(2)),
          id: `k${int(12)}`,
          v: int(3),
          ...(next() < 0.2 ? { remove: true } : {}),
        }));
        await device.run(`r${i}`, records, {
          full: next() < 0.4,
          observedAt: 2000 + i,
        });
        await device.cycle();
      }
      await a.cycle();

      const log = await readLogState(a.deps, CONNECTION_ID);
      const keyCheck = await deriveKeyCheck(async () => new Uint8Array(32));
      const spool = openSpool(a.db, CONNECTION_ID);
      const plan = await compactLog(
        { ...a.deps, partTargetBytes: 600 },
        {
          connectionId: CONNECTION_ID,
          connector: CONNECTOR,
          ns: "",
          generation: 1,
          keyCheck,
          scope: LOG,
          log,
        },
        spool,
      );
      expect(plan).not.toBeNull();
      const parts = [];
      for (const part of plan!.snapshot.parts) {
        const object = plan!.objects.find((o) =>
          o.name.endsWith(part.dataHash.slice(2)),
        );
        const decoded = decodeSnapshotPart(await object!.read());
        if (decoded.kind !== "ok") throw new Error("part did not decode");
        parts.push(decoded.part);
      }
      const segments = [...(await w.segments()).values()].filter(
        (s: WireSegment) => s.position <= log.position,
      ) as unknown as Segment[];
      const oracle = foldLog({ snapshot: [], segments });
      expect(segments.length).toBeGreaterThan(3);
      expect(parts.length).toBeGreaterThan(1);
      expect(parts.flatMap((p) => p.entries)).toEqual(
        oracle.entries as LogEntry[],
      );
      expect(parts[0]!.streams).toEqual(oracle.streams);
      await spool.discard();
    }, 60_000);
  }
});

describe("a compaction of large bodies writes inside the phone bridge's frame", () => {
  it("folds, cuts parts and spools objects through a driver that refuses an oversize request", async () => {
    const w = await world({ streams: 1, partTargetBytes: 400_000 });
    const a = await w.device("a");
    for (let i = 0; i < 5; i += 1) {
      await a.run(
        `r${i}`,
        Array.from({ length: 24 }, (_, k) => ({
          stream: sName(0),
          id: `k${i * 24 + k}`,
          pad: 90_000,
        })),
        { full: false, observedAt: 2000 + i },
      );
      await a.cycle();
    }
    const log = await readLogState(a.deps, CONNECTION_ID);
    const framed = frameLimited(a.db);
    const spool = openSpool(framed, CONNECTION_ID);
    const keyCheck = await deriveKeyCheck(async () => new Uint8Array(32));
    const plan = await compactLog(
      { ...a.deps, db: framed, partTargetBytes: 400_000 },
      {
        connectionId: CONNECTION_ID,
        connector: CONNECTOR,
        ns: "",
        generation: 1,
        keyCheck,
        scope: LOG,
        log,
      },
      spool,
    );
    expect(plan!.snapshot.parts.length).toBeGreaterThan(1);
    for (const object of plan!.objects) await object.read();
    expect(framed.frames.largestRequest).toBeLessThan(SQL_FRAME_BYTES);
    expect(framed.frames.largestReply).toBeLessThan(SQL_FRAME_BYTES);
    await spool.discard();
  }, 60_000);
});

describe("dense compaction maintenance", () => {
  it("prepares repeated updates in maintenance and installs the same fold as replay on the next save", async () => {
    const w = await world({ streams: 1, partTargetBytes: 2 * 1024 * 1024 });
    const a = await w.device("dense-updates");
    const probes: number[] = [];
    for (let i = 0; i < 29; i++) {
      await a.run(
        `dense-${i}`,
        [{ stream: sName(0), id: "one", v: i, pad: 322_000 }],
        { full: false, observedAt: 2000 + i },
      );
      const before = a.gets.length;
      await a.sync.publishRun(`dense-${i}`);
      expect(a.gets).toHaveLength(before);
      await a.cycle();
      if (a.gets.length > before) probes.push(i + 1);
    }
    expect(probes).toEqual([26, 29]);
    expect((await readLogState(a.deps, CONNECTION_ID)).base).toBe(0);
    expect(a.puts.some((key) => key.startsWith(`${LOG}/q-`))).toBe(false);

    await a.run("install", [{ stream: sName(0), id: "another" }], {
      full: false,
    });
    const before = a.gets.length;
    await a.sync.publishRun("install");
    expect(a.gets).toHaveLength(before);
    const segments = await w.segments();
    const head = segments.get(30)!;
    expect(head.base).toBe(29);
    const parts = await w.snapshotParts(head);
    expect(parts.flatMap((part) => part.entries)).toEqual(
      foldLog({
        snapshot: [],
        segments: [...segments.values()].filter(
          (s) => s.position < head.position,
        ) as unknown as Segment[],
      }).entries,
    );
  }, 120_000);

  it("probes a growing distinct-key tail only a handful of times", async () => {
    const w = await world({ streams: 1, partTargetBytes: 2 * 1024 * 1024 });
    const a = await w.device("distinct-probe-growth");
    const probes: number[] = [];
    for (let i = 0; i < 100; i++) {
      await a.run(
        `distinct-${i}`,
        [{ stream: sName(0), id: `k${i}`, pad: 90_000 }],
        { full: false, observedAt: 2000 + i },
      );
      const before = a.gets.length;
      await a.sync.publishRun(`distinct-${i}`);
      expect(a.gets).toHaveLength(before);
      await a.cycle();
      if (a.gets.length > before) probes.push(i + 1);
    }
    expect(probes[0]).toBe(26);
    expect(
      probes.length,
      `probe positions: ${probes.join(", ")}`,
    ).toBeLessThanOrEqual(3);
    expect((await readLogState(a.deps, CONNECTION_ID)).refs).toHaveLength(100);
  }, 180_000);

  it("rejects a unique-key tail without publishing or retaining a snapshot", async () => {
    const w = await world({ streams: 1, partTargetBytes: 2 * 1024 * 1024 });
    const a = await w.device("dense-probe");
    for (let i = 0; i < 26; i++) {
      await a.run(
        `probe-${i}`,
        [{ stream: sName(0), id: `k${i}`, pad: 90_000 }],
        { full: false, observedAt: 2000 + i },
      );
      await a.sync.publishRun(`probe-${i}`);
    }
    const before = w.innerBlobs.keys().slice().sort();
    await a.cycle();
    expect(a.gets).toHaveLength(26);
    expect(w.innerBlobs.keys().slice().sort()).toEqual(before);
    await a.run("after-probe", [{ stream: sName(0), id: "new" }], {
      full: false,
    });
    await a.sync.publishRun("after-probe");
    expect((await readLogState(a.deps, CONNECTION_ID)).base).toBe(0);
    expect(a.puts.some((key) => key.startsWith(`${LOG}/q-`))).toBe(false);
  }, 120_000);
});
