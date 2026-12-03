import { afterEach, expect, it } from "vitest";
import { maxSegmentRefs } from "@opendatalabs/personal-server-ts-stream-sync";
import {
  readLogState,
  writeLogState,
} from "../../../core/src/localdb/log-state.js";
import {
  createBackgroundWaitBudget,
  createSaveWorkAdmission,
} from "../../../core/src/localdb/save-work-admission.js";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  CONNECTOR,
  LOG,
  sName,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

type Device = Awaited<ReturnType<Awaited<ReturnType<typeof world>>["device"]>>;

async function append(d: Device, i: number, dense: boolean) {
  await d.run(
    `run-${i}`,
    [
      {
        stream: sName(0),
        id: dense ? `key-${i}` : "one",
        v: i,
        pad: dense ? 90_000 : 0,
      },
    ],
    { full: false },
  );
  await d.sync.publishRun(`run-${i}`);
}

it("saves at the 26-segment append-heavy trigger without reading the prefix", async () => {
  const w = await world({ streams: 1, partTargetBytes: 2 * 1024 * 1024 });
  const a = await w.device("writer");
  for (let i = 0; i < 26; i++) await append(a, i, true);
  expect(await a.position()).toBe(26);
  a.gets.length = 0;
  await append(a, 26, true);
  expect(await a.position()).toBe(27);
  expect(a.gets).toHaveLength(0);
});

it("retries a save from the same rejected prefix after restart without foreground GETs", async () => {
  const w = await world({ streams: 1, partTargetBytes: 2 * 1024 * 1024 });
  let refuse = false;
  const a = await w.device("writer", {
    dbFile: tempDbFile(),
    beforePut: async () => {
      if (refuse) throw new Error("stop before next append");
    },
  });
  for (let i = 0; i < 26; i++) await append(a, i, true);
  // Let maintenance exercise the prefix if it is eligible, then fail the
  // next PUT so both save attempts start from exactly that committed head.
  await a.cycle();
  refuse = true;
  await expect(append(a, 26, true)).rejects.toThrow("stop before next append");
  expect(await a.position()).toBe(26);
  refuse = false;
  const reopened = await a.restart();
  a.gets.length = 0;
  await reopened.sync.publishRun("run-26");
  expect((await readLogState(reopened.deps, CONNECTION_ID)).position).toBe(27);
  expect(a.gets).toHaveLength(0);
});

it.each(["append", "delete"] as const)(
  "discards a paused maintenance fold after a foreground %s",
  async (change) => {
    const w = await world({ streams: 1 });
    const started = Promise.withResolvers<boolean>();
    const release = Promise.withResolvers<void>();
    let pause = false;
    const a = await w.device("writer", {
      beforeGet: async (key) => {
        if (pause && key.startsWith(`${LOG}/s-`)) {
          started.resolve(true);
          await release.promise;
        }
      },
    });
    for (let i = 0; i < 32; i++) await append(a, i, false);
    const captured = await readLogState(a.deps, CONNECTION_ID);
    pause = true;
    const maintenance = a.cycle();
    try {
      expect(
        await Promise.race([started.promise, maintenance.then(() => false)]),
      ).toBe(true);
      pause = false;
      if (change === "append") await append(a, 32, false);
      else await a.sync.deleter.requestConnectionDelete(CONNECTOR);
    } finally {
      release.resolve();
      await maintenance;
    }
    if (change === "append") {
      await append(a, 33, false);
      expect(await readLogState(a.deps, CONNECTION_ID)).toMatchObject({
        base: captured.base,
        position: captured.position + 2,
      });
    } else {
      expect(await a.records()).toEqual([]);
      expect(await a.position()).toBe(0);
    }
    expect(a.puts.filter((key) => key.startsWith(`${LOG}/q-`))).toEqual([]);
  },
);

it("aborts an issued maintenance GET on delete and drops the fold scratch", async () => {
  const w = await world({ streams: 1 });
  const stalled = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  let reads = 0;
  let aborted = false;
  const a = await w.device("writer", {
    beforeGet: async (key, signal) => {
      if (!key.startsWith(`${LOG}/s-`) || ++reads !== 2) return;
      signal?.addEventListener(
        "abort",
        () => {
          aborted = true;
          release.reject(signal.reason);
        },
        { once: true },
      );
      stalled.resolve();
      await release.promise;
    },
  });
  for (let i = 0; i < 32; i++) await append(a, i, false);
  const maintenance = a.cycle();
  try {
    await stalled.promise;
    expect(
      await a.db.query("SELECT 1 FROM log_fold_cells LIMIT 1"),
    ).toHaveLength(1);
    expect(
      (await a.sync.deleter.requestConnectionDelete(CONNECTOR)).fenced,
    ).toBe(true);
    expect(aborted).toBe(true);
  } finally {
    release.resolve();
    await maintenance;
  }
  expect(reads).toBe(2);
  expect(
    await a.db.query(
      "SELECT 1 FROM log_fold_cells UNION ALL SELECT 1 FROM log_spool",
    ),
  ).toEqual([]);
  expect(a.puts.filter((key) => key.startsWith(`${LOG}/q-`))).toEqual([]);
});

it("cancels a paused maintenance fold when apply observes a registry restore", async () => {
  const w = await world({ streams: 1 });
  const stalled = Promise.withResolvers<AbortSignal>();
  const release = Promise.withResolvers<void>();
  let maintenanceReads = 0;
  const a = await w.device("writer", {
    beforeGet: async (_key, signal) => {
      if (!signal || ++maintenanceReads !== 2) return;
      signal.addEventListener("abort", () => release.reject(signal.reason), {
        once: true,
      });
      stalled.resolve(signal);
      await release.promise;
    },
  });
  for (let i = 0; i < 32; i++) await append(a, i, false);
  const maintenance = a.sync.cycle();
  try {
    const pending = await Promise.race([
      stalled.promise,
      maintenance.then(() => null),
    ]);
    expect(pending).not.toBeNull();
    expect(
      await a.db.query("SELECT 1 FROM log_fold_cells LIMIT 1"),
    ).toHaveLength(1);
    w.gateway.versions.get(LOG)!.splice(31);
    // This applied and verified suffix can repair the restored registry.
    // The maintenance reader of the pre-restore head still loses authority.
    await a.sync.apply();
    expect(w.gateway.rowsOf(LOG)).toBe(32);
    expect(pending?.aborted).toBe(true);
  } finally {
    release.resolve();
    await maintenance;
  }
  expect(maintenanceReads).toBe(2);
  expect(
    await a.db.query(
      "SELECT 1 FROM log_fold_cells UNION ALL SELECT 1 FROM log_spool",
    ),
  ).toEqual([]);
  await append(a, 32, false);
  expect((await readLogState(a.deps, CONNECTION_ID)).snapshot).toBeNull();
  expect(a.puts.filter((key) => key.startsWith(`${LOG}/q-`))).toEqual([]);
});

it("admits the cycle on a spent wait budget and leaves the fold paused during a save", async () => {
  const admission = createSaveWorkAdmission();
  const w = await world({ streams: 1 });
  const a = await w.device("writer", { saveWorkAdmission: admission });
  for (let i = 0; i < 32; i++) await append(a, i, false);
  const budget = createBackgroundWaitBudget();
  budget.waitedMs = 10_000;
  a.gets.length = 0;

  await admission.foreground(
    async () => {
      const report = await a.sync.cycle(undefined, budget);
      expect(report.cycleError).toBeUndefined();
      expect(report.connections.map((entry) => entry.error)).toEqual([null]);
      expect(a.gets).toHaveLength(0);
    },
    { maxHoldMs: 10_000 },
  );

  await a.cycle();
  expect(a.gets).toHaveLength(32);
  await append(a, 32, false);
  expect((await readLogState(a.deps, CONNECTION_ID)).base).toBe(32);
});

it("starts a hard-cap fold before publishing even without a maintenance pass", async () => {
  const w = await world({ streams: 1 });
  const a = await w.device("writer");
  await append(a, 0, false);
  const log = await readLogState(a.deps, CONNECTION_ID);
  const size = maxSegmentRefs();
  // The first read proves the forced path ran. Refuse the first GET before
  // the synthetic cap-sized tail needs any of the other fixture objects.
  const first = log.refs[0]!;
  const refs = Array.from({ length: size }, (_, i) => ({
    ...first,
    position: i + 1,
    bytes: 4 * 1024 * 1024,
  }));
  await a.db.batch([
    writeLogState(CONNECTION_ID, { ...log, position: size, refs }),
  ]);
  w.innerBlobs.delete(a.puts[0]!);
  a.gets.length = 0;
  await expect(append(a, 1, false)).rejects.toThrow("missing log segment 1");
  expect(a.gets[0]).toBe(a.puts[0]);
  expect(w.gateway.batches()).toHaveLength(1);
});
