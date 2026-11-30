import { afterEach, expect, it, vi } from "vitest";
import {
  createLocalSync,
  openLocalDb,
  connectionQueue,
  type SqlDriver,
  type LocalSyncDeps,
} from "../../../core/src/localdb/index.js";
import { createRegistryStampClock } from "../../../core/src/stream-sync/stamp-clock.js";
import {
  MemoryStreamSyncRegistry,
  createMemoryStreamSyncBlobs,
} from "../../../core/src/stream-sync/index.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
const owner = `0x${"11".repeat(20)}` as const;
const drivers: SqlDriver[] = [];
afterEach(async () => {
  vi.useRealTimers();
  for (const d of drivers.splice(0)) await d.close();
});
async function world(
  registry = new MemoryStreamSyncRegistry(),
  blobs = createMemoryStreamSyncBlobs(),
) {
  const db = await openLocalDb(openBetterSqlite3(":memory:"), {
    owner,
    network: "test",
    deviceId: "d",
  });
  drivers.push(db);
  let mono = 0;
  const stampClock = createRegistryStampClock({
    monotonicNow: () => mono,
    waitTimeoutMs: 100,
  });
  stampClock.refresh(1000);
  const deps: LocalSyncDeps = {
    db,
    stampClock,
    now: () => 3_601_000,
    queue: connectionQueue(),
    ownerAddress: owner,
    registry,
    blobs,
    keys: {
      namespaceHmac: async () => new Uint8Array(32),
      encrypt: async (_s, b) => b,
      encryptPart: async (_s, b) => b,
      decrypt: async (_s, b) => b,
    },
    signer: { signAddData: async () => "0x00" },
    logger: { info() {}, warn() {} },
    newOp: () => crypto.randomUUID(),
  };
  const sync = createLocalSync(deps, {
    resolveArtifact: () => ({
      connector: "fixture",
      version: "1",
      streams: [
        { name: "items", primaryKey: ["id"], semantics: "mutable_state" },
      ],
    }),
  });
  const begin = (id: string, observedAt?: number) =>
    sync.intake.begin(id, {
      connector: "fixture",
      artifactDigest: "fixture",
      owner: { address: owner, leaseId: null },
      observedAt,
    });
  const stamp = async (id: string) =>
    (
      await db.query<{ o: number }>("SELECT o FROM runs WHERE run_id=?", [id])
    )[0]?.o;
  return {
    db,
    sync,
    deps,
    stampClock,
    begin,
    stamp,
    tick: () => {
      mono++;
    },
  };
}
it("a fast wall clock and future caller time cannot raise a run above registry time", async () => {
  const w = await world();
  await w.begin("a", 3_601_000);
  expect(await w.stamp("a")).toBe(1000);
});
it("keeps a past caller observation when no held stamp raises it", async () => {
  const w = await world();
  await w.begin("a", 900);
  expect(await w.stamp("a")).toBe(900);
});
it("a lower-id second run waits outside its transaction for the next tick and beats pending rows", async () => {
  const w = await world();
  await w.begin("z");
  await w.sync.intake.batch("z", {
    batch: 0,
    records: [{ stream: "items", data: { id: "1", v: "old" } }],
  });
  await w.sync.intake.end("z", endRequest({ lastBatch: 0, live: ["items"] }));
  let done = false;
  let signalWait!: () => void;
  const waiting = new Promise<void>((resolve) => {
    signalWait = resolve;
  });
  const wait = w.stampClock.waitUntil.bind(w.stampClock);
  vi.spyOn(w.stampClock, "waitUntil").mockImplementation((after) => {
    if (after !== undefined) signalWait();
    return wait(after);
  });
  const second = w.begin("a").then(() => {
    done = true;
  });
  await Promise.race([waiting, second]);
  expect(done).toBe(false);
  expect(await w.stamp("a")).toBeUndefined();
  expect(w.stampClock.now()).toBe(1000);
  w.tick();
  await second;
  expect(await w.stamp("a")).toBe(1001);
  await w.sync.intake.batch("a", {
    batch: 0,
    records: [{ stream: "items", data: { id: "1", v: "new" } }],
  });
  await w.sync.intake.end("a", endRequest({ lastBatch: 0, live: ["items"] }));
  const [row] = await w.db.query<{ body: string; stamp_o: number }>(
    "SELECT body,stamp_o FROM records",
  );
  expect(JSON.parse(row!.body).v).toBe("new");
  expect(row!.stamp_o).toBe(1001);
});

it("a restart preserves durable runs and refuses an unstamped begin cleanly until a fresh response", async () => {
  const w = await world();
  await w.begin("durable");
  const clock = createRegistryStampClock({
    monotonicNow: () => 0,
    waitTimeoutMs: 10,
  });
  const { createRunIntakeStore } =
    await import("../../../core/src/localdb/run-intake.js");
  const intake = createRunIntakeStore({ ...w.deps, stampClock: clock });
  const req = {
    connector: "other",
    artifactDigest: "fixture",
    owner: { address: owner, leaseId: null },
  };
  const declarations = {
    connector: "other",
    version: "1",
    streams: [
      {
        name: "items",
        primaryKey: ["id"],
        semantics: "mutable_state" as const,
      },
    ],
  };
  await expect(intake.begin("new", req, declarations)).rejects.toMatchObject({
    code: "control_basis_unavailable",
  });
  expect(await w.stamp("new")).toBeUndefined();
  expect(await w.stamp("durable")).toBe(1000);
  clock.refresh(1001);
  await intake.begin("new", req, declarations);
  expect(await w.stamp("new")).toBe(1001);
});

it("begin after applying another device's row wins, including a lower run id", async () => {
  const registry = new MemoryStreamSyncRegistry();
  const blobs = createMemoryStreamSyncBlobs();
  const a = await world(registry, blobs);
  const b = await world(registry, blobs);
  await a.begin("z");
  await a.sync.intake.batch("z", {
    batch: 0,
    records: [{ stream: "items", data: { id: "1", v: "remote" } }],
  });
  await a.sync.intake.end("z", endRequest({ lastBatch: 0, live: ["items"] }));
  await a.sync.cycle();
  await b.sync.cycle();
  // Begin synchronizes and applies the registry before it asks for its stamp.
  const wait = b.stampClock.waitUntil.bind(b.stampClock);
  vi.spyOn(b.stampClock, "waitUntil").mockImplementation((after) => {
    if (after !== undefined) b.tick();
    return wait(after);
  });
  await b.sync.intake.begin("a", {
    connector: "fixture",
    artifactDigest: "fixture",
    join: true,
    owner: { address: owner, leaseId: null },
  });
  expect(await b.stamp("a")).toBe(1001);
  await b.sync.intake.batch("a", {
    batch: 0,
    records: [{ stream: "items", data: { id: "1", v: "local" } }],
  });
  await b.sync.intake.end("a", endRequest({ lastBatch: 0, live: ["items"] }));
  await b.sync.cycle();
  await a.sync.cycle();
  for (const w of [a, b]) {
    const [row] = await w.db.query<{ body: string; stamp_o: number }>(
      "SELECT body,stamp_o FROM records",
    );
    expect(JSON.parse(row!.body).v).toBe("local");
    expect(row!.stamp_o).toBe(1001);
  }
});

it("rechecks the held maximum inside every begin transaction after waiting", async () => {
  const w = await world();
  await w.begin("z");
  await w.sync.intake.batch("z", {
    batch: 0,
    records: [{ stream: "items", data: { id: "1", v: "held" } }],
  });
  await w.sync.intake.end("z", endRequest({ lastBatch: 0, live: ["items"] }));
  let waits = 0;
  const wait = w.stampClock.waitUntil.bind(w.stampClock);
  vi.spyOn(w.stampClock, "waitUntil").mockImplementation(async (after) => {
    if (after !== undefined) {
      waits++;
      w.tick();
      if (waits === 1) {
        // An apply during the wait raises the maximum. This write also proves
        // the wait owns no open transaction or uncommitted begin row.
        expect(await w.stamp("a")).toBeUndefined();
        await w.db.batch([
          { sql: "UPDATE records SET stamp_o=1001,stamp_r='zz'" },
        ]);
      }
    }
    return wait(after);
  });
  await w.begin("a");
  expect(waits).toBe(2);
  expect(await w.stamp("a")).toBe(1002);
  expect(w.stampClock.now()).toBe(1002);
});

it("begin after another open run's staged pending row waits before a losing same-tick id", async () => {
  const w = await world();
  await w.begin("z");
  await w.sync.intake.batch("z", {
    batch: 0,
    records: [{ stream: "items", data: { id: "1", v: "older" } }],
  });
  let signalWait!: () => void;
  const waiting = new Promise<void>((resolve) => {
    signalWait = resolve;
  });
  const wait = w.stampClock.waitUntil.bind(w.stampClock);
  vi.spyOn(w.stampClock, "waitUntil").mockImplementation((after) => {
    if (after !== undefined) signalWait();
    return wait(after);
  });
  // z remains collecting, with only staged rows and its durable run stamp.
  let done = false;
  const begun = w.begin("a").then(() => {
    done = true;
  });
  await Promise.race([waiting, begun]);
  expect(done).toBe(false);
  expect(await w.stamp("a")).toBeUndefined();
  w.tick();
  await begun;
  expect(await w.stamp("a")).toBe(1001);
  await w.sync.intake.batch("a", {
    batch: 0,
    records: [{ stream: "items", data: { id: "1", v: "newer" } }],
  });
  await w.sync.intake.end("a", endRequest({ lastBatch: 0, live: ["items"] }));
  await w.sync.intake.end("z", endRequest({ lastBatch: 0, live: ["items"] }));
  const [row] = await w.db.query<{ body: string }>("SELECT body FROM records");
  expect(JSON.parse(row!.body).v).toBe("newer");
});

it("an open run in another connection does not raise or delay begin", async () => {
  const w = await world();
  await w.begin("z");
  const { createRunIntakeStore } =
    await import("../../../core/src/localdb/run-intake.js");
  const intake = createRunIntakeStore(w.deps);
  await intake.begin(
    "a",
    {
      connector: "other",
      artifactDigest: "fixture",
      owner: { address: owner, leaseId: null },
    },
    {
      connector: "other",
      version: "1",
      streams: [
        { name: "items", primaryKey: ["id"], semantics: "mutable_state" },
      ],
    },
  );
  expect(await w.stamp("a")).toBe(1000);
});

it("a restarted participant's explicit connect obtains its own clock sample before the local shortcut", async () => {
  const w = await world();
  await w.begin("old");
  await w.sync.intake.end("old", endRequest({ lastBatch: -1 }));
  const clock = createRegistryStampClock({
    monotonicNow: () => 0,
    waitTimeoutMs: 20,
  });
  const read = w.deps.registry.read.bind(w.deps.registry);
  const requested = vi
    .spyOn(w.deps.registry, "read")
    .mockImplementation(async (...args) => {
      clock.refresh(1001);
      return read(...args);
    });
  const { createRunIntakeStore } =
    await import("../../../core/src/localdb/run-intake.js");
  const intake = createRunIntakeStore({ ...w.deps, stampClock: clock });
  await intake.begin(
    "new",
    {
      connector: "fixture",
      artifactDigest: "fixture",
      connect: true,
      owner: { address: owner, leaseId: null },
    },
    {
      connector: "fixture",
      version: "1",
      streams: [
        { name: "items", primaryKey: ["id"], semantics: "mutable_state" },
      ],
    },
  );
  expect(requested).toHaveBeenCalled();
  expect(await w.stamp("new")).toBe(1001);
});

it("persists an audit event offline in a cold epoch, then stamps and drains it after reconnecting", async () => {
  const w = await world();
  const clock = createRegistryStampClock({
    monotonicNow: () => 0,
    waitTimeoutMs: 20,
  });
  const { createAccessActivity } =
    await import("../../../core/src/logging/activity-stream.js");
  const activity = createAccessActivity({ ...w.deps, stampClock: clock });
  const read = vi.spyOn(w.deps.registry, "read");
  await activity.write({
    logId: "00000000-0000-4000-8000-000000000001",
    grantId: "grant",
    builder: "builder",
    action: "read",
    scope: "fixture.items",
    timestamp: "2026-01-01T00:00:00.000Z",
  });
  expect(read).not.toHaveBeenCalled();
  expect(clock.now()).toBeNull();
  expect(
    await w.db.query("SELECT observed_at FROM system_stream_outbox"),
  ).toEqual([{ observed_at: 0 }]);
  const original = read.getMockImplementation();
  read.mockImplementation(async (...args) => {
    clock.refresh(1001);
    return original ? original(...args) : { found: false };
  });
  expect(await activity.drain()).toBe(1);
  expect(await w.db.query("SELECT 1 FROM system_stream_outbox")).toEqual([]);
  const rows = await w.db.query<{ stamp_o: number }>(
    "SELECT stamp_o FROM records WHERE connection_id LIKE 'pdpp.vana-system-%'",
  );
  expect(rows).toEqual([{ stamp_o: 1001 }]);
  const nextEpoch = createRegistryStampClock({
    monotonicNow: () => 0,
    waitTimeoutMs: 20,
  });
  read.mockImplementation(async () => {
    nextEpoch.refresh(1002);
    return { found: false };
  });
  const restartedActivity = createAccessActivity({
    ...w.deps,
    stampClock: nextEpoch,
    now: () => Date.parse("2026-03-01T00:00:00.000Z"),
  });
  expect(await restartedActivity.prune()).toBe(1);
  expect(
    await w.db.query(
      "SELECT 1 FROM records WHERE connection_id LIKE 'pdpp.vana-system-%'",
    ),
  ).toEqual([]);
});
