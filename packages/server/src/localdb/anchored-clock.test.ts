import type { SignedRegistryBatch } from "../../../core/src/stream-sync/ports.js";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { createGatewayStreamSyncRegistry } from "../../../core/src/stream-sync/registry.js";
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
const dirs: string[] = [];
afterEach(async () => {
  vi.useRealTimers();
  for (const d of drivers.splice(0)) await d.close();
  for (const dir of dirs.splice(0))
    rmSync(dir, { recursive: true, force: true });
});
async function world(
  registry = new MemoryStreamSyncRegistry(),
  blobs = createMemoryStreamSyncBlobs(),
  extra: Partial<LocalSyncDeps> = {},
  path = ":memory:",
) {
  const db = await openLocalDb(openBetterSqlite3(path), {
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
    ...extra,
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

it("LowerRefusal: an open partly accepted legacy future run holds new operations at its original stamp", async () => {
  const registry = new MemoryStreamSyncRegistry();
  const w = await world(registry, undefined, { publishWhileCollecting: true });
  const { createRunIntakeStore } =
    await import("../../../core/src/localdb/run-intake.js");
  const intake = createRunIntakeStore({
    ...w.deps,
    publishWhileCollecting: true,
  });
  await intake.begin(
    "legacy",
    {
      connector: "fixture",
      join: true,
      streams: [{ name: "items" }],
      artifactDigest: "fixture",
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
  await w.db.batch([
    { sql: "UPDATE runs SET o=4000 WHERE run_id='legacy'", params: [] },
  ]);
  await intake.batch("legacy", {
    batch: 0,
    records: [{ stream: "items", data: { id: "1", value: "accepted" } }],
  });
  await w.sync.publish();
  const accepted = registry.log.length;
  expect(accepted).toBeGreaterThan(0);
  await intake.batch("legacy", {
    batch: 1,
    records: [{ stream: "items", data: { id: "2", value: "held" } }],
  });
  let sends = 0;
  let registryTimeMs = 1000;
  const originalPost = registry.postBatch.bind(registry);
  const refusedBodies: unknown[] = [];
  const gateway = createGatewayStreamSyncRegistry({
    gatewayUrl: "https://gateway.test",
    ownerAddress: owner,
    stampClock: w.stampClock,
    fetch: (async (_url, init) => {
      refusedBodies.push(JSON.parse(String(init?.body)));
      return new Response(
        JSON.stringify({ code: "STAMP_AHEAD_OF_REGISTRY", registryTimeMs }),
        { status: 409 },
      );
    }) as typeof fetch,
  });
  registry.postBatch = async (request) => {
    sends++;
    return registryTimeMs < 4000
      ? gateway.postBatch!(request)
      : originalPost(request);
  };
  registry.beforeRead = async () => w.stampClock.refresh(registryTimeMs);
  await expect(w.sync.publish()).resolves.toBeDefined();
  expect(await w.stamp("legacy")).toBe(4000);
  expect(registry.log.length).toBe(accepted);
  expect(sends).toBe(1);
  await w.sync.publish();
  expect(sends).toBe(1);
  // Monotonic elapsed time may make the estimate eligible, but cannot release
  // a refusal before an authority response reaches the unchanged held stamp.
  for (let i = 0; i < 5000; i++) w.tick();
  registryTimeMs = 3999;
  await w.sync.publish();
  expect(sends).toBe(1);
  registryTimeMs = 4000;
  await w.sync.publish();
  expect(registry.log.length).toBeGreaterThan(accepted);
  expect(await w.stamp("legacy")).toBe(4000);
  expect(refusedBodies).toHaveLength(1);
  expect(refusedBodies[0]).toMatchObject({
    rows: [{ metadata: { v: 2, maxRunStamp: 4000 } }],
  });
});

it("restart preserves held run and pending stamps and bounds rebuilt publications including later intake", async () => {
  const dir = mkdtempSync(join(homedir(), ".tmp/anchor-bound-restart-"));
  dirs.push(dir);
  const path = join(dir, "device.sqlite");
  const registry = new MemoryStreamSyncRegistry();
  const blobs = createMemoryStreamSyncBlobs();
  const first = await world(
    registry,
    blobs,
    { publishWhileCollecting: true },
    path,
  );
  await first.sync.intake.begin("legacy", {
    connector: "fixture",
    artifactDigest: "fixture",
    join: true,
    streams: [{ name: "items" }],
    owner: { address: owner, leaseId: null },
  });
  await first.db.batch([
    { sql: "UPDATE runs SET o=4000 WHERE run_id='legacy'" },
  ]);
  await first.sync.intake.batch("legacy", {
    batch: 0,
    records: [{ stream: "items", data: { id: "accepted" } }],
  });
  await first.sync.publish();
  expect(registry.log.length).toBeGreaterThan(0);
  await first.sync.intake.batch("legacy", {
    batch: 1,
    records: [{ stream: "items", data: { id: "held" } }],
  });
  let authority = 1000;
  let sends = 0;
  const published: SignedRegistryBatch[] = [];
  const originalPost = registry.postBatch.bind(registry);
  let clock = first.deps.stampClock;
  const gateway = createGatewayStreamSyncRegistry({
    gatewayUrl: "https://gateway.test",
    ownerAddress: owner,
    fetch: (async (_url, init) => {
      sends++;
      const request = JSON.parse(String(init?.body));
      published.push(request);
      const max = Math.max(
        0,
        ...request.rows.map(
          (row: { metadata?: { maxRunStamp: number } }) =>
            row.metadata?.maxRunStamp ?? 0,
        ),
      );
      if (max > authority)
        return new Response(
          JSON.stringify({
            code: "STAMP_AHEAD_OF_REGISTRY",
            registryTimeMs: authority,
          }),
          { status: 409 },
        );
      await originalPost(request);
      return new Response(
        JSON.stringify({
          success: true,
          results: request.rows.map((row: { scope: string }) => ({
            scope: row.scope,
            status: 201,
          })),
        }),
        { status: 200 },
      );
    }) as typeof fetch,
  });
  registry.postBatch = (request) => gateway.postBatch!(request);
  registry.beforeRead = async () => clock.refresh(authority);
  await first.sync.publish();
  expect(sends).toBe(1);
  // Further intake in the still-open run keeps the held stamp before restart.
  await first.sync.intake.batch("legacy", {
    batch: 2,
    records: [{ stream: "items", data: { id: "later" } }],
  });
  const pendingBefore = await first.db.query(
    "SELECT stamp_o,stamp_r FROM record_changes ORDER BY seq",
  );
  await first.db.close();
  drivers.splice(drivers.indexOf(first.db), 1);
  clock = createRegistryStampClock({
    monotonicNow: () => 0,
    waitTimeoutMs: 20,
  });
  const restarted = await world(
    registry,
    blobs,
    { publishWhileCollecting: true, stampClock: clock },
    path,
  );
  expect(await restarted.stamp("legacy")).toBe(4000);
  expect(
    await restarted.db.query(
      "SELECT stamp_o,stamp_r FROM record_changes ORDER BY seq",
    ),
  ).toEqual(pendingBefore);
  expect(
    await restarted.db.query("SELECT not_before FROM publication_clock_holds"),
  ).toEqual([{ not_before: 4000 }]);
  await restarted.sync.publish();
  expect(sends).toBe(1);
  expect(
    await restarted.db.query(
      "SELECT DISTINCT stamp_o,stamp_r FROM record_changes",
    ),
  ).toEqual([{ stamp_o: 4000, stamp_r: "legacy" }]);
  authority = 4000;
  const resumed = await restarted.sync.publish();
  expect(
    resumed.connections.every((connection) => connection.error === null),
  ).toBe(true);
  expect(sends).toBeGreaterThan(1);
  const rebuilt = published
    .slice(1)
    .flatMap((request) => request.rows)
    .filter((row) => row.scope === "pdpp.fixture~.~log");
  expect(rebuilt.length).toBeGreaterThan(0);
  for (const row of rebuilt)
    expect(row.metadata).toMatchObject({ v: 2, maxRunStamp: 4000 });
  expect(await restarted.stamp("legacy")).toBe(4000);
  expect(
    await restarted.db.query("SELECT not_before FROM publication_clock_holds"),
  ).toEqual([]);
  const reader = await world(registry, blobs);
  const applied = await reader.sync.cycle();
  expect(applied.connections.every((c) => c.error === null)).toBe(true);
  expect(
    await reader.db.query(
      "SELECT record_key FROM records WHERE stream='items' ORDER BY record_key",
    ),
  ).toEqual([
    { record_key: "accepted" },
    { record_key: "held" },
    { record_key: "later" },
  ]);
});

it("a refused first publication obtains a fresh successful sample even while its log is absent and policy is cached", async () => {
  const { publishLog } =
    await import("../../../core/src/localdb/log-publish.js");
  const registry = new MemoryStreamSyncRegistry();
  const w = await world(registry);
  let authority = 1000;
  let posts = 0;
  let preflights = 0;
  const originalPost = registry.postBatch.bind(registry);
  const gatewayResponse = (body: BodyInit | null, init?: ResponseInit) => {
    const response = new Response(body, init);
    Object.defineProperty(response, "url", {
      value: "https://gateway.test/v1/data/batch",
    });
    return response;
  };
  const gateway = createGatewayStreamSyncRegistry({
    gatewayUrl: "https://gateway.test",
    ownerAddress: owner,
    stampClock: w.stampClock,
    fetch: (async (_url, init) => {
      if (init?.method === "OPTIONS") {
        preflights++;
        return gatewayResponse(null, {
          status: 204,
          headers: {
            "Registry-Time-Ms": String(authority),
            "Batch-Policy": "rows=16;bytes=65536;requires=16",
          },
        });
      }
      if (init?.method !== "POST")
        return gatewayResponse("{}", {
          status: 404,
          headers: { "Registry-Time-Ms": String(authority) },
        });
      posts++;
      const request = JSON.parse(String(init.body));
      if (
        request.rows.some(
          (row: { metadata?: { maxRunStamp: number } }) =>
            (row.metadata?.maxRunStamp ?? 0) > authority,
        )
      )
        return gatewayResponse(
          JSON.stringify({
            code: "STAMP_AHEAD_OF_REGISTRY",
            registryTimeMs: authority,
          }),
          { status: 409 },
        );
      await originalPost(request);
      return gatewayResponse(
        JSON.stringify({
          success: true,
          results: request.rows.map(
            (row: { scope: string; expectedVersion: string }) => ({
              scope: row.scope,
              status: 201,
              version: row.expectedVersion,
            }),
          ),
        }),
        { status: 200, headers: { "Registry-Time-Ms": String(authority) } },
      );
    }) as typeof fetch,
  });
  Object.assign(registry, {
    refreshStampClock: () => gateway.refreshStampClock!(),
  });
  registry.postBatch = (request) => gateway.postBatch!(request);
  await gateway.readBatchPolicy!();
  await w.sync.intake.begin("future", {
    connector: "fixture",
    artifactDigest: "fixture",
    join: true,
    owner: { address: owner, leaseId: null },
  });
  await w.db.batch([{ sql: "UPDATE runs SET o=4000 WHERE run_id='future'" }]);
  await w.sync.intake.batch("future", {
    batch: 0,
    records: [{ stream: "items", data: { id: "future" } }],
  });
  await w.sync.intake.end(
    "future",
    endRequest({ lastBatch: 0, live: ["items"] }),
  );
  await publishLog(w.deps, "pdpp.fixture~");
  expect(registry.log).toEqual([]);
  expect(posts).toBe(1);
  authority = 4000;
  await publishLog(w.deps, "pdpp.fixture~");
  expect(registry.log.length).toBeGreaterThan(0);
  expect(posts).toBe(2);
  expect(preflights).toBeGreaterThan(1);
});
