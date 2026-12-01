import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
// What one sync cycle asks the registry when nothing changed anywhere.
//
// The timer runs this cycle every poll interval on every device, so its
// request count is the load the registry sees from idle devices today. The
// change probe (one request) is sized against it: see D4-SYNC-TRIGGERS.
// Real SQLite and connection queue; the registry and blob store are fakes that
// count calls.
import { afterEach, describe, expect, it } from "vitest";
import {
  connectionQueue,
  createLocalSync,
  openLocalDb,
  type LocalSyncDeps,
  type SqlDriver,
} from "@opendatalabs/personal-server-ts-core/localdb";
import {
  createMemoryStreamSyncBlobs,
  createMemoryStreamSyncRegistry,
  type MemoryStreamSyncRegistry,
  type StreamSyncRegistry,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

const OWNER = `0x${"11".repeat(20)}` as const;
const drivers: SqlDriver[] = [];
afterEach(async () => {
  for (const db of drivers.splice(0)) await db.close();
});

async function world(connectors: number, streamsPer: number) {
  const db = await openLocalDb(openBetterSqlite3(":memory:"), {
    owner: OWNER,
    network: "test",
    deviceId: "d",
  });
  drivers.push(db);
  const calls: string[] = [];
  const inner = createMemoryStreamSyncRegistry() as MemoryStreamSyncRegistry;
  const registry: StreamSyncRegistry = {
    async read(scope) {
      calls.push("registry.read");
      return inner.read(scope);
    },
    batchPolicy: () => inner.batchPolicy(),
    readBatchPolicy: () => inner.readBatchPolicy(),
    async postBatch(request) {
      calls.push("registry.batch");
      return inner.postBatch(request);
    },
    async post(request) {
      calls.push("registry.post");
      return inner.post(request);
    },
    async listControlRows() {
      calls.push("registry.list");
      return inner.listControlRows();
    },
    async listStreamRows(connector) {
      calls.push("registry.list");
      return inner.listStreamRows(connector);
    },
    async listOwnerRows() {
      calls.push("registry.list");
      return inner.listOwnerRows();
    },
    async probeChange() {
      calls.push("registry.probe");
      return inner.probeChange!();
    },
  };
  const innerBlobs = createMemoryStreamSyncBlobs();
  const blobs = {
    async get(key: string) {
      calls.push("blob.get");
      return innerBlobs.get(key);
    },
    async exists(key: string) {
      calls.push("blob.exists");
      return innerBlobs.exists(key);
    },
    async put(key: string, bytes: Uint8Array) {
      calls.push("blob.put");
      await innerBlobs.put(key, bytes);
    },
  };
  let op = 0;
  const deps: LocalSyncDeps = {
    db,
    queue: connectionQueue(),
    registry,
    blobs,
    ownerAddress: OWNER,
    keys: {
      namespaceHmac: async () => new Uint8Array(32),
      encrypt: async (_s, b) => b,
      encryptPart: async (_s, b) => b,
      decrypt: async (_s, b) => b,
    },
    signer: { signAddData: async () => "0x00" },
    logger: { info: () => {}, warn: () => {} },
    stampClock: testStampClock(() => 1000),
    now: () => 1000,
    newOp: () => `op-${++op}`,
  };
  const names = Array.from({ length: streamsPer }, (_, i) => `s${i}`);
  const sync = createLocalSync(deps, {
    resolveArtifact: (digest) => ({
      connector: digest,
      version: "1",
      streams: names.map((name) => ({
        name,
        semantics: "mutable_state" as const,
        primaryKey: ["id"],
      })),
    }),
  });
  let runs = 0;
  for (let c = 0; c < connectors; c++) {
    const connector = `c${c}`;
    const runId = `run-${++runs}`;
    await sync.intake.begin(runId, {
      connector,
      artifactDigest: connector,
      wantFull: true,
      owner: { address: OWNER, leaseId: null },
    });
    await sync.intake.batch(runId, {
      batch: 0,
      records: names.flatMap((stream) => [
        { stream, data: { id: `${stream}-0`, version: 1 } },
      ]),
    });
    await sync.intake.end(runId, endRequest({ lastBatch: 0, live: names }));
  }
  const published = await sync.cycle(); // publishes everything
  expect(published.connections.map((c) => c.error)).toEqual(
    Array(connectors).fill(null),
  );
  await sync.cycle(); // settles: a second pass finds nothing to do
  return { sync, calls, deps };
}

const tally = (calls: readonly string[]) =>
  Object.fromEntries(
    [...new Set(calls)]
      .sort()
      .map((c) => [c, calls.filter((x) => x === c).length]),
  );

describe("an idle sync cycle", () => {
  it.each([
    [1, 6],
    [3, 6],
    [6, 6],
  ])("%i connections of %i streams: registry requests", async (c, s) => {
    const w = await world(c, s);
    w.calls.length = 0;
    await w.sync.cycle();
    const t = tally(w.calls);
    console.log(`IDLE-CYCLE connections=${c} streams=${s}`, JSON.stringify(t));
    expect(w.calls.filter((x) => x === "registry.post")).toHaveLength(0);
    expect(w.calls.filter((x) => x === "blob.put")).toHaveLength(0);
  });
});

describe("a retry scoped to the connections that are owed", () => {
  // The manager retries owed work on its timer. When the change push shows the
  // registry has not moved, the retry names the connections that are owed, and
  // the cycle applies those connections using one shared listing.
  it("reads only the owed connection; a full idle cycle shares one listing", async () => {
    const w = await world(6, 4);
    w.calls.length = 0;
    const report = await w.sync.cycle();
    const full = tally(w.calls);
    const owed = report.connections[2]!.connectionId;

    w.calls.length = 0;
    const scoped = await w.sync.cycle({ connections: [owed] });
    const one = tally(w.calls);
    console.log("SCOPED-CYCLE of 1/6", JSON.stringify({ full, one }));
    expect(scoped.connections.map((c) => c.connectionId)).toEqual([owed]);
    expect(w.calls.filter((x) => x === "registry.list")).toHaveLength(1);
    expect(w.calls).not.toContain("registry.post");
    expect(full).toEqual({ "registry.list": 1 });
    expect(one).toEqual({ "registry.list": 1 });
  });

  it.each([1, 6, 50])(
    "uses one listing for any nonempty subset of %i connections",
    async (n) => {
      const w = await world(n, 1);
      const ids = (await w.sync.cycle()).connections.map(
        (connection) => connection.connectionId,
      );
      for (const k of [0, 1, n]) {
        w.calls.length = 0;
        const owed = ids.slice(0, k);
        const report = await w.sync.cycle({ connections: [...owed, ...owed] });
        expect(
          report.connections.map((connection) => connection.connectionId),
        ).toEqual(owed);
        expect(tally(w.calls)).toEqual(k === 0 ? {} : { "registry.list": 1 });
      }
    },
  );

  it("an empty scope reads nothing", async () => {
    const w = await world(3, 2);
    w.calls.length = 0;
    const report = await w.sync.cycle({ connections: [] });
    expect(report.connections).toEqual([]);
    expect(w.calls).toEqual([]);
  });

  it("leaves out a connection this database no longer holds", async () => {
    const w = await world(2, 2);
    w.calls.length = 0;
    const report = await w.sync.cycle({ connections: ["gone"] });
    expect(report.connections).toEqual([]);
    expect(w.calls).toEqual([]);
  });
});
it("keeps an acknowledged early publication when apply fails, and completes B", async () => {
  const w = await world(2, 1);
  const initial = await w.sync.cycle();
  const [a, b] = initial.connections.map((c) => c.connectionId);
  expect(a).toBeDefined();
  expect(b).toBeDefined();
  await w.sync.intake.begin("late-a", {
    connector: "c0",
    artifactDigest: "c0",
    wantFull: false,
    observedAt: 2000,
    owner: { address: OWNER, leaseId: null },
  });
  await w.sync.intake.batch("late-a", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "later", version: 2 } }],
  });
  await w.sync.intake.end("late-a", endRequest({ lastBatch: 0, live: ["s0"] }));
  const postBatch = w.deps.registry.postBatch!.bind(w.deps.registry);
  const read = w.deps.registry.read.bind(w.deps.registry);
  let acknowledged = 0;
  w.deps.registry.postBatch = async (request) => {
    const result = await postBatch(request);
    acknowledged++;
    return result;
  };
  const list = w.deps.registry.listOwnerRows.bind(w.deps.registry);
  w.deps.registry.listOwnerRows = async () =>
    (await list()).filter((row) => row.scope !== a);
  w.deps.registry.read = async (scope) => {
    if (scope === a && acknowledged > 0)
      throw new Error("apply read failed after commit");
    return read(scope);
  };
  w.calls.length = 0;
  const report = await w.sync.cycle({ connections: [a!, b!] });
  expect(acknowledged).toBe(1);
  expect(w.calls.filter((call) => call === "registry.batch")).toHaveLength(1);
  const failed = report.connections.find((c) => c.connectionId === a)!;
  expect(failed.error).toContain("apply read failed after commit");
  expect(
    failed.published.filter((result) => result.outcome === "published"),
  ).toHaveLength(1);
  expect(
    report.connections.find((c) => c.connectionId === b)?.error,
  ).toBeNull();
});
