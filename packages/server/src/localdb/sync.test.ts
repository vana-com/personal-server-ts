import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { LocalSyncDeps } from "../../../core/src/localdb/deps.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import type * as deleteModule from "../../../core/src/localdb/delete.js";
import type {
  BeginRequest,
  IntakeDeclarations,
} from "../../../core/src/stream-sync/intake.js";
import { createStreamSyncIntake } from "../../../core/src/stream-sync/intake.js";
import { createLocalSync } from "../../../core/src/localdb/sync.js";
import { openLocalDb } from "../../../core/src/localdb/open.js";
import { connectionQueue } from "../../../core/src/localdb/queue.js";
import { remoteFixture } from "./apply-fixture.test-utils.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

const ports = vi.hoisted(() => ({
  cycle: vi.fn(),
  connection: vi.fn(),
  replace: vi.fn(() => false),
  listing: vi.fn(),
  resolver: vi.fn(),
  startErasures: vi.fn<() => Promise<readonly Promise<void>[]>>(async () => []),
  retryOwed: vi.fn<() => Promise<boolean>>(async () => false),
}));
vi.mock("../../../core/src/localdb/cycle.js", () => ({
  runCycle: ports.cycle,
  syncConnection: ports.connection,
}));
vi.mock("../../../core/src/localdb/replace.js", () => ({
  decideReplace: ports.replace,
}));
vi.mock("../../../core/src/localdb/blobs.js", () => ({
  createBlobStore: () => ({ put: vi.fn(), get: vi.fn() }),
}));
vi.mock("../../../core/src/localdb/delete.js", async (importOriginal) => ({
  ...(await importOriginal<typeof deleteModule>()),
  createConnectionDeleter: () => ({
    requestConnectionDelete: vi.fn(),
    resumeDeletes: vi.fn(async () => []),
    erasureOwed: () => false,
    startDeletes: vi.fn(async () => []),
    startErasures: ports.startErasures,
    retryOwed: ports.retryOwed,
    close: vi.fn(async () => {}),
    resumeErasures: vi.fn(async () => false),
    noteSettled: vi.fn(),
    noteSweepOwed: vi.fn(),
    noteDiscoveryOwed: vi.fn(),
  }),
}));
vi.mock("../../../core/src/localdb/listing.js", () => ({
  createLocalListing: (...args: unknown[]) => {
    ports.listing(...args);
    return { listScopes: vi.fn(), status: vi.fn(), cacheKey: vi.fn() };
  },
}));
vi.mock("../../../core/src/localdb/device-resolve.js", () => ({
  createLocalResolver: (...args: unknown[]) => {
    ports.resolver(...args);
    return { resolve: vi.fn() };
  },
}));

const owner = ("0x" + "11".repeat(20)) as `0x${string}`;
const declaration: IntakeDeclarations = {
  connector: "fixture",
  version: "1",
  streams: [{ name: "items", primaryKey: ["id"], semantics: "mutable_state" }],
};
const beginRequest: BeginRequest = {
  connector: declaration.connector,
  artifactDigest: "fixture-artifact",
  join: true,
  owner: { address: owner, leaseId: null },
};

describe("local sync intake adapter", () => {
  const drivers: SqlDriver[] = [];
  beforeEach(() => {
    vi.clearAllMocks();
    ports.replace.mockReturnValue(false);
  });
  afterEach(async () => {
    vi.useRealTimers();
    for (const db of drivers.splice(0)) await db.close();
  });

  async function setup(
    aliases: Pick<
      Parameters<typeof createLocalSync>[1],
      "aliasScopes" | "aliasTargets"
    > = {},
  ) {
    const db = openBetterSqlite3(":memory:");
    drivers.push(db);
    await openLocalDb(db, { owner, network: "test", deviceId: "fixture" });
    await db.batch([
      {
        sql: "INSERT INTO connections(connection_id, connector, ns, control_state) VALUES ('pdpp.fixture~', ?, '', 'active')",
        params: [declaration.connector],
      },
      {
        sql: "INSERT INTO stream_state(connection_id, stream, primary_key, semantics, incremental, profile_key, profile_version) VALUES ('pdpp.fixture~', 'items', ?, 'mutable_state', 1, ?, '1')",
        params: [JSON.stringify(["id"]), declaration.connector],
      },
    ]);
    let op = 0;
    const keys = {
      namespaceHmac: async () => new Uint8Array(32),
      encrypt: async (_s: string, b: Uint8Array) => b,
      encryptPart: async (_s: string, b: Uint8Array) => b,
      decrypt: async (_s: string, b: Uint8Array) => b,
    };
    const remote = await remoteFixture(keys, declaration.connector);
    let now = 0;
    const deps: LocalSyncDeps = {
      db,
      ownerAddress: owner,
      queue: connectionQueue(),
      stampClock: testStampClock(() => ++now),
      now: () => ++now,
      newOp: () => String(++op),
      logger: { info: vi.fn(), warn: vi.fn() },
      registry: remote.registry,
      blobs: remote.storage,
      keys,
      signer: { signAddData: async () => "0x00" },
    };
    const sync = createLocalSync(deps, {
      resolveArtifact: () => declaration,
      ...aliases,
    });
    return { db, deps, sync };
  }

  const records = (first: number, last: number) =>
    Array.from({ length: last - first + 1 }, (_, i) => ({
      stream: "items",
      data: { id: `r${first + i}` },
    }));

  it("drains started erasures before resume rejects on a retry-state read error", async () => {
    const problem = new Error("synthetic retry state unavailable");
    let release!: () => void;
    const erasure = new Promise<void>((resolve) => {
      release = resolve;
    });
    ports.startErasures.mockResolvedValueOnce([erasure]);
    const retryStateRead = Promise.withResolvers<void>();
    ports.retryOwed.mockImplementationOnce(async () => {
      retryStateRead.resolve();
      throw problem;
    });
    const { db, sync } = await setup();
    let settled = false;
    const resumed = sync.deleter.resumeDeletes().then(
      () => {
        settled = true;
      },
      (error: unknown) => {
        settled = true;
        return error;
      },
    );
    try {
      await Promise.race([retryStateRead.promise, resumed]);
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(ports.startErasures).toHaveBeenCalledTimes(1);
      expect(ports.retryOwed).toHaveBeenCalledTimes(1);
      expect(settled).toBe(false);
      release();
      expect(await resumed).toBe(problem);
    } finally {
      release();
      await resumed;
      drivers.splice(drivers.indexOf(db), 1);
      await sync.close();
    }
  });

  it("forwards the host name enumerator to both resolver and pending listing dependency", async () => {
    const aliasScopes = () => new Set(["fixture.alias"]).keys();
    const aliasTargets = () => [];
    await setup({ aliasScopes, aliasTargets });
    const listingDeps = ports.listing.mock.calls[0][0];
    const resolverParts = ports.resolver.mock.calls[0][1];
    expect(listingDeps.aliasScopes).toBe(aliasScopes);
    expect(resolverParts.aliasScopes).toBe(aliasScopes);
    expect(resolverParts.aliasTargets).toBe(aliasTargets);
    expect([...listingDeps.aliasScopes()]).toEqual(["fixture.alias"]);
    expect([...listingDeps.aliasScopes()]).toEqual(["fixture.alias"]);
  });

  it("uses the same HTTP-facing factory for a local intake without a file writer", async () => {
    const { sync } = await setup();
    expect(createStreamSyncIntake({ intake: sync.intake })).toBe(sync.intake);
  });

  /** The full end answer of a run, with its result and outcome. */
  const answer = (
    result: string,
    outcome: string,
    coveredStreams: string[],
    provenFullStreams: string[] = [],
  ) => ({
    result,
    stuck: false,
    updateRequired: false,
    outcome,
    coveredStreams,
    provenFullStreams,
    unconfirmed: false,
  });

  it("retry-pending-keeps-progress", async () => {
    const { db, sync } = await setup();
    await sync.intake.begin("A", beginRequest);
    // A connector that asks to be retried before it sends records keeps its
    // job token.
    expect(
      await sync.intake.end(
        "A",
        endRequest({
          lastBatch: -1,
          streams: ["items"],
          retry: true,
          checkpoints: { items: "C50" },
        }),
      ),
    ).toEqual(answer("checkpoint_only", "retry_pending", []));
    expect(
      await db.query("SELECT replace FROM run_streams WHERE run_id = 'A'"),
    ).toEqual([{ replace: 0 }]);
    expect(
      await db.query(
        "SELECT complete FROM stream_state WHERE connection_id = 'pdpp.fixture~'",
      ),
    ).toEqual([{ complete: 0 }]);

    const b = await sync.intake.begin("B", beginRequest);
    expect(b.start.state).toEqual({ items: "C50" });
    const receivedByB = records(51, 60);
    await sync.intake.batch("B", { batch: 0, records: receivedByB });
    expect(
      await sync.intake.end(
        "B",
        endRequest({
          lastBatch: 0,
          live: ["items"],
          checkpoints: { items: "C60" },
          provenFullStreams: ["items"],
        }),
      ),
    ).toEqual(answer("queued", "succeeded", ["items"], ["items"]));

    const head = await sync.query.listRecords({
      connectionId: "pdpp.fixture~",
      stream: "items",
      limit: 100,
    });
    expect(head.records.map((r) => r.recordKey).sort()).toEqual(
      receivedByB.map((r) => r.data.id).sort(),
    );
    // B resumed incrementally: producer proof cannot bypass the server's
    // full-read fact, so neither run reaches the replacement predicate.
    expect(ports.replace).not.toHaveBeenCalled();
    expect(
      await db.query(
        "SELECT full_read,replace FROM run_streams WHERE run_id='B'",
      ),
    ).toEqual([{ full_read: 0, replace: 0 }]);
  });

  it("a retry run saves staged upserts, applies no deletes, and preserves the cursor", async () => {
    const { db, sync } = await setup();
    await sync.intake.begin("seed", beginRequest);
    await sync.intake.batch("seed", { batch: 0, records: records(1, 2) });
    await sync.intake.end(
      "seed",
      endRequest({
        lastBatch: 0,
        live: ["items"],
        checkpoints: { items: "C2" },
      }),
    );
    await sync.intake.begin("retry", beginRequest);
    await sync.intake.batch("retry", {
      batch: 0,
      records: [
        ...records(3, 4),
        { stream: "items", op: "delete", data: { id: "r1" } },
      ],
    });
    expect(
      await sync.intake.end(
        "retry",
        endRequest({
          lastBatch: 0,
          live: ["items"],
          deleted: ["items"],
          retry: true,
          checkpoints: { items: "C4" },
        }),
      ),
    ).toEqual({
      ...answer("queued", "retry_pending", []),
      keptStreams: ["items"],
    });
    const head = await sync.query.listRecords({
      connectionId: "pdpp.fixture~",
      stream: "items",
      limit: 100,
    });
    expect(head.records.map((r) => r.recordKey).sort()).toEqual([
      "r1",
      "r2",
      "r3",
      "r4",
    ]);
    expect(await db.query("SELECT checkpoint FROM connections")).toEqual([
      { checkpoint: JSON.stringify({ items: "C2" }) },
    ]);
  });

  it("returns checkpoint_only for an all-empty retry", async () => {
    const { db, sync } = await setup();
    await sync.intake.begin("empty", beginRequest);
    expect(
      await sync.intake.end(
        "empty",
        endRequest({
          lastBatch: -1,
          streams: ["items"],
          retry: true,
          checkpoints: { items: "C0" },
        }),
      ),
    ).toEqual(answer("checkpoint_only", "retry_pending", []));
    expect(
      await db.query(
        "SELECT checkpoint FROM connections WHERE connection_id = 'pdpp.fixture~'",
      ),
    ).toEqual([{ checkpoint: JSON.stringify({ items: "C0" }) }]);
    expect(
      await db.query("SELECT COUNT(*) AS count FROM record_changes"),
    ).toEqual([{ count: 0 }]);
  });

  it("returns no_checkpoint when neither rows nor a checkpoint are merged", async () => {
    const { db, sync } = await setup();
    await sync.intake.begin("empty", beginRequest);
    // The stream answered with a gap: the run covers nothing and keeps nothing.
    expect(
      await sync.intake.end(
        "empty",
        endRequest({
          lastBatch: -1,
          streams: ["items"],
          provenFullStreams: ["items"],
          checkpoints: { items: "C1" },
          observe: { items: { detailGap: "fatal" } },
        }),
      ),
    ).toEqual(answer("no_checkpoint", "partial", []));
    expect(await db.query("SELECT checkpoint FROM connections")).toEqual([
      { checkpoint: null },
    ]);
  });

  it("discards a tombstoned run and clears its checkpoint before a full recollect", async () => {
    const { db, sync } = await setup();
    await sync.intake.begin("deleted", beginRequest);
    await sync.intake.batch("deleted", { batch: 0, records: records(1, 1) });
    await db.batch([
      {
        sql: "UPDATE connections SET checkpoint = ? WHERE connection_id = 'pdpp.fixture~'",
        params: [JSON.stringify({ items: "old" })],
      },
      {
        sql: "UPDATE stream_state SET last_delete_version = 1 WHERE connection_id = 'pdpp.fixture~'",
      },
    ]);
    expect(
      await sync.intake.end(
        "deleted",
        endRequest({
          lastBatch: 0,
          live: ["items"],
          checkpoints: { items: "new" },
        }),
      ),
    ).toEqual(answer("discarded", "succeeded", ["items"]));
    expect(await db.query("SELECT COUNT(*) AS count FROM run_rows")).toEqual([
      { count: 0 },
    ]);
    expect(await db.query("SELECT checkpoint FROM connections")).toEqual([
      { checkpoint: null },
    ]);
    expect(
      await db.query("SELECT needs_full, complete FROM stream_state"),
    ).toEqual([{ needs_full: 1, complete: 0 }]);
    expect(await db.query("SELECT COUNT(*) AS count FROM records")).toEqual([
      { count: 0 },
    ]);
  });

  // Stored rows make a would-be failed run partial and confirmed.
  it.each([
    { deleted: [], outcome: "partial" },
    { deleted: ["items"], outcome: "retry_pending" },
  ])(
    "queues staged upserts with no finished stream ($outcome)",
    async ({ deleted, outcome }) => {
      const { db, sync } = await setup();
      await sync.intake.begin("seed", beginRequest);
      await sync.intake.batch("seed", { batch: 0, records: records(0, 0) });
      await sync.intake.end(
        "seed",
        endRequest({
          lastBatch: 0,
          live: ["items"],
          checkpoints: { items: "C0" },
        }),
      );
      // Exercise the path with a cursor and saved data on an incomplete head.
      await db.batch([
        { sql: "UPDATE stream_state SET complete = 0 WHERE stream = 'items'" },
      ]);

      await sync.intake.begin("unfinished", beginRequest);
      await sync.intake.batch("unfinished", {
        batch: 0,
        records: [
          ...records(1, 1),
          { stream: "items", op: "delete", data: { id: "r0" } },
        ],
      });
      expect(
        await sync.intake.end(
          "unfinished",
          endRequest({
            lastBatch: 0,
            live: ["items"],
            deleted,
            skipped: ["items"],
            checkpoints: { items: "C1" },
          }),
        ),
      ).toEqual({
        ...answer("queued", outcome, []),
        keptStreams: ["items"],
      });
      expect(await db.query("SELECT COUNT(*) AS count FROM run_rows")).toEqual([
        { count: 0 },
      ]);
      const head = await sync.query.listRecords({
        connectionId: "pdpp.fixture~",
        stream: "items",
        limit: 100,
      });
      expect(head.records.map((r) => r.recordKey).sort()).toEqual(["r0", "r1"]);
      expect(await db.query("SELECT checkpoint FROM connections")).toEqual([
        { checkpoint: JSON.stringify({ items: "C0" }) },
      ]);
      expect(
        await db.query(
          "SELECT complete FROM stream_state WHERE stream = 'items'",
        ),
      ).toEqual([{ complete: 0 }]);
    },
  );

  it("routes explicit abort to the same durable cleanup", async () => {
    const { db, sync } = await setup();
    await sync.intake.begin("aborted", beginRequest);
    await sync.intake.batch("aborted", { batch: 0, records: records(1, 1) });
    await sync.intake.abort("aborted", "cancelled");
    expect(await db.query("SELECT state FROM runs")).toEqual([
      { state: "ended" },
    ]);
    expect(await db.query("SELECT COUNT(*) AS count FROM run_rows")).toEqual([
      { count: 0 },
    ]);
  });

  it("a failing retirement sweep does not stop the ordinary sync cycle", async () => {
    const { db, deps, sync } = await setup();
    const query = db.query.bind(db);
    const error = new Error("retirement query failed");
    vi.spyOn(db, "query").mockImplementation((sql, params) => {
      if (sql.includes("SELECT connector FROM legacy_retirements"))
        return Promise.reject(error);
      return query(sql, params);
    });
    const report = { connections: [] };
    ports.cycle.mockResolvedValue(report);
    await expect(sync.cycle()).resolves.toBe(report);
    expect(ports.cycle).toHaveBeenCalledTimes(1);
    expect(deps.logger.warn).toHaveBeenCalledWith(
      { error },
      "stream sync: the legacy retirement sweep failed",
    );
  });

  it("shares the cycle ports for trigger and single-file sync without a new timer", async () => {
    vi.useFakeTimers();
    const { deps, sync } = await setup();
    const connection = {
      connectionId: "c",
      applied: [],
      published: [],
      error: null,
    };
    const report = { connections: [connection] };
    ports.cycle.mockResolvedValue(report);
    ports.connection.mockResolvedValue(connection);
    expect(await sync.cycle()).toBe(report);
    expect(ports.cycle).toHaveBeenCalledTimes(1);
    expect(ports.cycle).toHaveBeenCalledWith(
      deps,
      undefined,
      undefined,
      expect.any(Function),
    );
    expect(await sync.syncConnection("c")).toBe(connection);
    expect(ports.connection).toHaveBeenCalledTimes(1);
    expect(ports.connection).toHaveBeenCalledWith(deps, "c");
    expect(vi.getTimerCount()).toBe(0);
  });
});
