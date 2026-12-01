import { testStampClock } from "../test-utils/stamp-clock.js";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  controlScope,
  logScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createMemoryStreamSyncBlobs,
  createMemoryStreamSyncRegistry,
} from "../stream-sync/index.js";
import type { SqlDriver, SqlStatement, SqlValue } from "./driver.js";
import { openLocalDb } from "./open.js";
import { connectionQueue } from "./queue.js";
import { createLocalSync } from "./sync.js";

const owner = `0x${"11".repeat(20)}` as const;

function driver(path: string): SqlDriver {
  const db = new Database(path);
  const execute = (sql: string, params: readonly SqlValue[] = []) => {
    const stmt = db.prepare(sql);
    return stmt.reader ? stmt.all(...params) : stmt.run(...params);
  };
  return {
    info: {
      sqliteVersion: db.prepare("select sqlite_version() as v").get()
        .v as string,
      host: "node",
      persistent: true,
    },
    async query(sql, params) {
      return execute(sql, params) as never;
    },
    async batch(statements: readonly SqlStatement[]) {
      const changes = db.transaction(() =>
        statements.map(({ sql, params }) => {
          const result = execute(sql, params);
          return Array.isArray(result) ? 0 : result.changes;
        }),
      )();
      return { changes };
    },
    async close() {
      db.close();
    },
  };
}

const observed = (liveRecord: boolean) => ({
  liveRecord,
  explicitDelete: false,
  retryableSkip: false,
  otherSkip: false,
  preflightExclusion: false,
  detailGap: "none" as const,
  invalidDetailCoverage: false,
  failedInDone: false,
});

describe("connection checkpoint read", () => {
  const roots: string[] = [];
  afterEach(() => {
    for (const root of roots.splice(0)) {
      rmSync(root, { recursive: true, force: true });
    }
  });

  async function open(
    version = "1",
    shared: {
      registry?: ReturnType<typeof createMemoryStreamSyncRegistry>;
      blobs?: ReturnType<typeof createMemoryStreamSyncBlobs>;
      file?: string;
    } = {},
  ) {
    let file = shared.file;
    if (!file) {
      // The runner has no `~/.tmp` of its own: make it before the first run.
      mkdirSync(join(homedir(), ".tmp"), { recursive: true });
      const root = mkdtempSync(
        join(homedir(), ".tmp", "connection-checkpoint-"),
      );
      roots.push(root);
      file = join(root, "data.db");
    }
    const db = await openLocalDb(driver(file), {
      owner,
      network: "test",
      deviceId: "device",
    });
    let op = 0;
    const resolveArtifact = vi.fn(() => ({
      connector: "fixture",
      version,
      streams: [
        {
          name: "items",
          semantics: "mutable_state" as const,
          primaryKey: ["id"],
          coverageStrategy: "checkpoint_window" as const,
        },
        {
          name: "notes",
          semantics: "mutable_state" as const,
          primaryKey: ["id"],
          coverageStrategy: "checkpoint_window" as const,
        },
      ],
    }));
    const sync = createLocalSync(
      {
        db,
        queue: connectionQueue(),
        ownerAddress: owner,
        registry: shared.registry ?? createMemoryStreamSyncRegistry(),
        blobs: shared.blobs ?? createMemoryStreamSyncBlobs(),
        keys: {
          namespaceHmac: async () => new Uint8Array(32),
          encrypt: async (_s, b) => b,
          encryptPart: async (_s, b) => b,
          decrypt: async (_s, b) => b,
        },
        signer: { signAddData: async () => "0x00" },
        logger: { info: vi.fn(), warn: vi.fn() },
        stampClock: testStampClock(() => 1000),
        now: () => 1000,
        newOp: () => `op-${++op}`,
      },
      { resolveArtifact },
    );
    return { db, file, sync, resolveArtifact };
  }

  const request = {
    connector: "fixture",
    artifactDigest: "fixture",
    owner: { address: owner, leaseId: null },
    connect: true as const,
  };

  it("hydrates after restart when a checkpoint lookup found no connection", async () => {
    const registry = createMemoryStreamSyncRegistry();
    const first = await open("1", { registry });
    try {
      expect(await first.sync.intake.checkpoint?.("fixture")).toBeNull();
    } finally {
      await first.sync.close();
    }

    const reopened = await open("1", { registry, file: first.file });
    try {
      expect((await reopened.sync.listing.status()).accountHydrated).toBe(
        false,
      );
      vi.spyOn(registry, "read").mockRejectedValueOnce(
        new Error("Control read unavailable"),
      );
      await reopened.sync.cycle();
      expect((await reopened.sync.listing.status()).accountHydrated).toBe(
        false,
      );

      await reopened.sync.cycle();
      expect((await reopened.sync.listing.status()).accountHydrated).toBe(true);
    } finally {
      await reopened.sync.close();
    }
  });

  it.each(["cycle", "apply"] as const)(
    "%s waits for a connection published after its absent control read",
    async (method) => {
      const registry = createMemoryStreamSyncRegistry();
      const blobs = createMemoryStreamSyncBlobs();
      const control = controlScope(request.connector, "");
      const log = logScope(request.connector, "");
      const writer = await open("1", { registry, blobs });
      await writer.sync.intake.begin("concurrent", request);
      await writer.sync.intake.batch("concurrent", {
        batch: 0,
        records: [
          { stream: "items", data: { id: "from-writer" } },
          { stream: "notes", data: { id: "published-note" } },
        ],
      });

      const observedAbsence = Promise.withResolvers<void>();
      let race = false;
      const reader = await open("1", { registry, blobs });
      const read = registry.read.bind(registry);
      vi.spyOn(registry, "read").mockImplementation(async (scope, signal) => {
        if (race && scope === log) {
          await observedAbsence.promise;
          race = false;
          await writer.sync.intake.end("concurrent", {
            finish: "completed",
            streams: { items: observed(true), notes: observed(true) },
            checkpoints: { items: { cursor: "a" }, notes: { cursor: "b" } },
            lastBatch: 0,
          });
          await writer.sync.publish();
        }
        const row = await read(scope, signal);
        if (race && scope === control) {
          expect(row).toEqual({ found: false });
          observedAbsence.resolve();
        }
        return row;
      });
      try {
        expect(
          await reader.sync.intake.checkpoint?.(request.connector),
        ).toBeNull();
        race = true;
        await reader.sync[method]();
        expect(await registry.read(log)).toMatchObject({ found: true });
        expect((await reader.sync.listing.status()).accountHydrated).toBe(
          false,
        );

        await reader.sync[method]();
        expect(await reader.sync.listing.status()).toMatchObject({
          accountHydrated: true,
          connections: [{ streams: { items: { records: 1 } } }],
        });
      } finally {
        await reader.sync.close();
        await writer.sync.close();
      }
    },
  );

  it("sees a connection another device deleted, through the registry, instead of its own stale checkpoint", async () => {
    const registry = createMemoryStreamSyncRegistry();
    const blobs = createMemoryStreamSyncBlobs();
    const here = await open("1", { registry, blobs });
    const elsewhere = await open("1", { registry, blobs });
    try {
      await here.sync.intake.begin("run-1", request);
      await here.sync.intake.batch("run-1", {
        batch: 0,
        records: [
          { stream: "items", data: { id: "one" } },
          { stream: "notes", data: { id: "n1" } },
        ],
      });
      await here.sync.intake.end("run-1", {
        finish: "completed",
        streams: { items: observed(true), notes: observed(true) },
        checkpoints: { items: { cursor: "a" }, notes: { cursor: "b" } },
        lastBatch: 0,
      });
      await here.sync.publish();
      expect(await here.sync.intake.checkpoint?.("fixture")).not.toBeNull();
      // The other device joins the connection and deletes it.
      await elsewhere.sync.cycle();
      await elsewhere.sync.deleter.requestConnectionDelete("fixture");
      await elsewhere.sync.cycle();
      // The local row still holds yesterday's checkpoint until the registry is read.
      expect(await here.db.query("SELECT checkpoint FROM connections")).toEqual(
        [{ checkpoint: expect.any(String) }],
      );
      expect(await here.sync.intake.checkpoint?.("fixture")).toBeNull();
    } finally {
      await here.sync.close();
      await elsewhere.sync.close();
    }
  });

  it("is null before any run, and for a connector with no connection", async () => {
    const { sync } = await open();
    try {
      expect(await sync.intake.checkpoint?.("fixture")).toBeNull();
      expect(await sync.intake.checkpoint?.("nothing-here")).toBeNull();
    } finally {
      await sync.close();
    }
  });

  it("returns each stream's saved cursor with the connector version that wrote it, without resolving an artifact", async () => {
    const { sync, resolveArtifact } = await open("1.2.0");
    try {
      await sync.intake.begin("run-1", request);
      await sync.intake.batch("run-1", {
        batch: 0,
        records: [
          { stream: "items", data: { id: "one" } },
          { stream: "notes", data: { id: "n1" } },
        ],
      });
      const ended = await sync.intake.end("run-1", {
        finish: "completed",
        streams: { items: observed(true), notes: observed(true) },
        checkpoints: {
          items: { synced_through: "2026-11-20", fingerprints: { one: "h1" } },
          notes: { seen: 1 },
        },
        lastBatch: 0,
      });
      expect(ended.outcome).toBe("succeeded");
      // The cursor travels with the publication; the checkpoint takes it then.
      await sync.publish();
      resolveArtifact.mockClear();

      const checkpoint = await sync.intake.checkpoint?.("fixture");
      expect(checkpoint).toEqual({
        connectionId: expect.any(String),
        streams: {
          items: {
            state: {
              synced_through: "2026-11-20",
              fingerprints: { one: "h1" },
            },
            cursorVersion: "1.2.0",
          },
          notes: { state: { seen: 1 }, cursorVersion: "1.2.0" },
        },
      });
      expect(resolveArtifact).not.toHaveBeenCalled();
      // A read: the next begin still works as before (it replays the same START state).
      const again = await sync.intake.begin("run-2", {
        ...request,
        connect: false,
      });
      expect(again.start.state).toEqual({
        items: { synced_through: "2026-11-20", fingerprints: { one: "h1" } },
        notes: { seen: 1 },
      });
    } finally {
      await sync.close();
    }
  });

  it("has no cursors while any stream must be read in full next (begin reads the whole connection then), and none once the checkpoint is cleared", async () => {
    const { db, sync } = await open();
    try {
      await sync.intake.begin("run-1", request);
      await sync.intake.batch("run-1", {
        batch: 0,
        records: [
          { stream: "items", data: { id: "one" } },
          { stream: "notes", data: { id: "n1" } },
        ],
      });
      await sync.intake.end("run-1", {
        finish: "completed",
        streams: { items: observed(true), notes: observed(true) },
        checkpoints: { items: { cursor: "a" }, notes: { cursor: "b" } },
        lastBatch: 0,
      });
      await sync.publish();
      const before = await sync.intake.checkpoint?.("fixture");
      expect(Object.keys(before?.streams ?? {}).sort()).toEqual([
        "items",
        "notes",
      ]);
      await db.batch([
        {
          sql: "UPDATE stream_state SET needs_full = 1 WHERE stream = 'items'",
          params: [],
        },
      ]);
      expect(await sync.intake.checkpoint?.("fixture")).toBeNull();
      await db.batch([
        { sql: "UPDATE stream_state SET needs_full = 0", params: [] },
      ]);
      expect(
        Object.keys(
          (await sync.intake.checkpoint?.("fixture"))?.streams ?? {},
        ).sort(),
      ).toEqual(["items", "notes"]);
      await db.batch([
        { sql: "UPDATE connections SET checkpoint = NULL", params: [] },
      ]);
      expect(await sync.intake.checkpoint?.("fixture")).toBeNull();
    } finally {
      await sync.close();
    }
  });

  /**
   * The end a host sends for a run that selected the streams it writes (the
   * raw dialect `selectedStreams` requires): one stream, its records in the
   * batch, its cursor, nothing else claimed.
   */
  const selectedEnd = (stream: string, cursor: Record<string, unknown>) => ({
    wireDialect: "connector-end-evidence/1" as const,
    lastBatch: 0,
    selectedStreams: [stream],
    covered: [stream],
    done: { status: "succeeded" as const },
    errors: [],
    checkpoints: { [stream]: cursor },
    preflightExcludedStreams: [],
    detailCoverage: {},
    invalidDetailCoverageStreams: [],
    wholeStreamEvidence: [],
  });

  it("saves and reads the cursor of a stream a run selected and wrote, whatever the connector declares besides; later keys' runs add theirs", async () => {
    const { db, sync } = await open("1.2.0");
    try {
      // The host writes one key per run, selecting its stream: the connector
      // also declares `notes`, which this grant does not cover.
      await sync.intake.begin("run-items", {
        ...request,
        selectedStreams: ["items"],
      });
      await sync.intake.batch("run-items", {
        batch: 0,
        records: [{ stream: "items", data: { id: "one" } }],
      });
      const ended = await sync.intake.end(
        "run-items",
        selectedEnd("items", { cursor: "a" }),
      );
      expect(ended.outcome).toBe("succeeded");
      await sync.publish();
      expect((await sync.intake.checkpoint?.("fixture"))?.streams).toEqual({
        items: { state: { cursor: "a" }, cursorVersion: "1.2.0" },
      });
      // The unselected stream has no state of its own.
      expect(
        await db.query("SELECT stream FROM stream_state ORDER BY stream"),
      ).toEqual([{ stream: "items" }]);
      // A later key's run, on the same connection, adds its stream's cursor.
      await sync.intake.begin("run-notes", {
        ...request,
        selectedStreams: ["notes"],
      });
      await sync.intake.batch("run-notes", {
        batch: 0,
        records: [{ stream: "notes", data: { id: "n1" } }],
      });
      await sync.intake.end("run-notes", selectedEnd("notes", { cursor: "b" }));
      await sync.publish();
      expect((await sync.intake.checkpoint?.("fixture"))?.streams).toEqual({
        items: { state: { cursor: "a" }, cursorVersion: "1.2.0" },
        notes: { state: { cursor: "b" }, cursorVersion: "1.2.0" },
      });
      // A resumed run of the first key advances its cursor and keeps the other.
      await sync.intake.begin("run-items-2", {
        ...request,
        selectedStreams: ["items"],
        streams: [{ name: "items", resumed: true }],
      });
      await sync.intake.batch("run-items-2", {
        batch: 0,
        records: [{ stream: "items", data: { id: "two" } }],
      });
      await sync.intake.end(
        "run-items-2",
        selectedEnd("items", { cursor: "c" }),
      );
      await sync.publish();
      expect((await sync.intake.checkpoint?.("fixture"))?.streams).toEqual({
        items: { state: { cursor: "c" }, cursorVersion: "1.2.0" },
        notes: { state: { cursor: "b" }, cursorVersion: "1.2.0" },
      });
      expect(
        (
          await db.query<{ record_key: string }>(
            "SELECT record_key FROM records WHERE stream='items' ORDER BY record_key",
          )
        ).map((r) => r.record_key),
      ).toEqual(["one", "two"]);
    } finally {
      await sync.close();
    }
  });

  it("reads the cursor a selecting run saved although an earlier run that selected nothing left the unwritten stream an empty, incomplete head", async () => {
    const { db, sync } = await open("1.2.0");
    try {
      // The earlier host wrote one stream without selecting it: the run also
      // covered `notes` with nothing, publishing an empty incomplete head for
      // it, and saved no cursor (the run was not complete as a whole).
      await sync.intake.begin("run-legacy", request);
      await sync.intake.batch("run-legacy", {
        batch: 0,
        records: [{ stream: "items", data: { id: "one" } }],
      });
      await sync.intake.end("run-legacy", {
        finish: "completed",
        streams: { items: observed(true) },
        checkpoints: { items: { cursor: "a" } },
        lastBatch: 0,
      });
      await sync.publish();
      expect(await sync.intake.checkpoint?.("fixture")).toBeNull();
      expect(
        await db.query(
          "SELECT stream, complete FROM stream_state ORDER BY stream",
        ),
      ).toEqual([
        { stream: "items", complete: 1 },
        { stream: "notes", complete: 0 },
      ]);
      // A run that selects the stream it writes saves its cursor, and the
      // read hands it out: the never-written stream has none to withhold.
      await sync.intake.begin("run-items", {
        ...request,
        selectedStreams: ["items"],
      });
      await sync.intake.batch("run-items", {
        batch: 0,
        records: [{ stream: "items", data: { id: "two" } }],
      });
      await sync.intake.end("run-items", selectedEnd("items", { cursor: "c" }));
      await sync.publish();
      expect((await sync.intake.checkpoint?.("fixture"))?.streams).toEqual({
        items: { state: { cursor: "c" }, cursorVersion: "1.2.0" },
      });
    } finally {
      await sync.close();
    }
  });

  it("after a selecting run, a plain begin resumes the written stream from its cursor and reads the unwritten one whole", async () => {
    const { db, sync } = await open("1.2.0");
    try {
      await sync.intake.begin("run-items", {
        ...request,
        selectedStreams: ["items"],
      });
      await sync.intake.batch("run-items", {
        batch: 0,
        records: [{ stream: "items", data: { id: "one" } }],
      });
      await sync.intake.end("run-items", selectedEnd("items", { cursor: "a" }));
      await sync.publish();
      // A device's ordinary run: the connection has a checkpoint, so the run
      // is incremental, but only `items` has a cursor and a complete head.
      const begun = await sync.intake.begin("run-device", {
        ...request,
        connect: false,
      });
      expect(begun.start).toEqual({
        collection_mode: "incremental",
        state: { items: { cursor: "a" } },
      });
      expect(begun.streams.map((stream) => [stream.name, stream.mode])).toEqual(
        [
          ["items", "incremental"],
          ["notes", "full_refresh"],
        ],
      );
      expect(
        await db.query(
          "SELECT stream, full_read FROM run_streams WHERE run_id='run-device' ORDER BY stream",
        ),
      ).toEqual([
        { stream: "items", full_read: 0 },
        { stream: "notes", full_read: 1 },
      ]);
      // The whole read completes the stream; the connection then resumes both.
      await sync.intake.batch("run-device", {
        batch: 0,
        records: [
          { stream: "items", data: { id: "two" } },
          { stream: "notes", data: { id: "n1" } },
        ],
      });
      await sync.intake.end("run-device", {
        finish: "completed",
        streams: { items: observed(true), notes: observed(true) },
        checkpoints: { items: { cursor: "c" }, notes: { cursor: "b" } },
        lastBatch: 0,
      });
      await sync.publish();
      expect(
        await db.query(
          "SELECT stream, complete FROM stream_state ORDER BY stream",
        ),
      ).toEqual([
        { stream: "items", complete: 1 },
        { stream: "notes", complete: 1 },
      ]);
      expect((await sync.intake.checkpoint?.("fixture"))?.streams).toEqual({
        items: { state: { cursor: "c" }, cursorVersion: "1.2.0" },
        notes: { state: { cursor: "b" }, cursorVersion: "1.2.0" },
      });
      const next = await sync.intake.begin("run-device-2", {
        ...request,
        connect: false,
      });
      expect(next.streams.map((stream) => stream.mode)).toEqual([
        "incremental",
        "incremental",
      ]);
    } finally {
      await sync.close();
    }
  });

  it("withholds a stored cursor whose stream has no head here, as begin reads such a stream whole", async () => {
    const { db, sync } = await open("1.2.0");
    try {
      await sync.intake.begin("run-items", {
        ...request,
        selectedStreams: ["items"],
      });
      await sync.intake.batch("run-items", {
        batch: 0,
        records: [{ stream: "items", data: { id: "one" } }],
      });
      await sync.intake.end("run-items", selectedEnd("items", { cursor: "a" }));
      await sync.publish();
      // A cursor for a stream no run here ever declared or published.
      await db.batch([
        {
          sql: "UPDATE connections SET checkpoint = ?",
          params: [
            JSON.stringify({ items: { cursor: "a" }, notes: { cursor: "x" } }),
          ],
        },
      ]);
      expect((await sync.intake.checkpoint?.("fixture"))?.streams).toEqual({
        items: { state: { cursor: "a" }, cursorVersion: "1.2.0" },
      });
      const begun = await sync.intake.begin("run-device", {
        ...request,
        connect: false,
      });
      expect(begun.start.state).toEqual({ items: { cursor: "a" } });
      expect(begun.streams.map((stream) => [stream.name, stream.mode])).toEqual(
        [
          ["items", "incremental"],
          ["notes", "full_refresh"],
        ],
      );
    } finally {
      await sync.close();
    }
  });
});
