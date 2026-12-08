import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  connectionQueue,
  openLocalDb,
  type SqlDriver,
} from "@opendatalabs/personal-server-ts-core/localdb";
import { createRunEndStore } from "../../../core/src/localdb/run-end.js";
import type { LocalSyncDeps } from "../../../core/src/localdb/deps.js";
import { checkRunFence } from "../../../core/src/localdb/fence.js";
import { decideReplace } from "../../../core/src/localdb/replace.js";
import type { EndRequest } from "../../../core/src/stream-sync/intake.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

vi.mock("../../../core/src/localdb/fence.js", () => ({
  checkRunFence: vi.fn(),
}));
vi.mock("../../../core/src/localdb/replace.js", () => ({
  decideReplace: vi.fn(),
}));

const dirs: string[] = [];
const databases: SqlDriver[] = [];
beforeEach(() => {
  vi.mocked(checkRunFence).mockReset().mockResolvedValue([]);
  vi.mocked(decideReplace).mockReset().mockReturnValue(false);
});
afterEach(async () => {
  vi.restoreAllMocks();
  for (const db of databases.splice(0)) await db.close();
  for (const dir of dirs.splice(0))
    rmSync(dir, { recursive: true, force: true });
});

async function fresh(complete = 1) {
  const dir = mkdtempSync(join(process.cwd(), ".run-end-test-"));
  dirs.push(dir);
  const driver = openBetterSqlite3(join(dir, "db.sqlite"));
  databases.push(driver);
  const db = await openLocalDb(driver, {
    owner: "0xAbC",
    network: "moksha",
    deviceId: "run-end-test",
  });
  await db.batch([
    {
      sql: "INSERT INTO connections (connection_id, connector, ns, generation, control_state) VALUES ('c1', 'example', '', 1, 'active')",
    },
    {
      sql: `INSERT INTO stream_state
          (connection_id, stream, primary_key, semantics, incremental,
           profile_key, profile_version, complete, head_version, head_generation)
          VALUES ('c1', 's', '["id"]', 'mutable_state', 1, 'example', '1.0.0', ?, ?, 1)`,
      params: [complete, complete],
    },
  ]);
  let serial = 0;
  const deps: LocalSyncDeps = {
    db,
    queue: connectionQueue(),
    ownerAddress: "0xabc",
    registry: {} as LocalSyncDeps["registry"],
    blobs: {} as LocalSyncDeps["blobs"],
    keys: {} as LocalSyncDeps["keys"],
    signer: {} as LocalSyncDeps["signer"],
    logger: { info() {}, warn() {} },
    stampClock: testStampClock(() => 100),
    now: () => 100,
    newOp: () => `operation-${++serial}`,
  };
  return { db, store: createRunEndStore(deps) };
}

// The intake sibling is interface-only here. Seed its durable outputs instead.
async function begin(
  db: SqlDriver,
  runId: string,
  start: number,
  end: number,
  o = 10,
) {
  await db.batch([
    {
      sql: `INSERT INTO runs
          (run_id, connection_id, o, generation, artifact_version, collection_mode, state, last_batch, delete_connector, delete_epoch)
          VALUES (?, 'c1', ?, 1, '1.0.0', 'incremental', 'collecting', 0, 'example', 0)`,
      params: [runId, o],
    },
    {
      sql: `INSERT INTO run_streams
          (run_id, stream, delete_snapshot, primary_key, profile_key, profile_version, full_read)
          VALUES (?, 's', 0, '["id"]', 'example', '1.0.0', 1)`,
      params: [runId],
    },
    ...Array.from({ length: Math.max(0, end - start + 1) }, (_, index) => {
      const n = start + index;
      return {
        sql: "INSERT INTO run_rows (run_id, stream, pk_hash, record_key, body, body_sha256) VALUES (?, 's', ?, ?, ?, ?)",
        params: [runId, `hash-${n}`, `r${n}`, "{}", `digest-${n}`],
      };
    }),
  ]);
}

/** The end of a run whose one stream `s` sent records, or stayed silent. */
const request = (
  sent: "live" | "silent" | "skipped" | "gap",
  checkpoint = false,
): EndRequest =>
  endRequest({
    lastBatch: 0,
    streams: ["s"],
    ...(sent === "live" ? { live: ["s"] } : {}),
    ...(sent === "skipped" ? { skipped: ["s"] } : {}),
    ...(sent === "gap" ? { observe: { s: { detailGap: "fatal" } } } : {}),
    ...(checkpoint ? { checkpoints: { s: "cursor" } } : {}),
  });
const keys = async (db: SqlDriver) =>
  (
    await db.query<{ record_key: string }>(
      "SELECT record_key FROM records WHERE connection_id = 'c1' AND stream = 's' ORDER BY length(record_key), record_key",
    )
  ).map((row) => row.record_key);
const checkpoint = async (db: SqlDriver) =>
  (
    await db.query<{ checkpoint: string | null }>(
      "SELECT checkpoint FROM connections WHERE connection_id = 'c1'",
    )
  )[0]!.checkpoint;

describe("run end", () => {
  it("EndResult table", async () => {
    const cases = [
      { name: "failed", sent: "skipped", rows: 0, expected: "aborted" },
      { name: "cancelled", sent: "live", rows: 1, expected: "aborted" },
      { name: "abort", sent: "live", rows: 1, expected: "aborted" },
      { name: "fenced", sent: "live", rows: 1, expected: "discarded" },
      { name: "merged", sent: "live", rows: 1, expected: "queued" },
      {
        name: "checkpoint",
        sent: "silent",
        rows: 0,
        expected: "checkpoint_only",
      },
      { name: "empty", sent: "gap", rows: 0, expected: "no_checkpoint" },
    ] as const;
    for (const row of cases) {
      const { db, store } = await fresh();
      await begin(db, row.name, 1, row.rows);
      vi.mocked(checkRunFence).mockResolvedValue(
        row.name === "fenced"
          ? [{ stream: "s", trip: "stream_deleted_after_start" }]
          : [],
      );
      if (row.name === "fenced") {
        await db.batch([
          {
            sql: "UPDATE connections SET checkpoint = 'old-cursor' WHERE connection_id = 'c1'",
          },
        ]);
      }
      if (row.name === "abort" || row.name === "cancelled") {
        // abort has a void API, but shares the failed cleanup path.
        const reason = row.name === "abort" ? "failed" : "cancelled";
        await expect(store.abort(row.name, reason)).resolves.toBeUndefined();
        expect(
          await db.query("SELECT decision, reason FROM run_streams"),
          row.name,
        ).toEqual([{ decision: "discarded", reason }]);
      } else {
        expect(
          await store.end(
            row.name,
            request(row.sent, row.name === "checkpoint"),
          ),
          row.name,
        ).toMatchObject({ result: row.expected, updateRequired: false });
      }
      expect(await db.query("SELECT state FROM runs"), row.name).toEqual([
        { state: "ended" },
      ]);
      expect(
        await db.query("SELECT COUNT(*) AS n FROM run_rows"),
        row.name,
      ).toEqual([{ n: 0 }]);
      expect(await keys(db), row.name).toEqual(
        row.name === "merged" ? ["r1"] : [],
      );
      if (row.name === "fenced") {
        expect(await checkpoint(db)).toBeNull();
        expect(
          await db.query("SELECT needs_full, complete FROM stream_state"),
        ).toEqual([{ needs_full: 1, complete: 0 }]);
      }
      if (row.name === "checkpoint") {
        expect(JSON.parse((await checkpoint(db))!)).toEqual({ s: "cursor" });
      }
    }
  });

  it("answers the outcome and streams it decided from the observations", async () => {
    const { db, store } = await fresh();
    await begin(db, "run", 1, 1);
    expect(await store.end("run", request("live", true))).toEqual({
      result: "queued",
      updateRequired: false,
      outcome: "succeeded",
      coveredStreams: ["s"],
      provenFullStreams: [],
      unconfirmed: false,
    });
  });

  it("keeps staged upserts even when the run confirms no stream", async () => {
    const { db, store } = await fresh();
    await begin(db, "run", 1, 1);
    // Rows were stored, so the reply is a partial run, not a failed one.
    expect(await store.end("run", request("skipped", true))).toEqual({
      result: "queued",
      updateRequired: false,
      outcome: "partial",
      coveredStreams: [],
      keptStreams: ["s"],
      provenFullStreams: [],
      unconfirmed: false,
    });
    expect(await keys(db)).toEqual(["r1"]);
    expect(await checkpoint(db)).toBeNull();
  });

  it("keeps only upserts from an uncovered stream", async () => {
    const { db, store } = await fresh();
    await db.batch([
      {
        sql: `INSERT INTO stream_state
          (connection_id, stream, primary_key, semantics, incremental,
           profile_key, profile_version, complete, head_version, head_generation)
          VALUES ('c1', 't', '["id"]', 'mutable_state', 1, 'example', '1.0.0', 1, 1, 1)`,
      },
      {
        sql: `INSERT INTO records (connection_id, stream, pk_hash, record_key, body, body_sha256, stamp_o, stamp_r, first_o)
          VALUES ('c1', 't', 'hash-old', 'old', '{}', 'digest-old', 1, 'seed', 1)`,
      },
    ]);
    await begin(db, "run", 1, 1);
    await db.batch([
      {
        sql: `INSERT INTO run_streams
          (run_id, stream, delete_snapshot, primary_key, profile_key, profile_version, full_read)
          VALUES ('run', 't', 0, '["id"]', 'example', '1.0.0', 1)`,
      },
      {
        sql: "INSERT INTO run_rows (run_id, stream, pk_hash, record_key, body, body_sha256) VALUES ('run', 't', 'hash-new', 'new', '{}', 'digest-new')",
      },
      {
        sql: "INSERT INTO run_rows (run_id, stream, pk_hash, record_key, body, body_sha256, op) VALUES ('run', 't', 'hash-old', 'old', '{}', 'digest-old', 'delete')",
      },
    ]);
    expect(
      await store.end(
        "run",
        endRequest({
          lastBatch: 0,
          live: ["s", "t"],
          deleted: ["t"],
          skipped: ["t"],
          checkpoints: { s: "S1", t: "T1" },
        }),
      ),
    ).toMatchObject({
      result: "queued",
      outcome: "partial",
      coveredStreams: ["s"],
    });
    expect(
      await db.query(
        "SELECT stream, record_key FROM records WHERE connection_id = 'c1' ORDER BY stream, record_key",
      ),
    ).toEqual([
      { stream: "s", record_key: "r1" },
      { stream: "t", record_key: "new" },
      { stream: "t", record_key: "old" },
    ]);
  });

  it("keeps only upserts from a stream DONE named failed", async () => {
    const { db, store } = await fresh();
    await db.batch([
      {
        sql: `INSERT INTO stream_state
          (connection_id, stream, primary_key, semantics, incremental,
           profile_key, profile_version, complete, head_version, head_generation)
          VALUES ('c1', 't', '["id"]', 'mutable_state', 1, 'example', '1.0.0', 1, 1, 1)`,
      },
      {
        sql: `INSERT INTO records (connection_id, stream, pk_hash, record_key, body, body_sha256, stamp_o, stamp_r, first_o)
          VALUES ('c1', 't', 'hash-old', 'old', '{}', 'digest-old', 1, 'seed', 1)`,
      },
    ]);
    await begin(db, "run", 1, 0);
    await db.batch([
      {
        sql: `INSERT INTO run_streams
          (run_id, stream, delete_snapshot, primary_key, profile_key, profile_version, full_read)
          VALUES ('run', 't', 0, '["id"]', 'example', '1.0.0', 1)`,
      },
      {
        sql: "INSERT INTO run_rows (run_id, stream, pk_hash, record_key, body, body_sha256) VALUES ('run', 't', 'hash-new', 'new', '{}', 'digest-new')",
      },
      {
        sql: "INSERT INTO run_rows (run_id, stream, pk_hash, record_key, body, body_sha256, op) VALUES ('run', 't', 'hash-old', 'old', '{}', 'digest-old', 'delete')",
      },
    ]);
    expect(
      await store.end(
        "run",
        endRequest({
          lastBatch: 0,
          streams: ["s"],
          live: ["t"],
          deleted: ["t"],
          finish: "failed_done_upsert_only",
          observe: { t: { failedInDone: true } },
          checkpoints: { t: "T1" },
        }),
      ),
    ).toMatchObject({
      result: "queued",
      outcome: "partial",
      coveredStreams: [],
    });
    expect(
      await db.query(
        "SELECT stream, record_key FROM records WHERE connection_id = 'c1' ORDER BY stream, record_key",
      ),
    ).toEqual([
      { stream: "t", record_key: "new" },
      { stream: "t", record_key: "old" },
    ]);
    expect(await checkpoint(db)).toBeNull();
  });

  it("refuses an end body in the old outcome shape", async () => {
    const { db, store } = await fresh();
    await begin(db, "run", 1, 1);
    await expect(
      store.end("run", {
        outcome: "succeeded",
        coveredStreams: ["s"],
        lastBatch: 0,
      }),
    ).rejects.toMatchObject({ code: "invalid_request" });
    expect(await db.query("SELECT state FROM runs")).toEqual([
      { state: "collecting" },
    ]);
  });

  it("replays the first answer to a repeated end", async () => {
    const { db, store } = await fresh();
    await begin(db, "run", 1, 1);
    const first = await store.end("run", request("live", true));
    expect(await store.end("run", request("skipped"))).toEqual(first);
  });

  it("a saved candidate keeps the cursor of a stream it held back", async () => {
    const { db, store } = await fresh(0);
    await db.batch([
      {
        sql: `UPDATE connections SET checkpoint = '{"s":"C0","other":"O0"}' WHERE connection_id = 'c1'`,
      },
    ]);
    await begin(db, "run", 1, 2);
    // A retry run that sent records holds that stream's cursor.
    expect(
      await store.end(
        "run",
        endRequest({
          lastBatch: 0,
          live: ["s"],
          retry: true,
          checkpoints: { s: "C2" },
        }),
      ),
    ).toMatchObject({ outcome: "retry_pending", coveredStreams: [] });
    expect(await keys(db)).toEqual(["r1", "r2"]);
    expect(JSON.parse((await checkpoint(db))!)).toEqual({
      s: "C0",
      other: "O0",
    });
  });

  it("retry-pending-keeps-progress", async () => {
    const { db, store } = await fresh(0);
    // A connector asks to be retried before it sends records: its job token
    // is kept, and nothing is merged or replaced.
    await begin(db, "run-A", 1, 0);
    const batches = vi.spyOn(db, "batch");
    vi.mocked(decideReplace).mockReturnValue(true);
    expect(
      await store.end(
        "run-A",
        endRequest({
          lastBatch: 0,
          streams: ["s"],
          retry: true,
          provenFullStreams: ["s"],
          checkpoints: { s: "C50" },
        }),
      ),
    ).toMatchObject({ result: "checkpoint_only", updateRequired: false });
    const endBatch = batches.mock.calls.at(-1)![0];
    expect(
      endBatch.some((statement) =>
        statement.sql.includes("UPDATE connections SET checkpoint"),
      ),
    ).toBe(true);
    expect(await db.query("SELECT complete FROM stream_state")).toEqual([
      { complete: 0 },
    ]);
    expect(
      await db.query("SELECT replace FROM run_streams WHERE run_id = 'run-A'"),
    ).toEqual([{ replace: 0 }]);
    expect(decideReplace).not.toHaveBeenCalled();

    // Model a producer resuming from the persisted cursor.
    const resume = JSON.parse((await checkpoint(db))!) as { s: string };
    expect(resume.s).toBe("C50");
    const next = Number(resume.s.slice(1)) + 1;
    await begin(db, "run-B", next, 60, 20);
    vi.mocked(decideReplace).mockReturnValue(false);
    expect(
      await store.end(
        "run-B",
        endRequest({ lastBatch: 0, live: ["s"], checkpoints: { s: "C60" } }),
      ),
    ).toMatchObject({ result: "queued", updateRequired: false });
    expect(await keys(db)).toEqual(
      Array.from({ length: 10 }, (_, index) => `r${index + 51}`),
    );
    expect(JSON.parse((await checkpoint(db))!)).toEqual({ s: "C60" });
    expect(await db.query("SELECT COUNT(*) AS n FROM run_rows")).toEqual([
      { n: 0 },
    ]);
    expect(await db.query("SELECT COUNT(*) AS n FROM incoming")).toEqual([
      { n: 0 },
    ]);
  });

  it("refused run never visible", async () => {
    const { db, store } = await fresh();
    await db.batch([
      {
        sql: "UPDATE stream_state SET floor_version = '2.0.0' WHERE connection_id = 'c1' AND stream = 's'",
      },
    ]);
    await begin(db, "old-version", 1, 1);
    expect(await store.end("old-version", request("live", true))).toMatchObject(
      {
        result: "no_checkpoint",
        updateRequired: true,
      },
    );
    expect(await db.query("SELECT decision, reason FROM run_streams")).toEqual([
      { decision: "refused", reason: "connector_update_required" },
    ]);
    expect(await db.query("SELECT COUNT(*) AS n FROM run_rows")).toEqual([
      { n: 0 },
    ]);
    expect(await keys(db)).toEqual([]);
    expect(await db.query("SELECT COUNT(*) AS n FROM record_changes")).toEqual([
      { n: 0 },
    ]);
    expect(await checkpoint(db)).toBeNull();
    expect(await db.query("SELECT floor_version FROM stream_state")).toEqual([
      { floor_version: "2.0.0" },
    ]);
  });
});

describe("the stream cursor at run end", () => {
  const cursorState = async (db: SqlDriver) =>
    (
      await db.query<{
        cursor_seq: number | null;
        cursor_unpublished: string | null;
        cursor_version: string | null;
      }>(
        "SELECT cursor_seq, cursor_unpublished, cursor_version FROM stream_state WHERE connection_id = 'c1' AND stream = 's'",
      )
    )[0]!;
  const lastChange = async (db: SqlDriver) =>
    (
      await db.query<{ seq: number }>(
        "SELECT MAX(seq) AS seq FROM record_changes WHERE connection_id = 'c1' AND stream = 's'",
      )
    )[0]!.seq;

  it("a saved cursor waits to be published, with the seq of the stream's last change", async () => {
    const { db, store } = await fresh();
    await begin(db, "run", 1, 3);
    expect(
      await store.end(
        "run",
        endRequest({ lastBatch: 0, live: ["s"], checkpoints: { s: "C3" } }),
      ),
    ).toMatchObject({ result: "queued" });
    const seq = await lastChange(db);
    expect(seq).toBeGreaterThan(0);
    const state = await cursorState(db);
    expect(state.cursor_seq).toBe(seq);
    expect(JSON.parse(state.cursor_unpublished!)).toEqual({
      state: "C3",
      connectorVersion: "1.0.0",
    });
    expect(state.cursor_version).toBe("1.0.0");
  });

  it("a run with no record changes still leaves its new cursor to publish", async () => {
    const { db, store } = await fresh();
    await begin(db, "run", 1, 0);
    expect(await store.end("run", request("silent", true))).toMatchObject({
      result: "checkpoint_only",
    });
    const state = await cursorState(db);
    expect(state.cursor_seq).toBe(0);
    expect(JSON.parse(state.cursor_unpublished!)).toEqual({
      state: "cursor",
      connectorVersion: "1.0.0",
    });
  });

  it("a cursor the run held back is not left to publish", async () => {
    const { db, store } = await fresh(0);
    await begin(db, "run", 1, 2);
    expect(
      await store.end(
        "run",
        endRequest({
          lastBatch: 0,
          live: ["s"],
          retry: true,
          checkpoints: { s: "C2" },
        }),
      ),
    ).toMatchObject({ outcome: "retry_pending" });
    expect(await cursorState(db)).toEqual({
      cursor_seq: null,
      cursor_unpublished: null,
      cursor_version: null,
    });
  });

  it("a fenced run end drops the cursor waiting to be published", async () => {
    const { db, store } = await fresh();
    await db.batch([
      {
        sql: `UPDATE connections SET checkpoint = '{"s":"C0"}' WHERE connection_id = 'c1'`,
      },
      {
        sql: `UPDATE stream_state SET cursor_seq = 7, cursor_version = '1.0.0',
          cursor_unpublished = '{"state":"C0","connectorVersion":"1.0.0"}'
          WHERE connection_id = 'c1' AND stream = 's'`,
      },
    ]);
    await begin(db, "fenced", 1, 1);
    vi.mocked(checkRunFence).mockResolvedValue([
      { stream: "s", trip: "stream_deleted_after_start" },
    ]);
    expect(await store.end("fenced", request("live", true))).toMatchObject({
      result: "discarded",
    });
    expect(await checkpoint(db)).toBeNull();
    expect(await cursorState(db)).toEqual({
      cursor_seq: null,
      cursor_unpublished: null,
      cursor_version: null,
    });
  });

  it("a fenced end of an older generation's run keeps the newer generation's checkpoint and complete stream", async () => {
    const { db, store } = await fresh();
    await begin(db, "r1", 1, 1);
    // The connection moved to generation 2 and committed there while R1,
    // admitted under generation 1, was still collecting.
    await db.batch([
      {
        sql: `UPDATE connections SET generation = 2, checkpoint = '{"s":"gen2"}' WHERE connection_id = 'c1'`,
      },
      {
        sql: "UPDATE stream_state SET complete = 1, needs_full = 0 WHERE connection_id = 'c1' AND stream = 's'",
      },
    ]);
    vi.mocked(checkRunFence).mockResolvedValue([
      { stream: "s", trip: "generation_moved_by_delete" },
    ]);
    expect(await store.end("r1", request("live"))).toMatchObject({
      result: "discarded",
    });
    expect(
      await db.query("SELECT state FROM runs WHERE run_id = 'r1'"),
    ).toEqual([{ state: "ended" }]);
    expect(await checkpoint(db)).toBe('{"s":"gen2"}');
    expect(
      await db.query(
        "SELECT complete, needs_full FROM stream_state WHERE stream = 's'",
      ),
    ).toEqual([{ complete: 1, needs_full: 0 }]);
  });

  it("every path that clears the checkpoint drops the cursors waiting to be published", async () => {
    // Intake discard, purge and a deleted connection all clear the checkpoint
    // by this one write; none of them may leave a cursor to publish.
    const { db } = await fresh();
    await db.batch([
      {
        sql: `UPDATE connections SET checkpoint = '{"s":"C0"}' WHERE connection_id = 'c1'`,
      },
      {
        sql: `UPDATE stream_state SET cursor_seq = 7, cursor_version = '1.0.0',
          cursor_unpublished = '{"state":"C0","connectorVersion":"1.0.0"}'
          WHERE connection_id = 'c1' AND stream = 's'`,
      },
    ]);
    await db.batch([
      {
        sql: "UPDATE connections SET checkpoint = NULL WHERE connection_id = 'c1'",
      },
    ]);
    expect(await cursorState(db)).toEqual({
      cursor_seq: null,
      cursor_unpublished: null,
      cursor_version: null,
    });
  });
});
