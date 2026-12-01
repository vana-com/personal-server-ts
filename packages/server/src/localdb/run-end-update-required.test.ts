import { afterEach, describe, expect, it, vi } from "vitest";
import type { LocalSyncDeps } from "../../../core/src/localdb/deps.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import { TEMP_TABLES } from "../../../core/src/localdb/merge.js";
import { connectionQueue } from "../../../core/src/localdb/queue.js";
import { createRunEndStore } from "../../../core/src/localdb/run-end.js";
import { MIGRATIONS } from "../../../core/src/localdb/schema.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

// These two dependencies are interface-only at this slice's base.
vi.mock("../../../core/src/localdb/fence.js", () => ({
  checkRunFence: async () => [],
}));
vi.mock("../../../core/src/localdb/replace.js", () => ({
  decideReplace: () => false,
}));

const databases: SqlDriver[] = [];
afterEach(async () => {
  for (const db of databases.splice(0)) await db.close();
});

async function fixture() {
  const db = openBetterSqlite3(":memory:");
  databases.push(db);
  await db.batch(
    [...MIGRATIONS.flat(), ...TEMP_TABLES].map((sql) => ({ sql })),
  );
  await db.batch([
    {
      sql: "INSERT INTO connections (connection_id, connector, ns, generation, control_state) VALUES (?, ?, ?, 1, 'active')",
      params: ["connection", "source", "namespace"],
    },
    {
      sql: "INSERT INTO stream_state (connection_id, stream, primary_key, semantics, incremental) VALUES (?, ?, ?, 'mutable_state', 1)",
      params: ["connection", "items", '["id"]'],
    },
  ]);
  let op = 0;
  const store = createRunEndStore({
    db,
    queue: connectionQueue(),
    newOp: () => `operation-${++op}`,
  } as LocalSyncDeps);
  const stage = async (runId: string, version: string, observedAt: number) => {
    await db.batch([
      {
        sql: "INSERT INTO runs (run_id, connection_id, o, generation, artifact_version, collection_mode, state, last_batch, delete_connector, delete_epoch) VALUES (?, ?, ?, 1, ?, 'incremental', 'collecting', 0, 'source', 0)",
        params: [runId, "connection", observedAt, version],
      },
      {
        sql: "INSERT INTO run_streams (run_id, stream, delete_snapshot, primary_key, profile_key, profile_version) VALUES (?, ?, 0, ?, ?, ?)",
        params: [runId, "items", '["id"]', "source", version],
      },
      ...["shared", runId].map((id) => ({
        sql: "INSERT INTO run_rows (run_id, stream, pk_hash, record_key, body, body_sha256) VALUES (?, ?, ?, ?, ?, ?)",
        params: [
          runId,
          "items",
          id,
          id,
          JSON.stringify({ id, value: runId }),
          `${runId}-${id}`,
        ],
      })),
    ]);
  };
  const end = (
    runId: string,
    request: Omit<Parameters<typeof endRequest>[0], "lastBatch"> = {},
  ) =>
    store.end(runId, endRequest({ lastBatch: 0, live: ["items"], ...request }));
  const records = () =>
    db.query(
      "SELECT * FROM records WHERE connection_id = ? AND stream = ? ORDER BY pk_hash",
      ["connection", "items"],
    );
  const changes = () => db.query("SELECT * FROM record_changes ORDER BY seq");
  const decision = (runId: string) =>
    db.query("SELECT decision, reason FROM run_streams WHERE run_id = ?", [
      runId,
    ]);
  const checkpoint = async () =>
    (
      await db.query<{ checkpoint: string | null }>(
        "SELECT checkpoint FROM connections WHERE connection_id = ?",
        ["connection"],
      )
    )[0]!.checkpoint;
  const snapshot = async () => ({
    records: await records(),
    changes: await changes(),
    state: await db.query("SELECT * FROM stream_state ORDER BY stream"),
    checkpoint: await checkpoint(),
  });
  return { db, stage, end, records, changes, decision, checkpoint, snapshot };
}

async function versionedFixture() {
  const f = await fixture();
  await f.stage("newer-run", "2", 100);
  await f.end("newer-run");
  await f.db.batch([
    {
      sql: "UPDATE connections SET checkpoint = ? WHERE connection_id = ?",
      params: [JSON.stringify({ items: "stored" }), "connection"],
    },
  ]);
  return f;
}

async function expectRefused(
  f: Awaited<ReturnType<typeof fixture>>,
  runId: string,
) {
  expect(await f.decision(runId)).toEqual([
    { decision: "refused", reason: "connector_update_required" },
  ]);
  expect(
    await f.db.query("SELECT COUNT(*) AS n FROM run_rows WHERE run_id = ?", [
      runId,
    ]),
  ).toEqual([{ n: 0 }]);
}

describe("run end update required", () => {
  it("old-version-unresolved-seed-refused", async () => {
    const f = await versionedFixture();
    const before = await f.snapshot();
    await f.stage("old-seed", "1", 200);
    await f.db.batch([
      {
        sql: "UPDATE run_streams SET seed = 'unresolved' WHERE run_id = ?",
        params: ["old-seed"],
      },
    ]);
    expect(
      await f.end("old-seed", { checkpoints: { items: "advanced" } }),
    ).toMatchObject({ result: "no_checkpoint", updateRequired: true });
    await expectRefused(f, "old-seed");
    expect(await f.snapshot()).toEqual(before);
  });

  it("old-version-unbound-generation-refused", async () => {
    const f = await versionedFixture();
    await f.db.batch([
      {
        sql: "UPDATE stream_state SET head_version = 1, head_generation = 1",
      },
    ]);
    const before = await f.snapshot();
    await f.stage("old-unbound", "1", 200);
    await f.db.batch([
      {
        sql: "UPDATE runs SET generation = NULL WHERE run_id = ?",
        params: ["old-unbound"],
      },
    ]);
    expect(
      await f.end("old-unbound", { checkpoints: { items: "advanced" } }),
    ).toMatchObject({ result: "no_checkpoint", updateRequired: true });
    await expectRefused(f, "old-unbound");
    expect(await f.snapshot()).toEqual(before);
  });

  it("old-version-retry-keeps-checkpoint", async () => {
    const f = await versionedFixture();
    const before = await f.snapshot();
    await f.stage("old-retry", "1", 200);
    expect(
      await f.end("old-retry", {
        retry: true,
        checkpoints: { items: "advanced" },
      }),
    ).toMatchObject({ result: "no_checkpoint", updateRequired: true });
    await expectRefused(f, "old-retry");
    expect(await f.snapshot()).toEqual(before);
  });

  it("mixed-retry-keeps-refused-cursor", async () => {
    const f = await versionedFixture();
    await f.db.batch([
      {
        sql: "INSERT INTO stream_state (connection_id, stream, primary_key, semantics, incremental) VALUES (?, ?, ?, 'mutable_state', 1)",
        params: ["connection", "accepted", '["id"]'],
      },
    ]);
    const rows = await f.records();
    const changes = await f.changes();
    const floor = await f.db.query(
      "SELECT * FROM stream_state WHERE stream = ?",
      ["items"],
    );
    const stored = await f.checkpoint();
    // A changed refused cursor blocks the entire candidate. An unchanged
    // refused cursor still permits progress for the accepted stream. The
    // retry run sent no records, so the plan holds back no cursor.
    for (const [runId, cursor, observedAt] of [
      ["mixed-unsafe", "advanced", 200],
      ["mixed-safe", "stored", 300],
    ] as const) {
      await f.stage(runId, "1", observedAt);
      await f.db.batch([
        {
          sql: "INSERT INTO run_streams (run_id, stream, delete_snapshot, primary_key, profile_key, profile_version) SELECT run_id, ?, delete_snapshot, primary_key, profile_key, profile_version FROM run_streams WHERE run_id = ? AND stream = ?",
          params: ["accepted", runId, "items"],
        },
        { sql: "DELETE FROM run_rows WHERE run_id = ?", params: [runId] },
      ]);
      const candidate = { items: cursor, accepted: runId };
      expect(
        await f.end(runId, {
          live: [],
          streams: ["items", "accepted"],
          retry: true,
          checkpoints: candidate,
        }),
      ).toMatchObject({
        result: cursor === "advanced" ? "no_checkpoint" : "checkpoint_only",
        updateRequired: true,
      });
      expect(
        await f.db.query(
          "SELECT stream, decision, reason FROM run_streams WHERE run_id = ? ORDER BY stream",
          [runId],
        ),
      ).toEqual([
        // Only the refused stream is this test's subject.
        expect.objectContaining({ stream: "accepted", reason: null }),
        {
          stream: "items",
          decision: "refused",
          reason: "connector_update_required",
        },
      ]);
      expect(await f.records()).toEqual(rows);
      expect(
        (await f.changes()).filter((row) => row.stream === "items"),
      ).toEqual(changes);
      expect(
        await f.db.query("SELECT * FROM stream_state WHERE stream = ?", [
          "items",
        ]),
      ).toEqual(floor);
      expect(
        await f.db.query(
          "SELECT COUNT(*) AS n FROM run_rows WHERE run_id = ?",
          [runId],
        ),
      ).toEqual([{ n: 0 }]);
      expect(
        await f.db.query(
          "SELECT COUNT(*) AS n FROM records WHERE stream = ? AND stamp_r = ?",
          ["accepted", runId],
        ),
      ).toEqual([{ n: 0 }]);
      expect(await f.checkpoint()).toBe(
        cursor === "advanced" ? stored : JSON.stringify(candidate),
      );
    }
  });

  it("mixed-retry-refused-child-keeps-parent-cursor", async () => {
    // As mixed-safe, but the refused stream reads through the accepted one
    // (state_parents): the parent's new cursor claims the child's rows the
    // refusal dropped, so it neither saves nor waits to publish.
    const f = await versionedFixture();
    await f.db.batch([
      {
        sql: "INSERT INTO stream_state (connection_id, stream, primary_key, semantics, incremental) VALUES (?, ?, ?, 'mutable_state', 1)",
        params: ["connection", "accepted", '["id"]'],
      },
    ]);
    const stored = await f.checkpoint();
    const runId = "mixed-child";
    await f.stage(runId, "1", 300);
    await f.db.batch([
      {
        sql: "INSERT INTO run_streams (run_id, stream, delete_snapshot, primary_key, profile_key, profile_version) SELECT run_id, ?, delete_snapshot, primary_key, profile_key, profile_version FROM run_streams WHERE run_id = ? AND stream = ?",
        params: ["accepted", runId, "items"],
      },
      { sql: "DELETE FROM run_rows WHERE run_id = ?", params: [runId] },
      {
        sql: "UPDATE runs SET begin_response = ? WHERE run_id = ?",
        params: [
          JSON.stringify({
            streams: [
              { name: "accepted", mode: "incremental" },
              {
                name: "items",
                mode: "incremental",
                stateParents: ["accepted"],
              },
            ],
          }),
          runId,
        ],
      },
    ]);
    await f.end(runId, {
      live: [],
      streams: ["items", "accepted"],
      retry: true,
      checkpoints: { items: "stored", accepted: "advanced" },
    });
    expect(await f.decision(runId)).toEqual(
      expect.arrayContaining([
        { decision: "refused", reason: "connector_update_required" },
      ]),
    );
    expect(await f.checkpoint()).toBe(stored);
    expect(
      await f.db.query(
        "SELECT stream FROM stream_state WHERE cursor_unpublished IS NOT NULL",
      ),
    ).toEqual([]);
  });

  it("current-version-deferrals-still-merge", async () => {
    for (const reason of ["seed_unresolved", "generation_unbound"] as const) {
      const f = await versionedFixture();
      await f.db.batch([
        {
          sql: "UPDATE stream_state SET head_version = 1, head_generation = 1",
        },
      ]);
      await f.stage("current-deferred", "2", 200);
      await f.db.batch([
        reason === "seed_unresolved"
          ? {
              sql: "UPDATE run_streams SET seed = 'unresolved' WHERE run_id = ?",
              params: ["current-deferred"],
            }
          : {
              sql: "UPDATE runs SET generation = NULL WHERE run_id = ?",
              params: ["current-deferred"],
            },
      ]);
      expect(await f.end("current-deferred")).toMatchObject({
        result: "queued",
        updateRequired: false,
      });
      expect(await f.decision("current-deferred")).toEqual([
        { decision: "deferred", reason },
      ]);
      expect(
        await f.db.query(
          "SELECT COUNT(*) AS n FROM records WHERE stamp_r = ?",
          ["current-deferred"],
        ),
      ).toEqual([{ n: 2 }]);
      expect(
        await f.db.query(
          "SELECT floor_version, floor_o, floor_r FROM stream_state",
        ),
      ).toEqual([
        { floor_version: "2", floor_o: 200, floor_r: "current-deferred" },
      ]);
    }
  });
  it("older-version-after-unpublished-newer-run", async () => {
    const f = await fixture();
    await f.stage("run-a", "2", 100);
    expect((await f.end("run-a")).result).toBe("queued");
    const rows = await f.records();
    const changes = await f.changes();
    expect(rows).toHaveLength(2);
    expect(rows.every((row) => row.stamp_r === "run-a")).toBe(true);
    expect(
      await f.db.query("SELECT head_version, floor_version FROM stream_state"),
    ).toEqual([{ head_version: 0, floor_version: "2" }]);

    await f.stage("run-b", "1", 200);
    expect(await f.end("run-b")).toMatchObject({
      result: "no_checkpoint",
      updateRequired: true,
    });
    expect(await f.decision("run-b")).toEqual([
      { decision: "refused", reason: "connector_update_required" },
    ]);
    expect(await f.records()).toEqual(rows);
    expect(await f.changes()).toEqual(changes);
    expect(
      await f.db.query("SELECT run_id FROM run_rows WHERE run_id = ?", [
        "run-b",
      ]),
    ).toEqual([]);
  });

  it("older-version-after-newer-head", async () => {
    const f = await fixture();
    // No local version floor: this refusal must come from the published head.
    await f.db.batch([
      {
        sql: "UPDATE stream_state SET head_version = 1, head_generation = 1, profile_key = ?, profile_version = ?, complete = 1",
        params: ["source", "2"],
      },
      {
        sql: "INSERT INTO records (connection_id, stream, pk_hash, record_key, stamp_o, stamp_r, body, body_sha256) VALUES (?, ?, ?, ?, 100, ?, ?, ?)",
        params: [
          "connection",
          "items",
          "shared",
          "shared",
          "head-run",
          '{"id":"shared","value":"head"}',
          "head-hash",
        ],
      },
    ]);
    const rows = await f.records();
    const head = await f.db.query("SELECT * FROM stream_state");
    const changes = await f.changes();
    expect(rows).toHaveLength(1);
    await f.stage("older-run", "1", 200);
    expect((await f.end("older-run")).updateRequired).toBe(true);
    expect(await f.decision("older-run")).toEqual([
      { decision: "refused", reason: "connector_update_required" },
    ]);
    expect(await f.records()).toEqual(rows);
    expect(await f.db.query("SELECT * FROM stream_state")).toEqual(head);
    expect(await f.changes()).toEqual(changes);
  });

  it("same-or-newer-version", async () => {
    const f = await fixture();
    await f.db.batch([
      {
        sql: "UPDATE stream_state SET head_version = 1, head_generation = 1, profile_key = ?, profile_version = ?, floor_version = ?",
        params: ["source", "2", "2"],
      },
    ]);
    for (const [runId, version, observedAt] of [
      ["same-run", "2", 100],
      ["newer-run", "3", 200],
    ] as const) {
      await f.stage(runId, version, observedAt);
      expect(await f.end(runId)).toMatchObject({
        result: "queued",
        updateRequired: false,
      });
      expect(await f.decision(runId)).toEqual([
        { decision: "publish", reason: null },
      ]);
    }

    // An out-of-order run from the current version needs no app update.
    const rows = await f.records();
    await f.stage("late-run", "3", 150);
    expect((await f.end("late-run")).updateRequired).toBe(false);
    expect(await f.decision("late-run")).toEqual([
      { decision: "refused", reason: "out_of_order" },
    ]);
    expect(await f.records()).toEqual(rows);
  });
});
