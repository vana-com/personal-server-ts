import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
import { afterEach, expect, it, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createLocalSync,
  openLocalDb,
  connectionQueue,
  type SqlDriver,
} from "../../../core/src/localdb/index.js";
import {
  createMemoryStreamSyncRegistry,
  createMemoryStreamSyncBlobs,
} from "../../../core/src/stream-sync/index.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

const drivers: SqlDriver[] = [];
const temporaryDirs: string[] = [];
afterEach(async () => {
  for (const db of drivers.splice(0)) await db.close();
  for (const dir of temporaryDirs.splice(0)) {
    await rm(dir, { force: true, recursive: true });
  }
});
const owner = `0x${"11".repeat(20)}` as const;
const connectionId = "pdpp.fixture~";
async function world(
  coverageStrategy:
    "full_inventory" | "checkpoint_window" | null = "full_inventory",
  semantics: "mutable_state" | "append_only" = "mutable_state",
  fixture: { aPath?: string; compound?: boolean; admitting?: boolean } = {},
) {
  const registry = createMemoryStreamSyncRegistry();
  const blobs = createMemoryStreamSyncBlobs();
  let now = 1000;
  const make = async (deviceId: string) => {
    const file = deviceId === "a" ? fixture.aPath : undefined;
    const db = await openLocalDb(openBetterSqlite3(file ?? ":memory:"), {
      owner,
      network: "test",
      deviceId,
    });
    drivers.push(db);
    let op = 0;
    const stampClock = testStampClock(() => now);
    const sync = createLocalSync(
      {
        db,
        queue: connectionQueue(),
        registry,
        blobs,
        ownerAddress: owner,
        keys: {
          namespaceHmac: async () => new Uint8Array(32),
          encrypt: async (_s, b) => b,
          encryptPart: async (_s, b) => b,
          decrypt: async (_s, b) => b,
        },
        signer: { signAddData: async () => "0x00" },
        logger: { info: vi.fn(), warn: vi.fn() },
        stampClock,
        now: () => now,
        newOp: () => `${deviceId}-${++op}`,
        ...(fixture.admitting ? { publishWhileCollecting: true } : {}),
      },
      {
        resolveArtifact: (digest) => ({
          connector: digest === "other" ? "other" : "fixture",
          version: "1",
          streams: [
            {
              name: "items",
              semantics,
              primaryKey: fixture.compound ? ["id", "ordinal"] : ["id"],
              coverageStrategy: coverageStrategy ?? undefined,
            },
          ],
        }),
      },
    );
    return {
      db,
      sync,
      async run(
        id: string,
        rows: (
          string | { data: Record<string, string | number>; key?: string[] }
        )[],
        options: {
          restricted?: boolean;
          proven?: boolean;
          connector?: string;
          remove?: boolean;
          observedAt?: number;
          afterBatch?: () => Promise<void>;
        } = {},
      ) {
        now++;
        stampClock.refresh(Math.max(now, options.observedAt ?? 0));
        await sync.intake.begin(id, {
          connector: options.connector ?? "fixture",
          artifactDigest: options.connector ?? "fixture",
          join: true,
          wantFull: true,
          source_account: { kind: "fixture", id: "one" },
          observedAt: options.observedAt,
          owner: { address: owner, leaseId: null },
          ...(options.restricted
            ? {
                streams: [
                  { name: "items", time_range: { from: "2026-01-01" } },
                ],
              }
            : {}),
        });
        await sync.intake.batch(id, {
          batch: 0,
          records: rows.map((entry) => ({
            stream: "items",
            ...(options.remove ? { op: "delete" as const } : {}),
            ...(typeof entry === "string" ? { data: { id: entry } } : entry),
          })),
        });
        await options.afterBatch?.();
        await sync.intake.end(
          id,
          endRequest({
            lastBatch: 0,
            streams: ["items"],
            ...(rows.length === 0
              ? {}
              : options.remove
                ? { deleted: ["items"] }
                : { live: ["items"] }),
            ...(options.proven ? { provenFullStreams: ["items"] } : {}),
          }),
        );
      },
      async publish() {
        expect(
          (await sync.cycle()).connections.every((c) => c.error === null),
        ).toBe(true);
      },
      async keys() {
        return (
          await sync.query.listRecords({
            connectionId,
            stream: "items",
            limit: 100,
          })
        ).records
          .map((r) => r.recordKey)
          .sort();
      },
    };
  };
  return { a: await make("a"), b: await make("b"), registry, make };
}

it.each([false, true])(
  "keeps a compound numeric identity across reopen, text update, and key-only delete (early admission: %s)",
  async (admitting) => {
    const dir = await mkdtemp(join(tmpdir(), "ps-typed-key-"));
    temporaryDirs.push(dir);
    const { a, b, make } = await world("checkpoint_window", "mutable_state", {
      aPath: join(dir, "records.sqlite"),
      compound: true,
      admitting,
    });
    const list = async (device: typeof a) =>
      (
        await device.sync.query.listRecords({
          connectionId,
          stream: "items",
          limit: 10,
        })
      ).records;
    await a.run("numeric-seed", [
      { data: { id: "post", ordinal: 5, note: "first" } },
    ]);
    const [before] = await list(a);
    expect(before?.recordKey).toBe('["post","5"]');
    await a.publish();
    await b.sync.apply();
    expect((await list(b)).map((record) => record.pkHash)).toEqual([
      before!.pkHash,
    ]);

    await a.db.close();
    drivers.splice(drivers.indexOf(a.db), 1);
    const reopened = await make("a");
    const checkUpdated = async () => {
      const rows = await list(reopened);
      expect(rows.map((record) => record.pkHash)).toEqual([before!.pkHash]);
      expect(JSON.parse(rows[0]!.body)).toEqual({
        id: "post",
        ordinal: 5,
        note: "updated",
      });
    };
    await reopened.run(
      "text-update",
      [{ data: { id: "post", ordinal: "5", note: "updated" } }],
      admitting ? { afterBatch: checkUpdated } : {},
    );
    await checkUpdated();
    await reopened.publish();
    await b.sync.apply();
    const seen = await b.sync.query.changesSince({
      connectionId,
      stream: "items",
      cursor: 0,
    });
    if (seen === "gone") throw new Error("fixture cursor expired");
    const cursor = seen.changes.at(-1)!.seq;

    await reopened.run("text-remove", [{ data: {}, key: ["post", "5"] }], {
      remove: true,
    });
    expect(await list(reopened)).toEqual([]);
    await reopened.publish();
    await b.sync.apply();
    expect(await list(b)).toEqual([]);
    const after = await b.sync.query.changesSince({
      connectionId,
      stream: "items",
      cursor,
    });
    if (after === "gone") throw new Error("fixture cursor expired");
    expect(after.changes.map(({ op, recordKey }) => [op, recordKey])).toEqual([
      ["remove", '["post","5"]'],
    ]);
  },
);

it("an explicit checkpoint_window delete removes the record and reaches another device as a changes_since tombstone", async () => {
  const { a, b } = await world("checkpoint_window");
  await a.run("seed", ["old"]);
  await a.publish();
  await b.sync.apply();
  const before = await b.sync.query.changesSince({
    connectionId,
    stream: "items",
    cursor: 0,
  });
  if (before === "gone") throw new Error("fixture cursor expired");
  const cursor = before.changes.at(-1)!.seq;
  await a.run("explicit-delete", ["old"], { remove: true });
  await a.publish();
  await b.sync.apply();
  expect.soft(await b.keys()).toEqual([]);
  const after = await b.sync.query.changesSince({
    connectionId,
    stream: "items",
    cursor,
  });
  if (after === "gone") throw new Error("fixture cursor expired");
  expect(
    after.changes
      .filter((c) => c.op === "remove")
      .map((c) => ({ key: c.recordKey, record: c.record })),
  ).toEqual([{ key: "old", record: null }]);
});

it("a pending explicit tombstone wins over an older head learned before publish", async () => {
  const { a, b } = await world("checkpoint_window");
  await a.run("seed", ["keep"]);
  await a.publish();
  await b.sync.apply();
  await b.sync.intake.begin("older", {
    connector: "fixture",
    artifactDigest: "fixture",
    join: true,
    owner: { address: owner, leaseId: null },
    observedAt: 1002,
  });
  await b.sync.intake.batch("older", {
    batch: 0,
    records: [{ stream: "items", data: { id: "unseen" } }],
  });
  await a.run("delete-unseen", ["unseen"], { remove: true, observedAt: 2000 });
  await b.sync.intake.end(
    "older",
    endRequest({ lastBatch: 0, live: ["items"] }),
  );
  await b.publish();
  await a.publish();
  await b.sync.apply();
  expect(await a.keys()).toEqual(["keep"]);
  expect(await b.keys()).toEqual(["keep"]);
});

it("a staged delete leaves data intact if its run aborts", async () => {
  const { a, b } = await world("checkpoint_window");
  await a.run("seed", ["keep"]);
  await a.publish();
  await b.sync.apply();
  await a.sync.intake.begin("aborted", {
    connector: "fixture",
    artifactDigest: "fixture",
    join: true,
    owner: { address: owner, leaseId: null },
  });
  const batch = {
    batch: 0,
    records: [
      { stream: "items", op: "delete", key: "keep", data: { id: "keep" } },
    ],
  };
  expect(await a.sync.intake.batch("aborted", batch)).toMatchObject({
    accepted: 1,
    deletesSkipped: 0,
  });
  expect(await a.sync.intake.batch("aborted", batch)).toMatchObject({
    applied: false,
    accepted: 0,
  });
  expect(await a.keys()).toEqual(["keep"]);
  await a.sync.intake.abort("aborted", "cancelled");
  await a.publish();
  await b.sync.apply();
  expect(await b.keys()).toEqual(["keep"]);
});
// spec-core §4 "Stream semantics", `append_only`: "Explicit deletion is
// permitted." The duplicate rule "does not block `op: delete`".
it("append-only streams accept explicit deletion and it reaches another device", async () => {
  const { a, b } = await world("checkpoint_window", "append_only");
  await a.run("seed", ["keep", "gone"]);
  await a.publish();
  await b.sync.apply();
  await a.run("explicit-delete", ["gone"], { remove: true });
  expect(await a.keys()).toEqual(["keep"]);
  await a.publish();
  await b.sync.apply();
  expect(await b.keys()).toEqual(["keep"]);
});
it("a mismatched declared key rejects the whole delete batch", async () => {
  const { a } = await world("checkpoint_window");
  await a.run("seed", ["keep"]);
  await a.publish();
  await a.sync.intake.begin("bad-key", {
    connector: "fixture",
    artifactDigest: "fixture",
    join: true,
    owner: { address: owner, leaseId: null },
  });
  await expect(
    a.sync.intake.batch("bad-key", {
      batch: 0,
      records: [
        { stream: "items", op: "delete", key: "other", data: { id: "keep" } },
      ],
    }),
  ).rejects.toMatchObject({ code: "invalid_request" });
  expect(await a.keys()).toEqual(["keep"]);
});

it("an append-only inventory cannot remove omissions even with producer proof", async () => {
  const { a, b } = await world("full_inventory", "append_only");
  await a.run("seed", ["keep"]);
  await a.publish();
  await b.sync.apply();
  await a.run("empty", [], { proven: true });
  await a.publish();
  await b.sync.apply();
  expect(await b.keys()).toEqual(["keep"]);
});
