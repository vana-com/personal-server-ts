// A connector update can change how a list identifies its records (its primary
// key). Rows under the old key cannot be matched to rows under the new one, and
// the log cannot start a published list over safely, so the list keeps the old
// rows, here and on the person's other devices, and the run says that the list
// was not saved. Only a list that was never published starts over, from a run
// that read it whole.

import Database from "better-sqlite3";
import { describe, expect, it, vi } from "vitest";
import type { IntakeDeclarations } from "../stream-sync/intake.js";
import {
  createMemoryStreamSyncBlobs,
  createMemoryStreamSyncRegistry,
} from "../stream-sync/index.js";
import { endRequest } from "../test-utils/run-end.js";
import { testStampClock } from "../test-utils/stamp-clock.js";
import type { SqlReader, SqlStatement, SqlValue } from "./driver.js";
import { openLocalDb } from "./open.js";
import { connectionQueue } from "./queue.js";
import { createLocalSync } from "./sync.js";

const owner = `0x${"11".repeat(20)}` as const;

/** The orders list is known by `product`, then by `id`; notes never change. */
const declared = (version: string, key: string): IntakeDeclarations => ({
  connector: "shop",
  version,
  streams: [
    {
      name: "orders",
      semantics: "mutable_state",
      primaryKey: [key],
      coverageStrategy: "checkpoint_window",
    },
    {
      name: "notes",
      semantics: "mutable_state",
      primaryKey: ["id"],
      coverageStrategy: "checkpoint_window",
    },
  ],
});
const before = declared("1.0.0", "product");
const updated = declared("2.0.0", "id");

const order = (n: number) => ({
  stream: "orders",
  data: { product: `product-${n}`, id: `id-${n}` },
});
const note = (n: number) => ({ stream: "notes", data: { id: `note-${n}` } });

type Options = { publishWhileCollecting?: boolean };

function world(options: Options = {}) {
  const registry = createMemoryStreamSyncRegistry();
  const blobs = createMemoryStreamSyncBlobs();
  let now = 1_000;
  return async function device(name: string, artifact = before) {
    let installed = artifact;
    const raw = new Database(":memory:");
    const execute = (sql: string, params: readonly SqlValue[] = []) => {
      const statement = raw.prepare(sql);
      return statement.reader
        ? statement.all(...params)
        : statement.run(...params);
    };
    const db = await openLocalDb(
      {
        info: { sqliteVersion: "3.53.0", host: "node", persistent: false },
        async query(sql, params) {
          return execute(sql, params) as never;
        },
        async batch(statements: readonly SqlStatement[]) {
          const changes = raw.transaction(() =>
            statements.map(({ sql, params }) => {
              const result = execute(sql, params);
              return Array.isArray(result) ? 0 : result.changes;
            }),
          )();
          return { changes };
        },
        async close() {
          raw.close();
        },
      },
      { owner, network: "test", deviceId: name },
    );
    let op = 0;
    const sync = createLocalSync(
      {
        db,
        queue: connectionQueue(),
        ownerAddress: owner,
        registry,
        blobs,
        keys: {
          namespaceHmac: async () => new Uint8Array(32),
          encrypt: async (_scope, bytes) => bytes,
          encryptPart: async (_scope, bytes) => bytes,
          decrypt: async (_scope, bytes) => bytes,
        },
        signer: { signAddData: async () => "0x00" },
        logger: { info: vi.fn(), warn: vi.fn() },
        stampClock: testStampClock(() => now),
        now: () => now,
        newOp: () => `${name}-${++op}`,
        ...options,
      },
      { resolveArtifact: () => installed },
    );
    const begin = (runId: string, request: Record<string, unknown> = {}) => {
      now += 10;
      return sync.intake.begin(runId, {
        connector: "shop",
        artifactDigest: "shop",
        owner: { address: owner, leaseId: null },
        join: true,
        ...request,
      });
    };
    const send = (
      runId: string,
      records: readonly { stream: string; data: Record<string, unknown> }[],
    ) => sync.intake.batch(runId, { batch: 0, records: [...records] });
    const end = (
      runId: string,
      request: Partial<Parameters<typeof endRequest>[0]> = {},
    ) =>
      sync.intake.end(
        runId,
        endRequest({
          lastBatch: 0,
          live: ["orders", "notes"],
          checkpoints: { orders: `orders ${runId}`, notes: `notes ${runId}` },
          ...request,
        }),
      );
    return {
      db,
      sync,
      begin,
      send,
      end,
      update(next: IntakeDeclarations = updated) {
        installed = next;
      },
      /** One whole sync: begin, one batch, end, publish. */
      async run(
        runId: string,
        records: Parameters<typeof send>[1],
        request: Record<string, unknown> = {},
      ) {
        const begun = await begin(runId, request);
        await send(runId, records);
        const ended = await end(runId);
        await sync.publish();
        return { begun, ended };
      },
      /** The orders a person sees on this device, by record key. */
      orders: () => keys(db, "orders"),
      notes: () => keys(db, "notes"),
      cursors: async () =>
        Object.fromEntries(
          Object.entries(
            (await sync.intake.checkpoint?.("shop"))?.streams ?? {},
          ).map(([stream, entry]) => [stream, entry.state]),
        ),
    };
  };
}

const oldOrders = ["product-1", "product-2", "product-3"];
const newOrders = ["id-1", "id-2", "id-3", "id-4"];
/** Its id is the same as its product: one key value under either key. */
const twin = (seen: number) => ({
  stream: "orders",
  data: { product: "twin", id: "twin", seen },
});
const allOrders = [order(1), order(2), order(3), order(4)];

async function keys(db: SqlReader, stream: string) {
  const rows = await db.query<{ record_key: string }>(
    "SELECT record_key FROM records WHERE stream = ? ORDER BY record_key",
    [stream],
  );
  return rows.map((row) => row.record_key);
}

async function saved(options?: Options) {
  const device = world(options);
  const here = await device("here");
  await here.run("first", [order(1), order(2), order(3), note(1)]);
  expect(await here.orders()).toEqual(oldOrders);
  expect((await elsewhere(device)).orders).toEqual(oldOrders);
  return { here, device };
}

/** What a new device of the person holds after its first sync. */
async function elsewhere(device: ReturnType<typeof world>) {
  const other = await device(`other-${Math.random()}`, updated);
  await other.sync.apply();
  return { orders: await other.orders(), notes: await other.notes() };
}

const modes = [
  { label: "rows shown at the end", publishWhileCollecting: false },
  { label: "rows shown while collecting", publishWhileCollecting: true },
];

describe.each(modes)(
  "a connector update that changes a published list's key ($label)",
  ({ publishWhileCollecting }) => {
    it.each([
      { label: "from the saved cursor", request: {} },
      { label: "whole", request: { wantFull: true } },
      {
        label: "from a cursor read before it began",
        request: { streams: [{ name: "orders", resumed: true }] },
      },
    ])(
      "keeps the old rows everywhere when a run reads $label, and says the list was not saved",
      async ({ request }) => {
        const { here, device } = await saved({ publishWhileCollecting });
        here.update();
        for (const [n, runId] of ["second", "third"].entries()) {
          await here.begin(runId, request);
          await here.send(runId, [...allOrders, note(n + 2)]);
          // Nor do the new rows show beside the old ones in between.
          expect(await here.orders()).toEqual(oldOrders);
          // The connector is the newest one: the person is not told to update.
          expect(await here.end(runId)).toMatchObject({
            outcome: "partial",
            coveredStreams: ["notes"],
            updateRequired: false,
          });
          await here.sync.publish();
          expect(await here.orders()).toEqual(oldOrders);
          expect(await here.cursors()).toMatchObject({
            orders: "orders first",
          });
          // The other list goes on, and every device can still read both.
          const there = await elsewhere(device);
          expect(there.orders).toEqual(oldOrders);
          expect(there.notes).toContain(`note-${n + 2}`);
        }
        expect(
          await here.db.query(
            "SELECT decision, reason FROM run_streams WHERE run_id = 'third' AND stream = 'orders'",
          ),
        ).toEqual([{ decision: "refused", reason: "key_changed" }]);
      },
    );

    it("holds only that list in the answer of a connector that reports per stream", async () => {
      const { here, device } = await saved({ publishWhileCollecting });
      here.update();
      const selectedStreams = ["orders", "notes"];
      await here.begin("second", { selectedStreams });
      await here.send("second", [...allOrders, note(2)]);
      const ended = await here.sync.intake.end("second", {
        wireDialect: "connector-end-evidence/1",
        lastBatch: 0,
        selectedStreams,
        covered: selectedStreams,
        done: { status: "succeeded" },
        errors: [],
        checkpoints: { orders: "orders second", notes: "notes second" },
        preflightExcludedStreams: [],
        detailCoverage: {},
        invalidDetailCoverageStreams: [],
        wholeStreamEvidence: [],
      });
      expect(ended).toMatchObject({
        outcome: "partial",
        updateRequired: false,
        streamStatus: { orders: "held", notes: "succeeded" },
      });
      await here.sync.publish();
      expect(await here.cursors()).toEqual({
        orders: "orders first",
        notes: "notes second",
      });
      expect((await elsewhere(device)).orders).toEqual(oldOrders);
    });

    it("keeps an old row whose key has the same value under the new key", async () => {
      const { here, device } = await saved({ publishWhileCollecting });
      await here.run("twin", [twin(1), note(1)]);
      here.update();
      await here.run("second", [twin(2), ...allOrders, note(2)]);
      expect(await here.orders()).toEqual([...oldOrders, "twin"]);
      expect((await elsewhere(device)).orders).toEqual([...oldOrders, "twin"]);
    });

    it("saves again once a newer connector is back on the old key", async () => {
      const { here, device } = await saved({ publishWhileCollecting });
      here.update();
      await here.run("second", [...allOrders, note(2)]);
      here.update(declared("3.0.0", "product"));
      const { ended } = await here.run("third", [order(4), note(3)]);
      expect(ended.outcome).toBe("succeeded");
      expect(await here.orders()).toEqual([...oldOrders, "product-4"]);
      expect((await elsewhere(device)).orders).toEqual([
        ...oldOrders,
        "product-4",
      ]);
    });
  },
);

it("keeps the old rows on a device where an earlier build accepted the new key and publish refused it", async () => {
  const { here, device } = await saved();
  await here.run("twin", [twin(1), note(1)]);
  here.update();
  // What that build's run end wrote and its publish left behind.
  await here.db.batch([
    {
      sql: "UPDATE stream_state SET primary_key = ?, profile_version = '2.0.0', floor_version = '2.0.0' WHERE stream = 'orders'",
      params: ['["id"]'],
    },
  ]);
  const { ended } = await here.run("second", [twin(2), ...allOrders, note(2)]);
  expect(ended).toMatchObject({
    outcome: "partial",
    coveredStreams: ["notes"],
    updateRequired: false,
  });
  expect(await here.orders()).toEqual([...oldOrders, "twin"]);
  expect((await elsewhere(device)).orders).toEqual([...oldOrders, "twin"]);
});

it("keeps the old rows while a run with the new key, accepted by an earlier build, still waits to publish", async () => {
  const { here, device } = await saved();
  await here.run("twin", [twin(1), note(1)]);
  await here.begin("waiting");
  await here.send("waiting", [order(5), note(1)]);
  await here.end("waiting");
  // What that build's run end wrote for a run with the new key.
  await here.db.batch([
    {
      sql: "UPDATE run_streams SET primary_key = ?, profile_version = '2.0.0' WHERE run_id = 'waiting' AND stream = 'orders'",
      params: ['["id"]'],
    },
    {
      sql: "UPDATE stream_state SET primary_key = ?, profile_version = '2.0.0', floor_version = '2.0.0' WHERE stream = 'orders'",
      params: ['["id"]'],
    },
  ]);
  here.update();
  await here.begin("second");
  await here.send("second", [twin(2), ...allOrders, note(2)]);
  expect(await here.end("second")).toMatchObject({
    outcome: "partial",
    coveredStreams: ["notes"],
  });
  expect(await here.orders()).toEqual([...oldOrders, "product-5", "twin"]);

  // A connector back on the old key is not judged by the waiting run's key.
  here.update(declared("3.0.0", "product"));
  const { ended } = await here.run("third", [order(4), note(3)]);
  expect(ended.outcome).toBe("succeeded");
  const kept = [...oldOrders, "product-4", "twin"];
  expect(await here.orders()).toEqual(kept);
  expect((await elsewhere(device)).orders).toEqual(kept);
});

describe("a connector update that changes the key of a list that was never published", () => {
  async function unpublished(options?: Options) {
    const device = world(options);
    const here = await device("here");
    await here.begin("first");
    await here.send("first", [order(1), order(2), order(3), note(1)]);
    await here.end("first");
    here.update();
    await here.begin("second");
    await here.send("second", [...allOrders, note(2)]);
    return { here, device };
  }

  it("starts the list over from a whole read", async () => {
    const { here, device } = await unpublished();
    expect((await here.end("second")).outcome).toBe("succeeded");
    await here.sync.publish();
    expect(await here.orders()).toEqual(newOrders);
    expect((await elsewhere(device)).orders).toEqual(newOrders);
  });

  it("keeps the old rows when the read was not whole", async () => {
    const { here, device } = await unpublished();
    await here.end("second", { retry: true });
    await here.sync.publish();
    expect(await here.orders()).toEqual(oldOrders);
    expect((await elsewhere(device)).orders).toEqual(oldOrders);
  });

  it("keeps the old rows when they were shown while collecting: they are sent, and every device can read them", async () => {
    const { here, device } = await unpublished({
      publishWhileCollecting: true,
    });
    await here.end("second");
    await here.sync.publish();
    expect(await here.orders()).toEqual(oldOrders);
    expect((await elsewhere(device)).orders).toEqual(oldOrders);
  });
});
