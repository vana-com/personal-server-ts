// A connector update can change how a list identifies its records (its primary
// key). Rows under the old key cannot be matched to rows under the new one, so
// the list starts over, and only a run that read it whole may do that. Every
// other run leaves the old rows, here and on the person's other devices, and
// the next run reads the list whole.

import Database from "better-sqlite3";
import { describe, expect, it, vi } from "vitest";
import type { IntakeDeclarations } from "../stream-sync/intake.js";
import {
  createMemoryStreamSyncBlobs,
  createMemoryStreamSyncRegistry,
} from "../stream-sync/index.js";
import { endRequest } from "../test-utils/run-end.js";
import { testStampClock } from "../test-utils/stamp-clock.js";
import type { SqlStatement, SqlValue } from "./driver.js";
import { openLocalDb } from "./open.js";
import { connectionQueue } from "./queue.js";
import { createLocalSync } from "./sync.js";

const owner = `0x${"11".repeat(20)}` as const;

/** The orders list is known by `product`, then by `id`; notes never change. */
const declared = (
  version: string,
  key: string,
  ordersParents?: readonly string[],
): IntakeDeclarations => ({
  connector: "shop",
  version,
  streams: [
    {
      name: "orders",
      semantics: "mutable_state",
      primaryKey: [key],
      coverageStrategy: "checkpoint_window",
      ...(ordersParents ? { stateParents: ordersParents } : {}),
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

type Options = { publishWhileCollecting?: boolean; partTargetBytes?: number };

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
      async orders() {
        const rows = await db.query<{ record_key: string }>(
          "SELECT record_key FROM records WHERE stream = 'orders' ORDER BY record_key",
        );
        return rows.map((row) => row.record_key);
      },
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
const allOrders = [order(1), order(2), order(3), order(4)];
const resumed = { streams: [{ name: "orders", resumed: true }] };

async function saved(options?: Options) {
  const device = world(options);
  const here = await device("here");
  await here.run("first", [order(1), order(2), order(3), note(1)]);
  expect(await here.orders()).toEqual(oldOrders);
  /** What another device of the person holds after a sync. */
  const elsewhere = async () => {
    const other = await device(`other-${Math.random()}`, updated);
    await other.sync.apply();
    return other.orders();
  };
  expect(await elsewhere()).toEqual(oldOrders);
  return { here, elsewhere, device };
}

describe.each([
  { label: "rows shown at the end", publishWhileCollecting: false },
  { label: "rows shown while collecting", publishWhileCollecting: true },
])(
  "a connector update that changes a list's key ($label)",
  ({ publishWhileCollecting }) => {
    it("reads that list whole, keeps the others incremental, and saves the new rows everywhere", async () => {
      const { here, elsewhere } = await saved({ publishWhileCollecting });
      here.update();
      const { begun, ended } = await here.run("second", [
        ...allOrders,
        note(2),
      ]);
      expect(begun.streams.map(({ name, mode }) => [name, mode])).toEqual([
        ["orders", "full_refresh"],
        ["notes", "incremental"],
      ]);
      expect(begun.start.state).toEqual({ notes: "notes first" });
      expect(ended).toMatchObject({
        outcome: "succeeded",
        updateRequired: false,
      });
      expect(await here.orders()).toEqual(newOrders);
      expect(await elsewhere()).toEqual(newOrders);
      // It is over after one whole read.
      const next = await here.run("third", [order(5), note(3)]);
      expect(next.begun.streams[0]!.mode).toBe("incremental");
      expect(next.begun.start.state).toEqual({
        orders: "orders second",
        notes: "notes second",
      });
      expect(await here.orders()).toEqual([...newOrders, "id-5"]);
      expect(await elsewhere()).toEqual([...newOrders, "id-5"]);
    });

    it("keeps the old rows when a run resumed from the old cursor, and has the next one read whole", async () => {
      const { here, elsewhere } = await saved({ publishWhileCollecting });
      here.update();
      expect(await here.cursors()).toMatchObject({ orders: "orders first" });
      const { ended } = await here.run("second", [order(4), note(2)], resumed);
      // The person is not told to update: the connector is the newest one.
      expect(ended).toMatchObject({
        outcome: "partial",
        coveredStreams: ["notes"],
        updateRequired: false,
      });
      expect(await here.orders()).toEqual(oldOrders);
      expect(await elsewhere()).toEqual(oldOrders);
      // The old cursor is not handed out again; the other list's is.
      expect(await here.cursors()).toEqual({ notes: "notes second" });
      // A run that resumes all the same changes nothing, however often.
      await here.run("again", [order(4), note(2)], resumed);
      expect(await here.orders()).toEqual(oldOrders);
      expect(await here.cursors()).toEqual({ notes: "notes again" });
      await here.run("whole", [...allOrders, note(2)]);
      expect(await here.orders()).toEqual(newOrders);
      expect(await elsewhere()).toEqual(newOrders);
      expect(await here.cursors()).toMatchObject({ orders: "orders whole" });
    });

    it.each([
      {
        label: "failed",
        request: { finish: "failed_done_upsert_only" as const },
      },
      {
        label: "stopped part of the way",
        request: { live: ["notes"], observe: { orders: { otherSkip: true } } },
      },
      { label: "has to be tried again", request: { retry: true } },
    ])("keeps the old rows when the whole read $label", async ({ request }) => {
      const { here, elsewhere } = await saved({ publishWhileCollecting });
      here.update();
      await here.begin("second");
      await here.send("second", [order(1), note(2)]);
      // Nothing of the half read list shows beside the old rows.
      expect(await here.orders()).toEqual(oldOrders);
      await here.end("second", request);
      await here.sync.publish();
      expect(await here.orders()).toEqual(oldOrders);
      expect(await elsewhere()).toEqual(oldOrders);
      const { begun } = await here.run("third", [...allOrders, note(2)]);
      expect(begun.streams[0]!.mode).toBe("full_refresh");
      expect(await here.orders()).toEqual(newOrders);
      expect(await elsewhere()).toEqual(newOrders);
    });

    it("publishes a whole read and the incremental run after it together", async () => {
      const { here, elsewhere } = await saved({ publishWhileCollecting });
      here.update();
      await here.begin("second");
      await here.send("second", [...allOrders, note(2)]);
      await here.end("second");
      const { begun } = await here.run("third", [order(5), note(3)]);
      expect(begun.streams[0]!.mode).toBe("incremental");
      expect(await here.orders()).toEqual([...newOrders, "id-5"]);
      expect(await elsewhere()).toEqual([...newOrders, "id-5"]);
    });
  },
);

it("replaces the old rows of a list too large to publish at once", async () => {
  const { here, elsewhere } = await saved({ partTargetBytes: 2_048 });
  here.update();
  const many = Array.from({ length: 40 }, (_, n) => ({
    stream: "orders",
    data: { ...order(n + 1).data, text: "x".repeat(200) },
  }));
  await here.run("second", [...many, note(2)]);
  await here.sync.publish();
  const keys = many.map(({ data }) => data.id).sort();
  expect(await here.orders()).toEqual(keys);
  expect(await elsewhere()).toEqual(keys);
});

describe("the way out of a refused key change", () => {
  it("reads the parents of the changed list whole too", async () => {
    const { here } = await saved();
    here.update(declared("2.0.0", "id", ["notes"]));
    const begun = await here.begin("second");
    expect(begun.streams.map(({ mode }) => mode)).toEqual([
      "full_refresh",
      "full_refresh",
    ]);
    expect(begun.start.state).toBeNull();
  });

  it("recovers a device on which an earlier build refused every run of the list", async () => {
    const { here, elsewhere } = await saved();
    here.update();
    // The earlier build's run end wrote the new key, version and floor, moved
    // the cursor, and publish then refused the run.
    await here.db.batch([
      {
        sql: "UPDATE stream_state SET primary_key = ?, profile_version = '2.0.0', floor_version = '2.0.0', cursor_version = '2.0.0' WHERE stream = 'orders'",
        params: ['["id"]'],
      },
    ]);
    const { begun } = await here.run("second", [...allOrders, note(2)]);
    expect(begun.streams[0]!.mode).toBe("full_refresh");
    expect(await here.orders()).toEqual(newOrders);
    expect(await elsewhere()).toEqual(newOrders);
  });

  it("corrects the answer of a run refused at publish, and the next run reads whole", async () => {
    const { here, elsewhere } = await saved();
    here.update();
    await here.begin("second");
    await here.send("second", [order(4), note(2)]);
    const ended = await here.end("second");
    expect(ended.coveredStreams).toEqual(["notes", "orders"]);
    // As an earlier build left it: accepted at end, not a whole read, and
    // still waiting to publish when this build starts.
    await here.db.batch([
      {
        sql: "UPDATE run_streams SET full_read = 0 WHERE run_id = 'second' AND stream = 'orders'",
      },
    ]);
    await here.sync.publish();
    expect(await here.orders()).toEqual(oldOrders);
    expect(await elsewhere()).toEqual(oldOrders);
    expect(await here.end("second")).toMatchObject({
      outcome: "partial",
      coveredStreams: ["notes"],
      updateRequired: false,
    });
    const { begun } = await here.run("third", [...allOrders, note(3)]);
    expect(begun.streams[0]!.mode).toBe("full_refresh");
    expect(await here.orders()).toEqual(newOrders);
    expect(await elsewhere()).toEqual(newOrders);
  });
});
