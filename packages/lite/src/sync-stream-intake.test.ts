import { testStampClock } from "../../core/src/test-utils/stamp-clock.js";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { endRequest } from "@opendatalabs/personal-server-ts-core/test-utils";
import { privateKeyToAccount } from "viem/accounts";
import {
  createOwnerKeyring,
  signOwnerMasterKey,
} from "@opendatalabs/personal-server-ts-core/keys";
import {
  createLocalSync,
  openLocalDb,
  connectionQueue,
  type SqlDriver,
} from "@opendatalabs/personal-server-ts-core/localdb";
import {
  createMemoryStreamSyncRegistry,
  createMemoryStreamSyncBlobs,
  createStreamSyncKeyPorts,
  streamSyncNetwork,
  type RawEndV1,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { openBetterSqlite3 } from "../../server/src/localdb/better-sqlite3-driver.js";
import {
  createMemoryPsLiteStateStore,
  createMemoryPsLiteStorage,
} from "./test-support/memory.js";
import { loadOrCreatePsLiteServerIdentity } from "./state.js";
import { createPsLiteSyncManager } from "./sync.js";
const account = privateKeyToAccount(`0x${"12".repeat(32)}`);
let signature: `0x${string}`;
beforeAll(async () => {
  signature = await signOwnerMasterKey(account);
});
const managers: Awaited<ReturnType<typeof createPsLiteSyncManager>>[] = [];
const drivers: SqlDriver[] = [];
afterEach(async () => {
  for (const manager of managers.splice(0)) {
    await manager.syncManager.stop();
    await manager.closeStreamSync();
  }
  for (const db of drivers.splice(0)) await db.close();
  vi.unstubAllGlobals();
});
const declaration = {
  connector: "fixture",
  version: "1",
  streams: [
    {
      name: "items",
      semantics: "mutable_state" as const,
      primaryKey: ["id"],
      coverageStrategy: "full_inventory" as const,
    },
  ],
};
const id = "pdpp.fixture~";
async function fixture(
  mode: () => "unknown" | "unswitched" | "switched" = () => "switched",
  available = true,
  streams = declaration.streams,
) {
  const registry = createMemoryStreamSyncRegistry(),
    blobs = createMemoryStreamSyncBlobs();
  const stateStore = createMemoryPsLiteStateStore();
  const identity = await loadOrCreatePsLiteServerIdentity({
    store: stateStore,
    ownerSignature: signature,
  });
  const openDriver = vi.fn(async () =>
    available ? openBetterSqlite3(":memory:") : null,
  );
  const config = ServerConfigSchema.parse({});
  const artifact = { ...declaration, streams };
  const lite = await createPsLiteSyncManager({
    config,
    autoStartSync: false,
    localDb: { openDriver },
    accountStorageMode: { owner: account.address, read: mode },
    streamSyncStampClock: testStampClock(() => Date.now()),
    streamSyncRegistry: registry,
    streamSyncBlobs: blobs,
    streamSyncDeclarations: () => artifact,
    stateStore,
    storage: createMemoryPsLiteStorage(),
    ownerSignature: signature,
    serverAccount: identity.account,
    ownerSyncSigner: {
      address: account.address,
      signMessage: (message) => account.signMessage({ message }),
      signAddData: async () => "0x00",
      signLineageAttestation: async () => "0x00",
    },
    gateway: { getServer: vi.fn() } as never,
    dataPointFeed: {
      getDataPoint: async () => null,
      listDataPointsByOwner: async () => ({ dataPoints: [], cursor: null }),
    },
  });
  managers.push(lite);
  const db = await openLocalDb(openBetterSqlite3(":memory:"), {
    owner: account.address,
    network: streamSyncNetwork(config.gateway),
    deviceId: "node",
  });
  drivers.push(db);
  const node = createLocalSync(
    {
      db,
      queue: connectionQueue(),
      ownerAddress: account.address,
      registry,
      blobs,
      keys: createStreamSyncKeyPorts(
        createOwnerKeyring({ legacySignature: signature }),
      ),
      signer: { signAddData: async () => "0x00" },
      logger: { info: vi.fn(), warn: vi.fn() },
      stampClock: testStampClock(() => 2000),
      now: () => 2000,
      newOp: () => crypto.randomUUID(),
    },
    {
      resolveArtifact: () => artifact,
    },
  );
  return { lite, node, openDriver };
}
const request = (observedAt: number) => ({
  connector: "fixture",
  artifactDigest: "fixture",
  join: true,
  owner: { address: account.address, leaseId: null },
  source_account: { kind: "fixture", id: "one" },
  observedAt,
});
const emptyEnd: RawEndV1 = {
  wireDialect: "connector-end-evidence/1",
  lastBatch: -1,
  selectedStreams: ["items"],
  covered: ["items"],
  done: { status: "succeeded", recordsEmitted: 0 },
  errors: [],
  checkpoints: {},
  preflightExcludedStreams: [],
  detailCoverage: {},
  invalidDetailCoverageStreams: [],
  wholeStreamEvidence: [
    {
      stream: "items",
      report: {
        state_stream: "items",
        considered: 0,
        covered: 0,
        required_keys: [],
        hydrated_keys: [],
      },
    },
  ],
};

async function readRecords(
  lite: Awaited<ReturnType<typeof createPsLiteSyncManager>>,
) {
  const decision = await lite.streamSyncRead!.resolve({
    scope: "pdpp.fixture.items",
    connection: null,
    cursor: null,
    legacyFile: false,
    isOwnerView: true,
    requireComplete: true,
  });
  if (decision.kind !== "view")
    throw new Error(`Expected a published stream view, got ${decision.kind}`);
  return (await new Response(decision.body).json()).data.records;
}

async function collect(
  intake: NonNullable<
    Awaited<ReturnType<typeof createPsLiteSyncManager>>["streamSyncIntake"]
  >,
  run: string,
  key: string,
  o: number,
) {
  await intake.begin(run, request(o));
  await intake.batch(run, {
    batch: 0,
    records: [{ stream: "items", data: { id: key, value: o } }],
  });
  await intake.end(
    run,
    endRequest({ lastBatch: 0, live: ["items"], provenFullStreams: ["items"] }),
  );
}
describe("verified empty full inventories", () => {
  it("refuses a proofless empty collection and keeps the stored records", async () => {
    const { lite } = await fixture();
    const intake = lite.streamSyncIntake!;
    await collect(intake, "stored", "old-item", 1000);
    await lite.syncManager.trigger();

    await intake.begin("proofless", {
      ...request(2000),
      selectedStreams: emptyEnd.selectedStreams,
    });
    expect(
      await intake.end("proofless", { ...emptyEnd, wholeStreamEvidence: [] }),
    ).toMatchObject({
      result: "aborted",
      outcome: "failed",
      unconfirmed: true,
      coveredStreams: [],
      provenFullStreams: [],
    });
    await lite.syncManager.trigger();
    expect(await intake.publicationStatus("proofless")).toMatchObject({
      state: "unknown",
      reason: "no_accepted_streams",
      streams: [{ name: "items", state: "superseded" }],
    });
    expect(await readRecords(lite)).toEqual([{ id: "old-item", value: 1000 }]);
  });

  it("queues the first empty collection and lists its published zero-record stream", async () => {
    const { lite } = await fixture();
    const intake = lite.streamSyncIntake!;
    // A host that does not say which account it read: its empty read is still
    // published.
    const { source_account: _account, ...unnamed } = request(1000);
    await intake.begin("first-empty", {
      ...unnamed,
      selectedStreams: emptyEnd.selectedStreams,
    });
    expect(await intake.end("first-empty", emptyEnd)).toMatchObject({
      result: "queued",
      outcome: "succeeded",
      coveredStreams: ["items"],
      provenFullStreams: ["items"],
    });
    expect(await intake.publicationStatus("first-empty")).toMatchObject({
      state: "pending",
    });
    await lite.syncManager.trigger();
    expect(await intake.publicationStatus("first-empty")).toMatchObject({
      state: "published",
      streams: [{ name: "items", state: "published" }],
    });
    expect(await readRecords(lite)).toEqual([]);
    expect(
      await lite.streamSyncRead!.listScopes!({ canRead: () => true }),
    ).toMatchObject([{ scope: "pdpp.fixture.items", records: 0 }]);
  });

  it("queues a verified empty replacement of a stored record", async () => {
    const { lite } = await fixture();
    const intake = lite.streamSyncIntake!;
    await collect(intake, "stored", "old-item", 1000);
    await lite.syncManager.trigger();
    expect(await readRecords(lite)).toEqual([{ id: "old-item", value: 1000 }]);

    await intake.begin("replace-empty", {
      ...request(2000),
      selectedStreams: emptyEnd.selectedStreams,
    });
    expect(await intake.end("replace-empty", emptyEnd)).toMatchObject({
      result: "queued",
      provenFullStreams: ["items"],
    });
    await lite.syncManager.trigger();
    expect(await intake.publicationStatus("replace-empty")).toMatchObject({
      state: "published",
    });
    expect(await readRecords(lite)).toEqual([]);
  });

  it.each([false, true])(
    "publishes confirmed streams beside a held stream (nonempty sibling: %s)",
    async (withNotes) => {
      const items = declaration.streams[0]!;
      const { lite } = await fixture(undefined, true, [
        items,
        { ...items, name: "held" },
        { ...items, name: "notes" },
      ]);
      const intake = lite.streamSyncIntake!;
      const covered = withNotes ? ["items", "notes"] : ["items"];
      const selectedStreams = [...covered, "held"];
      await intake.begin("partial-empty", {
        ...request(1000),
        selectedStreams,
      });
      if (withNotes)
        await intake.batch("partial-empty", {
          batch: 0,
          records: [{ stream: "notes", data: { id: "n1" } }],
        });
      expect(
        await intake.end("partial-empty", {
          ...emptyEnd,
          lastBatch: withNotes ? 0 : -1,
          selectedStreams,
          covered,
          done: { status: "succeeded", recordsEmitted: withNotes ? 1 : 0 },
        }),
      ).toMatchObject({
        result: "queued",
        outcome: "partial",
        coveredStreams: covered,
        provenFullStreams: ["items"],
        streamStatus: { items: "succeeded", held: "held" },
      });
      await lite.syncManager.trigger();
      expect(await intake.publicationStatus("partial-empty")).toMatchObject({
        streams: expect.arrayContaining(
          covered.map((name) => ({
            name,
            state: "published",
            publication: expect.any(Object),
          })),
        ),
      });
      expect(await readRecords(lite)).toEqual([]);
      expect(
        await lite.streamSyncRead!.listScopes!({
          canRead: () => true,
          includeIncomplete: withNotes,
        }),
      ).toMatchObject(
        covered.map((stream) => ({
          scope: `pdpp.fixture.${stream}`,
          records: stream === "items" ? 0 : 1,
        })),
      );
    },
  );

  it("preserves a peer's publication when an empty replacement has a stale basis", async () => {
    const { lite, node } = await fixture();
    const intake = lite.streamSyncIntake!;
    await collect(intake, "stored", "old-item", 1000);
    await lite.syncManager.trigger();

    await intake.begin("stale-empty", {
      ...request(3000),
      selectedStreams: emptyEnd.selectedStreams,
    });
    // The peer's row is older than the empty collection's stamp. It would
    // be erased if the empty collection could replace the peer's head.
    await collect(node.intake, "peer", "peer-item", 2000);
    await node.cycle();
    expect(await node.intake.publicationStatus("peer")).toMatchObject({
      state: "published",
    });

    const end = await intake.end("stale-empty", emptyEnd);
    await lite.syncManager.trigger();
    // The stale empty read drops nothing, and Node never listed Lite's record
    // itself, so its read does not drop that one either.
    expect(await readRecords(lite)).toEqual([
      { id: "old-item", value: 1000 },
      { id: "peer-item", value: 2000 },
    ]);
    expect(end).toMatchObject({
      result: "queued",
      provenFullStreams: ["items"],
    });
  });
});

describe("Lite database intake", () => {
  it("uses the same model in both directions across Lite and Node", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => {
        throw new Error("unexpected legacy or gateway fetch");
      }),
    );
    const { lite, node } = await fixture();
    await collect(lite.streamSyncIntake!, "lite-run", "from-lite", 1000);
    await lite.syncManager.trigger();
    await node.apply();
    expect(
      (
        await node.query.listRecords({ connectionId: id, stream: "items" })
      ).records.map((r) => JSON.parse(r.body)),
    ).toEqual([{ id: "from-lite", value: 1000 }]);
    await collect(node.intake, "node-run", "from-node", 2000);
    await node.cycle();
    await (await lite.getLocalSync()).apply();
    const decision = await lite.streamSyncRead!.resolve({
      scope: "pdpp.fixture.items",
      connection: null,
      cursor: null,
      legacyFile: false,
      isOwnerView: true,
    } as never);
    expect(decision.kind).toBe("view");
    // Node never listed Lite's record itself, so its read does not drop it.
    expect(
      (
        await (
          await lite.getLocalSync()
        ).query.listRecords({ connectionId: id, stream: "items" })
      ).records.map((r) => JSON.parse(r.body)),
    ).toEqual([
      { id: "from-lite", value: 1000 },
      { id: "from-node", value: 2000 },
    ]);
  });
  it("a run that ends wakes the sync manager so publish does not wait for the poll", async () => {
    const { lite } = await fixture();
    // Not `notifyNewData`: its trailing timer would hold a run's changes back
    // by the debounce after the run has ended.
    const wake = vi.spyOn(lite.syncManager, "notifyRecordsCommitted");
    const debounced = vi.spyOn(lite.syncManager, "notifyNewData");
    await collect(lite.streamSyncIntake!, "lite-wake", "item", 1000);
    expect(wake).toHaveBeenCalled();
    expect(debounced).not.toHaveBeenCalled();
  });
  it("a subscriber taken before the database opens hears the first local run, with no sync manager running", async () => {
    let mode: "unknown" | "unswitched" | "switched" = "unknown";
    const { lite, openDriver } = await fixture(() => mode);
    const heard: string[][] = [];
    lite.viewChanges.subscribe((change) =>
      heard.push([...change.connectionIds]),
    );
    expect(openDriver).not.toHaveBeenCalled();
    mode = "switched";
    await collect(lite.streamSyncIntake!, "lite-first", "first", 1000);
    await lite.viewChanges.settled();
    expect(heard.length).toBeGreaterThan(0);
    expect(new Set(heard.flat())).toEqual(new Set([id]));
  });
  it("a subscriber hears an apply from the sync manager, an idle cycle is silent, and unsubscribe stops delivery", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => {
        throw new Error("unexpected legacy or gateway fetch");
      }),
    );
    const { lite, node } = await fixture();
    await lite.getLocalSync();
    const heard: string[][] = [];
    const unsubscribe = lite.viewChanges.subscribe((change) =>
      heard.push([...change.connectionIds]),
    );
    await collect(node.intake, "node-run", "from-node", 2000);
    await node.cycle();
    await lite.syncManager.trigger();
    await lite.viewChanges.settled();
    expect(heard.length).toBeGreaterThan(0);
    expect(new Set(heard.flat())).toEqual(new Set([id]));
    const applied = heard.length;
    await lite.syncManager.trigger(); // nothing changed anywhere
    await lite.viewChanges.settled();
    expect(heard).toHaveLength(applied);
    unsubscribe();
    await collect(node.intake, "node-run-2", "again", 3000);
    await node.cycle();
    await lite.syncManager.trigger();
    await lite.viewChanges.settled();
    expect(heard).toHaveLength(applied);
  });
  it("unknown and explicit Off never open a database or fall back to writer files", async () => {
    let mode: "unknown" | "unswitched" | "switched" = "unknown";
    const { lite, openDriver } = await fixture(() => mode);
    await expect(
      lite.streamSyncIntake!.begin("blocked", request(1000)),
    ).rejects.toMatchObject({ errorCode: "ACCOUNT_MODE_UNKNOWN" });
    expect(openDriver).not.toHaveBeenCalled();
    mode = "unswitched";
    await expect(lite.getLocalSync()).rejects.toMatchObject({
      errorCode: "STREAM_SYNC_NOT_ENABLED",
    });
    expect(openDriver).not.toHaveBeenCalled();
    mode = "switched";
    await expect(lite.getLocalSync()).resolves.toBeDefined();
    expect(openDriver).toHaveBeenCalledTimes(1);
    expect("streamSyncWriter" in lite).toBe(false);
  });
  it("fails closed when the host has no SQLite driver", async () => {
    const { lite, openDriver } = await fixture(() => "switched", false);
    expect(openDriver).toHaveBeenCalledTimes(1);
    await expect(
      lite.streamSyncRead!.resolve({} as never),
    ).rejects.toMatchObject({ errorCode: "STREAM_READ_UNAVAILABLE" });
  });
});
