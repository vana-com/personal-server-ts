/**
 * A source delete that was accepted while the host kept no replica history,
 * then resumed after a restart that turned replication on. Nothing may add
 * replica history for the source while that delete is pending: the delete
 * cannot erase it afterwards, and admission no longer re-checks it.
 *
 * Two kinds of delete are pending in the same way. An unswitched delete keeps
 * its intent in `source_delete_intents`, which the receiver reads. A switched
 * delete keeps its intent in the stream-sync database, which the Node
 * replication host checks through its switched source delete hold.
 */
import Database from "better-sqlite3";
import { createHash } from "node:crypto";
import {
  admit,
  ReplicaByteBudget,
} from "@opendatalabs/personal-server-ts-core/replication/limits";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import type { ReplicaOperation } from "@opendatalabs/personal-server-ts-core/replication/envelope";
import type { MergeContext } from "@opendatalabs/personal-server-ts-core/replication/merge-plan";
import {
  createSqliteRecordStore,
  PdppBindingError,
} from "./pdpp-records-sqlite-store.js";
import { createTestReplicaSigner } from "@opendatalabs/personal-server-ts-core/replication/writer-identity.test-utils";
import type { DeclarationSnapshot } from "@opendatalabs/personal-server-ts-core/pdpp";
import type { AccountStorageModeValue } from "@opendatalabs/personal-server-ts-core/api";
import { replicaDeclarationContext } from "@opendatalabs/personal-server-ts-core/replication/host-config";
import type { ReplicationTimers } from "@opendatalabs/personal-server-ts-core/replication/host-driver";
import {
  clock,
  network,
  owner as hostOwner,
} from "./pdpp-replica-contract.test-utils.js";
import { REPLICA_TEST_CHAIN_ID } from "./pdpp-replica-writer-identity.test-utils.js";
import { createReplicaRecordStore } from "./pdpp-replica-canonical-port.js";
import { createReplicaReceiver } from "./pdpp-replication-receiver.js";
import * as transportModule from "./pdpp-replication-transport.js";
import { createNodeReplication } from "./pdpp-replication-host.js";
import { createReplicaStagingStore } from "./pdpp-replica-staging.js";
import { sourceDeleteJournal } from "./source-delete-journal.js";
import {
  CONNECTOR,
  closeWorldDrivers,
  tempDbFile,
  world,
} from "../localdb/log-world.test-utils.js";
import { openBetterSqlite3 } from "../localdb/better-sqlite3-driver.js";
import { createSwitchedSourceDeleteHold } from "../localdb/switched-source-delete.js";

const sourceId = "https://source.invalid/declaration";
const at = "2026-10-20T00:00:00.000Z";
const binding = {
  digest: `sha256:${"a".repeat(64)}`,
  version: "1",
  stream: "messages",
  semantics: "mutable_state" as const,
  primaryKey: ["id"],
  schemaDigest: `sha256:${"b".repeat(64)}`,
};
const declarations: MergeContext["declarations"] = [
  { sourceId, binding, validateData: (data) => typeof data.id === "string" },
];
const directories: string[] = [];
const closers: (() => void)[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  await closeWorldDrivers();
  for (const close of closers.splice(0)) close();
  for (const path of directories.splice(0))
    rmSync(path, { recursive: true, force: true });
});

function scratch(): string {
  const directory = mkdtempSync(join(tmpdir(), "pdpp-source-delete-"));
  directories.push(directory);
  return directory;
}

/** A replicated device that already holds `conn_a`, with its receiver. */
function device(
  initial = declarations,
  sourceDeleteHold?: () => string | undefined,
) {
  let known = initial;
  const db = new Database(join(scratch(), "db.sqlite"));
  const store = createReplicaRecordStore(db, {
    sourceDeleteHold: () => sourceDeleteHold?.(),
  });
  closers.push(() => {
    if (db.open) store.close();
  });
  store.registerConnection({
    instance: "conn_a",
    sourceId,
    method: "collector",
    label: "A",
  });
  store.replication.beginBaseline({
    owner: "owner",
    declarations: [{ sourceId, binding }],
  });
  const receiver = createReplicaReceiver({
    db,
    store,
    owner: "owner",
    authenticate: (credential: unknown) =>
      credential === "replica-secret" ? "owner" : undefined,
    declarations: () => known,
  });
  receiver.setPendingEnabled(true);
  return {
    db,
    store,
    receiver,
    declare(entries: MergeContext["declarations"]) {
      known = entries;
    },
  };
}

const upsert = (
  connectionId = "conn_a",
  counter = 20,
): Extract<ReplicaOperation, { kind: "upsert" }> => ({
  kind: "upsert",
  owner: "owner",
  sourceId,
  connectionId,
  methodId: "collector",
  generation: 1,
  revision: { counter, writerId: "remote", operationId: `op-${counter}` },
  declaration: binding,
  recordKey: "a",
  emittedAt: at,
  data: { id: "a", text: "peer payload" },
  blobs: [],
});
const registration = (connectionId = "conn_a"): ReplicaOperation => ({
  kind: "connection-register",
  owner: "owner",
  sourceId,
  connectionId,
  methodId: "collector",
  generation: 1,
  revision: { counter: 1, writerId: "remote", operationId: "register" },
});
const envelope = (operations: ReplicaOperation[]) => ({
  format: "vana-pdpp-replica",
  version: 1,
  owner: "owner",
  batchId: "test-batch",
  operations,
});

function pendingDelete(db: Database.Database, instances = ["conn_a"]) {
  return sourceDeleteJournal(db).prepare(() => ({
    id: "delete-1",
    connector: "oura",
    sourceIds: [sourceId],
    scopes: ["oura.activity"],
    candidates: ["oura"],
    instances,
  }))!;
}

/** Every replica table that can hold a peer's payload, with its row count. */
const counts = (db: Database.Database) =>
  Object.fromEntries(
    [
      "pdpp_replica_received",
      "pdpp_replica_pending_batches",
      "pdpp_replica_copies",
      "pdpp_replica_own_writes",
      "pdpp_replica_operations",
    ].map((table) => [
      table,
      (db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number })
        .n,
    ]),
  );

const fenced = (run: () => unknown) => {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(PdppBindingError);
    expect((error as PdppBindingError).reason).toBe(
      "source_delete_in_progress",
    );
    return;
  }
  throw new Error("the write was admitted");
};

// ---------------------------------------------------------------------------
// Peer ingress while a delete is pending (unswitched journal intent)
// ---------------------------------------------------------------------------

it.each([
  ["a known connection", "conn_a"],
  // The peer names a connection this host never registered: only the
  // source id can tie it to the delete.
  ["a connection this host never registered", "conn_peer"],
])("refuses a peer import for the source of a pending delete (%s)", (_, id) => {
  const d = device();
  const before = counts(d.db);
  pendingDelete(d.db);
  fenced(() =>
    d.receiver.import({
      credential: "replica-secret",
      envelope: envelope([registration(id), upsert(id)]),
    }),
  );
  expect(counts(d.db)).toEqual(before);
  expect(d.store.getRecord("conn_a", "messages", "a")).toBeUndefined();
});

it("refuses a preview of a peer batch for the source of a pending delete", () => {
  const d = device();
  const before = counts(d.db);
  pendingDelete(d.db);
  fenced(() =>
    d.receiver.stage({
      credential: "replica-secret",
      id: "preview",
      envelope: envelope([upsert()]),
    }),
  );
  expect(counts(d.db)).toEqual(before);
});

it("refuses to stage a batch copy for the source of a pending delete", () => {
  const d = device();
  const before = counts(d.db);
  pendingDelete(d.db);
  fenced(() =>
    d.receiver.copies.stage({
      credential: "replica-secret",
      copy: {
        id: "copy",
        writer: "remote",
        batch: "copy-batch",
        sequence: 1,
        previous: null,
        envelopeDigest: `sha256:${"d".repeat(64)}`,
        envelope: envelope([upsert()]),
        fragments: [
          {
            dataHash: `0x${"1".repeat(64)}`,
            metadataHash: `0x${"2".repeat(64)}`,
          },
        ],
      } as never,
    }),
  );
  expect(counts(d.db)).toEqual(before);
});

it("does not promote a preview staged before the delete was accepted", () => {
  const d = device();
  d.receiver.stage({
    credential: "replica-secret",
    id: "preview",
    envelope: envelope([upsert()]),
  });
  const intent = pendingDelete(d.db);
  fenced(() =>
    d.receiver.promote({ credential: "replica-secret", id: "preview" }),
  );
  expect(d.store.getRecord("conn_a", "messages", "a")).toBeUndefined();
  // The fence lifts with the delete: the batch is not refused for good.
  sourceDeleteJournal(d.db).complete(intent, () => {});
  d.receiver.promote({ credential: "replica-secret", id: "preview" });
  expect(d.store.getRecord("conn_a", "messages", "a")?.data).toEqual({
    id: "a",
    text: "peer payload",
  });
});

it("does not reconcile a held operation while its source is being deleted", () => {
  // The declaration is unknown at receipt, so the operation is held.
  const d = device([]);
  d.receiver.import({
    credential: "replica-secret",
    envelope: envelope([upsert()]),
  });
  const intent = pendingDelete(d.db);
  // The declaration arrives while the delete is pending.
  d.declare(declarations);
  d.receiver.retry({ credential: "replica-secret" });
  expect(d.store.getRecord("conn_a", "messages", "a")).toBeUndefined();
  // Once the delete is over the same pass applies it: the skip was the fence.
  sourceDeleteJournal(d.db).complete(intent, () => {});
  d.receiver.retry({ credential: "replica-secret" });
  expect(d.store.getRecord("conn_a", "messages", "a")?.data).toEqual({
    id: "a",
    text: "peer payload",
  });
});

// ---------------------------------------------------------------------------
// First enable: the baseline copies canonical state into replica history
// ---------------------------------------------------------------------------

const HOST_SOURCE = "https://registry.pdpp.dev/connectors/host-test";
const hostDeclaration: DeclarationSnapshot = {
  source_id: HOST_SOURCE,
  source_kind: "connector" as DeclarationSnapshot["source_kind"],
  version: "1",
  digest: "c".repeat(64),
  streams: [
    {
      name: "messages",
      fields: ["id", "text"],
      required_fields: ["id"],
      primary_key: ["id"],
      schema: {
        type: "object",
        properties: { id: { type: "string" }, text: { type: "string" } },
        required: ["id"],
      },
    },
  ],
};
const manualTimers: ReplicationTimers = {
  now: clock.now,
  setTimeout: () => undefined,
  clearTimeout: () => {},
};

/**
 * A server that wrote `secret` for one connection with replication off, so
 * its database has no replica tables yet, and is now booted with it on.
 */
function bootWithReplication(
  options: Partial<
    Pick<
      Parameters<typeof createNodeReplication>[0],
      "switchedSourceDelete" | "logger" | "ports" | "timers"
    >
  > = {},
) {
  const net = network();
  const path = join(scratch(), "db.sqlite");
  const plain = new Database(path);
  const seed = createReplicaRecordStore(plain);
  seed.registerConnection({
    instance: "conn",
    sourceId: HOST_SOURCE,
    method: "export",
    label: "C",
  });
  seed.ingestBatch(
    [
      {
        instance: "conn",
        stream: "messages",
        key: "a",
        data: { id: "a", text: "secret" },
        emitted_at: at,
      },
    ],
    () => "mutable_state",
    () => ["id"],
    { method: "export", generation: 1 },
  );
  seed.close();
  const db = new Database(path);
  const signer = createTestReplicaSigner();
  net.roster.register(signer.address, hostOwner);
  const boot = (overrides = options) => {
    const runtime = createNodeReplication({
      db,
      owner: hostOwner,
      chainId: REPLICA_TEST_CHAIN_ID,
      declarations: [hostDeclaration],
      serverAccount: signer,
      ports: () => ({ transport: net.port, roster: net.roster.port }),
      logger: { info: () => {}, warn: () => {} },
      timers: manualTimers,
      worker: { now: clock.now },
      ...overrides,
    });
    if (runtime.state !== "started") throw new Error(runtime.reason);
    return runtime;
  };
  const runtime = boot();
  closers.push(() => {
    if (db.open) runtime.store.close();
  });
  const baselined = () =>
    db.prepare("SELECT 1 FROM pdpp_replica_settings WHERE id = 1").get() !==
    undefined;
  /** Replica operations that carry the payload. */
  const payloadCopies = () =>
    (
      db
        .prepare(
          "SELECT count(*) AS n FROM pdpp_replica_operations WHERE operation_json LIKE '%secret%'",
        )
        .get() as { n: number }
    ).n;
  return { db, runtime, baselined, payloadCopies, boot, net };
}
async function step(
  runtime: ReturnType<typeof bootWithReplication>["runtime"],
) {
  if (runtime.state !== "started") throw new Error(runtime.reason);
  clock.advance(60_000);
  runtime.driver.start();
  await runtime.driver.trigger();
  while (runtime.driver.status().stepping)
    await new Promise((resolve) => setImmediate(resolve));
}

it("does not copy a source into replica history while its unswitched delete is pending", async () => {
  const h = bootWithReplication();
  const journal = sourceDeleteJournal(h.db);
  const intent = journal.prepare(() => ({
    id: "delete-1",
    connector: "export",
    sourceIds: [HOST_SOURCE],
    scopes: ["export.messages"],
    candidates: ["export"],
    instances: ["conn"],
  }))!;
  await step(h.runtime);
  // Nothing was baselined, so nothing of the source was copied.
  expect(h.baselined()).toBe(false);
  expect(h.payloadCopies()).toBe(0);

  // The delete runs to the end (the reset erases canonical rows and
  // history), then the intent is released.
  if (h.runtime.state !== "started") throw new Error("not started");
  journal.complete(intent, () => h.runtime.store.resetConnection("conn"));
  await step(h.runtime);
  expect(h.baselined()).toBe(true);
  expect(h.payloadCopies()).toBe(0);
  expect(
    h.runtime.state === "started" &&
      h.runtime.store.getRecord("conn", "messages", "a"),
  ).toBeFalsy();
});

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

it("lets a foreground write capture while a healthy switched journal probe is pending", async () => {
  const entered = deferred();
  const finish = deferred();
  const deletesOwed = vi.fn(async () => false);
  const hold = createSwitchedSourceDeleteHold({
    mode: () => "switched",
    modeGeneration: () => 0,
    databaseFile: () => "",
    getDeleter: async () => ({ deletesOwed, resumeDeletes: async () => [] }),
  });
  const h = bootWithReplication({ switchedSourceDelete: hold });
  const write = () =>
    h.runtime.store.ingestBatch(
      [
        {
          instance: "conn",
          stream: "messages",
          key: "foreground",
          data: { id: "foreground", text: "captured during the probe" },
          emitted_at: at,
        },
      ],
      () => "mutable_state",
      () => ["id"],
      { method: "export", generation: 1 },
    );
  fenced(write);
  await step(h.runtime);
  expect(h.baselined()).toBe(true);
  deletesOwed.mockImplementationOnce(async () => {
    entered.resolve();
    await finish.promise;
    return false;
  });
  const refreshing = h.runtime.driver.trigger();
  try {
    await entered.promise;
    write();
    expect(
      h.db
        .prepare(
          "SELECT record_key FROM pdpp_replica_own_writes WHERE record_key = ?",
        )
        .get("foreground"),
    ).toEqual({ record_key: "foreground" });
  } finally {
    finish.resolve();
    await refreshing;
    await h.runtime.driver.stop(1_000);
  }
});

it("holds foreground writes after a switched journal probe fails", async () => {
  const deletesOwed = vi.fn(async () => false);
  const hold = createSwitchedSourceDeleteHold({
    mode: () => "switched",
    modeGeneration: () => 0,
    databaseFile: () => "",
    getDeleter: async () => ({ deletesOwed, resumeDeletes: async () => [] }),
  });
  const signal = new AbortController().signal;
  const h = bootWithReplication({ switchedSourceDelete: hold });
  const register = () =>
    h.runtime.store.registerConnection({
      instance: "new",
      sourceId: HOST_SOURCE,
      method: "export",
      label: "New",
    });
  await hold.refresh(signal);
  deletesOwed.mockRejectedValueOnce(new Error("journal read failed"));
  await hold.refresh(signal);
  expect(hold.reason()).toContain("journal read failed");
  fenced(register);
  await hold.refresh(signal);
  register();
});

it("requires a new journal check after an Account reset that preserves the storage mode", async () => {
  const entered = deferred();
  const finish = deferred();
  let generation = 0;
  const deletesOwed = vi.fn(async () => false);
  const hold = createSwitchedSourceDeleteHold({
    mode: () => "switched",
    modeGeneration: () => generation,
    databaseFile: () => "",
    getDeleter: async () => ({ deletesOwed, resumeDeletes: async () => [] }),
  });
  const signal = new AbortController().signal;
  await hold.refresh(signal);
  deletesOwed.mockImplementationOnce(async () => {
    entered.resolve();
    await finish.promise;
    return false;
  });
  const oldProbe = hold.refresh(signal);
  await entered.promise;
  generation++;
  expect(hold.reason()).toContain("has not been verified");
  finish.resolve();
  await oldProbe;
  expect(hold.reason()).toContain("has not been verified");
  await hold.refresh(signal);
  expect(hold.reason()).toBeUndefined();
});

/** Interrupt a real switched delete before its last cleanup and reopen its DB. */
async function interruptedSwitchedDelete(eraseLegacy: () => Promise<void>) {
  const dbFile = tempDbFile();
  let attempts = 0;
  const firstErase = deferred();
  const w = await world({
    streams: 1,
    database: () => openBetterSqlite3(dbFile),
  });
  const first = await w.device("first", {
    dbFile,
    eraseLegacy: async () => {
      if (++attempts === 1) {
        firstErase.resolve();
        throw new Error("the process stopped before the erase");
      }
      await eraseLegacy();
    },
  });
  await first.begin("unpublished", { connect: true });
  await first.sync.deleter.requestConnectionDelete(CONNECTOR);
  await firstErase.promise;
  const restarted = await first.restart();
  const { deleter } = restarted.sync;
  expect(await deleter.deletesOwed()).toBe(true);
  const hold = createSwitchedSourceDeleteHold({
    mode: () => "switched",
    modeGeneration: () => 0,
    databaseFile: () => dbFile,
    getDeleter: async () => deleter,
  });
  return { hold, restarted, attempts: () => attempts };
}

it("keeps a retained upsert and its blob out of canonical storage while a switched delete is owed", async () => {
  const finishErase = deferred();
  const deleting = await interruptedSwitchedDelete(() => finishErase.promise);
  const resume = vi.spyOn(deleting.restarted.sync.deleter, "resumeDeletes");
  // This receiver already held evidence when the delete became owed.
  let readHold: () => string | undefined = () => undefined;
  const d = device([], () => readHold());
  const credential = "replica-secret";
  const bytes = Buffer.from("peer blob");
  const blobId = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
  const blob = {
    blobId,
    sha256: blobId,
    sizeBytes: bytes.length,
    mimeType: "text/plain",
  };
  d.receiver.import({
    credential,
    envelope: envelope([
      {
        ...registration(),
        kind: "blob-claim",
        revision: { counter: 19, writerId: "remote", operationId: "claim" },
        blob,
      },
      {
        ...upsert(),
        blobs: [blob],
        data: {
          ...upsert().data,
          blob_ref: {
            blob_id: blobId,
            sha256: blobId.slice(7),
            size_bytes: bytes.length,
            mime_type: blob.mimeType,
          },
        },
      },
    ]),
    blobs: [{ blobId, bytes }],
  });
  try {
    const signal = new AbortController().signal;
    await deleting.hold.refresh(signal);
    readHold = deleting.hold.reason;
    expect(readHold()).toContain("switched source deletion is unfinished");

    d.declare(declarations);
    const page = { operations: 20, bytes: 64 * 1024 };
    expect(
      d.receiver.reconcileStep({ credential, restart: true, page }).complete,
    ).toBe(false);
    d.receiver.retry({ credential });
    expect(d.receiver.explainState({ credential })).toEqual([]);
    expect(d.store.getRecord("conn_a", "messages", "a")).toBeUndefined();
    expect(d.store.getBlobMeta(blobId)).toBeUndefined();
    expect(d.store.getBlobBytes(blobId)).toBeUndefined();

    finishErase.resolve();
    await resume.mock.results[0]!.value;
    await deleting.hold.refresh(signal);
    expect(readHold()).toBeUndefined();
    d.receiver.retry({ credential });
    expect(d.store.getRecord("conn_a", "messages", "a")?.data).toMatchObject({
      text: "peer payload",
    });
    expect(d.store.getBlobBytes(blobId)).toEqual(new Uint8Array(bytes));
  } finally {
    finishErase.resolve();
    await deleting.restarted.sync.close();
  }
});

it("fences the first replica capture between switched delete admission and intent save", async () => {
  const dbFile = tempDbFile();
  const atIntentSave = deferred();
  const saveIntent = deferred();
  const erasing = deferred();
  const finishErase = deferred();
  const w = await world({
    streams: 1,
    database: () => openBetterSqlite3(dbFile),
  });
  const local = await w.device("first", {
    dbFile,
    eraseLegacy: async () => {
      erasing.resolve();
      await finishErase.promise;
    },
  });
  await local.begin("unpublished", { connect: true });
  const { deleter } = local.sync;
  const hold = createSwitchedSourceDeleteHold({
    mode: () => "switched",
    modeGeneration: () => 0,
    databaseFile: () => dbFile,
    getDeleter: async () => deleter,
  });
  const signal = new AbortController().signal;
  await hold.refresh(signal);
  expect(hold.reason()).toBeUndefined();
  const sampledClean = deferred();
  const returnStale = deferred();
  vi.spyOn(deleter, "deletesOwed").mockImplementationOnce(async () => {
    sampledClean.resolve();
    await returnStale.promise;
    return false;
  });
  const staleProbe = hold.refresh(signal);
  await sampledClean.promise;
  const batch = local.db.batch.bind(local.db);
  vi.spyOn(local.db, "batch").mockImplementation(async (statements) => {
    if (
      statements.some(({ sql }) =>
        sql.startsWith("INSERT OR REPLACE INTO delete_intents"),
      )
    ) {
      atIntentSave.resolve();
      await saveIntent.promise;
    }
    return batch(statements);
  });

  const db = new Database(join(scratch(), "index.db"));
  closers.push(() => db.close());
  const canonical = createSqliteRecordStore(db);
  canonical.registerConnection({
    instance: "conn_a",
    sourceId,
    method: "collector",
    label: "A",
  });
  const baseline = { owner: "owner", declarations: [{ sourceId, binding }] };
  const requested = hold.requestDelete(
    () => {
      expect(hold.reason()).toContain("being planned");
      expect(
        db
          .prepare(
            "SELECT 1 FROM sqlite_master WHERE name='pdpp_replica_own_writes'",
          )
          .get(),
      ).toBeUndefined();
    },
    () => deleter.requestConnectionDelete(CONNECTOR),
  );
  try {
    await Promise.race([atIntentSave.promise, requested]);
    expect(await deleter.deletesOwed()).toBe(false);
    await hold.refresh(signal);
    const replica = createReplicaRecordStore(db, {
      sourceDeleteHold: hold.reason,
    });
    fenced(() => replica.replication.beginBaseline(baseline));
    expect(
      db.prepare("SELECT 1 FROM pdpp_replica_operations").get(),
    ).toBeUndefined();

    saveIntent.resolve();
    await requested;
    await erasing.promise;
    returnStale.resolve();
    await staleProbe;
    fenced(() => replica.replication.beginBaseline(baseline));
    await hold.refresh(signal);
    expect(hold.reason()).toContain("unfinished");
    // The erasure path is allowed while a capture of the same source is held.
    replica.deleteConnection("conn_a");
    fenced(() => replica.replication.beginBaseline(baseline));
    const settled = deleter.resumeDeletes();
    finishErase.resolve();
    await settled;
    expect(await deleter.deletesOwed()).toBe(false);
    await hold.refresh(signal);
    expect(hold.reason()).toBeUndefined();
    replica.replication.beginBaseline(baseline);
  } finally {
    saveIntent.resolve();
    finishErase.resolve();
    returnStale.resolve();
    await staleProbe;
    await requested.catch(() => undefined);
    await local.sync.close();
  }
});

it("can discard a staged download while switched deletion holds its writes", async () => {
  let held = false;
  const d = device(declarations, () =>
    held ? "switched source deletion is unfinished" : undefined,
  );
  const stage = createReplicaStagingStore({
    db: d.db,
    repositoryId: "replica-repo",
    owner: "owner",
    assertSourceWriteOpen: d.store.assertSourceWriteOpen,
  });
  const admission = admit(
    { totalBytes: 3, fragments: [{ bytes: 3 }] },
    new ReplicaByteBudget(100),
    {
      repositoryId: "replica-repo",
      owner: "owner",
      manifestDigest: "sha256:manifest",
    },
  );
  if ("kind" in admission) throw new Error("expected admission");
  const staged = stage.begin(admission);
  staged.write(Uint8Array.of(1));
  held = true;
  fenced(() => stage.begin(admission));
  fenced(() => staged.write(Uint8Array.of(2)));
  fenced(() => staged.complete());
  expect(
    d.db
      .prepare("SELECT bytes FROM pdpp_binary_chunks WHERE namespace='staging'")
      .all(),
  ).toEqual([{ bytes: Buffer.from([1]) }]);
  staged.abort();
  expect(
    d.db.prepare("SELECT 1 FROM pdpp_transport_staged_objects").get(),
  ).toBeUndefined();
  expect(
    d.db
      .prepare("SELECT 1 FROM pdpp_binary_chunks WHERE namespace='staging'")
      .get(),
  ).toBeUndefined();
});

it("holds the first baseline until a switched delete finishes, sharing one erase with a concurrent client sync", async () => {
  const eraseStarted = deferred();
  const finishErase = deferred();
  const deleting = await interruptedSwitchedDelete(async () => {
    eraseStarted.resolve();
    await finishErase.promise;
    h.runtime.store.deleteConnection("conn");
  });
  const { hold, restarted } = deleting;
  const h = bootWithReplication({ switchedSourceDelete: hold });
  // Both callers must enter the same landing while the erase is pending.
  const resume = vi.spyOn(restarted.sync.deleter, "resumeDeletes");
  try {
    await step(h.runtime);
    await eraseStarted.promise;
    expect(h.baselined()).toBe(false);
    expect(h.payloadCopies()).toBe(0);
    const read = vi.spyOn(restarted.db, "query");
    const client = restarted.sync.cycle();
    void client.catch(() => undefined);
    // The client reads the pending row, then its retry pass reads the row
    // again to resume the landing that bootstrap already started.
    await vi.waitFor(() =>
      expect(
        read.mock.calls.filter(
          ([sql]) =>
            sql === "SELECT connector FROM delete_intents ORDER BY connector",
        ).length,
      ).toBeGreaterThanOrEqual(2),
    );
    expect(resume).toHaveBeenCalledTimes(1);
    expect(deleting.attempts()).toBe(2);
    finishErase.resolve();
    await Promise.all([resume.mock.results[0]!.value, client]);
  } finally {
    finishErase.resolve();
  }
  expect(deleting.attempts()).toBe(2);
  expect(await restarted.sync.deleter.deletesOwed()).toBe(false);
  expect(h.runtime.store.getRecord("conn", "messages", "a")).toBeUndefined();
  await step(h.runtime);
  expect(h.baselined()).toBe(true);
  expect(h.payloadCopies()).toBe(0);
});

it("fences an already-baselined host's peer writes inside receiver persistence while a switched delete is owed", async () => {
  const h = bootWithReplication();
  await step(h.runtime);
  expect(h.baselined()).toBe(true);
  expect(await h.runtime.driver.stop(1_000)).toBe(true);

  const finishErase = deferred();
  const deleting = await interruptedSwitchedDelete(() => finishErase.promise);
  // Capture the real receiver and credential wired to the new host's worker.
  const workerSpy = vi.spyOn(transportModule, "createReplicaTransportWorker");
  const runtime = h.boot({ switchedSourceDelete: deleting.hold });
  const { receiver, credential } = workerSpy.mock.calls[0]![0];
  receiver.setPendingEnabled(true);
  const { current } = replicaDeclarationContext(hostOwner, [hostDeclaration]);
  const peerEnvelope = {
    ...envelope([
      {
        ...upsert(),
        owner: hostOwner,
        sourceId: HOST_SOURCE,
        connectionId: "conn",
        methodId: "export",
        declaration: current[0]!.binding,
        recordKey: "peer",
        data: { id: "peer", text: "peer payload" },
      },
    ]),
    owner: hostOwner,
  };
  const before = counts(h.db);
  const peerImport = () =>
    receiver.import({ credential, envelope: peerEnvelope });
  try {
    // Before the first probe, the receiver already fails closed.
    fenced(peerImport);
    await step(runtime);
    expect(deleting.hold.reason()).toContain(
      "switched source deletion is unfinished",
    );
    fenced(peerImport);
    fenced(() =>
      receiver.stage({ credential, id: "preview", envelope: peerEnvelope }),
    );
    expect(counts(h.db)).toEqual(before);
    expect(runtime.store.getRecord("conn", "messages", "peer")).toBeUndefined();
  } finally {
    finishErase.resolve();
    await runtime.driver.stop(1_000);
    await deleting.restarted.sync.close();
  }
});

it("rolls back transport writer rebaseline while a switched delete is owed", async () => {
  const h = bootWithReplication();
  await step(h.runtime);
  await h.runtime.driver.stop(1_000);
  h.db
    .prepare("UPDATE pdpp_transport_state SET writer='previous-writer'")
    .run();

  const finishErase = deferred();
  const deleting = await interruptedSwitchedDelete(() => finishErase.promise);
  const runtime = h.boot({ switchedSourceDelete: deleting.hold });
  try {
    await deleting.hold.refresh(new AbortController().signal);
    expect(deleting.hold.reason()).toContain("unfinished");
    const before = counts(h.db);
    const checkpoint = runtime.store.replication.getBaselineCheckpoint();
    await expect(
      runtime.worker.step({ budget: { units: 1 } }),
    ).rejects.toMatchObject({
      reason: "source_delete_in_progress",
    });
    expect(counts(h.db)).toEqual(before);
    expect(runtime.store.replication.getBaselineCheckpoint()).toBe(checkpoint);
    expect(
      h.db.prepare("SELECT writer FROM pdpp_transport_state").get(),
    ).toEqual({
      writer: "previous-writer",
    });
  } finally {
    finishErase.resolve();
    await deleting.restarted.sync.close();
  }
});

it("rechecks switched delete debt after the roster lookup and before capturing the first baseline", async () => {
  const eraseStarted = deferred();
  const finishErase = deferred();
  const deleting = await interruptedSwitchedDelete(async () => {
    eraseStarted.resolve();
    await finishErase.promise;
  });
  let mode: AccountStorageModeValue = "unknown";
  const absent = join(scratch(), "absent.sqlite");
  const hold = createSwitchedSourceDeleteHold({
    mode: () => mode,
    modeGeneration: () => 0,
    databaseFile: () => absent,
    getDeleter: async () => deleting.restarted.sync.deleter,
  });
  const h = bootWithReplication();
  // Change the account answer while the first identity lookup is in flight.
  // The old answer passed the absence check because that mode had no DB.
  const { net } = h;
  const driver = h.boot({
    switchedSourceDelete: hold,
    ports: () => ({
      transport: net.port,
      roster: {
        server: async (address, call) => {
          mode = "switched";
          return net.roster.port.server(address, call);
        },
      },
    }),
  }).driver;
  try {
    driver.start();
    await driver.trigger();
    expect(h.baselined()).toBe(false);
    expect(h.payloadCopies()).toBe(0);
    await eraseStarted.promise;
  } finally {
    finishErase.resolve();
    await driver.stop(1_000);
    await deleting.restarted.sync.close();
  }
});

it("stops the replication driver while a switched delete status check is pending", async () => {
  const entered = deferred();
  const probe = new Promise<never>(() => {});
  const h = bootWithReplication({
    switchedSourceDelete: createSwitchedSourceDeleteHold({
      mode: () => "switched",
      modeGeneration: () => 0,
      databaseFile: () => "",
      getDeleter: () => {
        entered.resolve();
        return probe;
      },
    }),
  });
  h.runtime.driver.start();
  await entered.promise;
  expect(h.runtime.driver.status().stepping).toBe(true);
  expect(await h.runtime.driver.stop(1_000)).toBe(true);
  expect(h.runtime.driver.status()).toMatchObject({
    state: "stopped",
    stepping: false,
  });
  expect(h.runtime.driver.status().nextWakeAt).toBeUndefined();
  expect(h.baselined()).toBe(false);
});

it("rate-limits the reason and age of a persistent delete hold", async () => {
  const dbFile = join(scratch(), "stream-sync.sqlite");
  writeFileSync(dbFile, "");
  const warn = vi.fn();
  const h = bootWithReplication({
    logger: { info: vi.fn(), warn },
    switchedSourceDelete: createSwitchedSourceDeleteHold({
      mode: () => "unknown",
      modeGeneration: () => undefined,
      databaseFile: () => dbFile,
      getDeleter: () => {
        throw new Error("mode is unknown");
      },
    }),
  });
  const { driver } = h.runtime;
  driver.start();
  await driver.trigger();
  while (driver.status().stepping)
    await new Promise((resolve) => setImmediate(resolve));
  expect(warn).toHaveBeenCalledTimes(1);
  expect(warn).toHaveBeenLastCalledWith(
    {
      reason:
        "account storage mode is unknown and the stream-sync database exists",
      heldMs: 0,
    },
    "Replication is waiting for source deletion",
  );
  clock.advance(5_000);
  await driver.trigger();
  expect(warn).toHaveBeenCalledTimes(1);
  clock.advance(55_000);
  await driver.trigger();
  expect(warn).toHaveBeenCalledTimes(2);
  expect(warn.mock.lastCall?.[0]).toMatchObject({ heldMs: 60_000 });
  expect(h.baselined()).toBe(false);
  expect(await driver.stop(1_000)).toBe(true);
});

it("copies the source once no delete is pending", async () => {
  const h = bootWithReplication();
  await step(h.runtime);
  expect(h.baselined()).toBe(true);
  expect(h.payloadCopies()).toBeGreaterThan(0);
});
