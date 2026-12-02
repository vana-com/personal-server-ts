/**
 * A source delete that was accepted while the host kept no replica history,
 * then resumed after a restart that turned replication on. Nothing may add
 * replica history for the source while that delete is pending: the delete
 * cannot erase it afterwards, and admission no longer re-checks it.
 *
 * Two kinds of delete are pending in the same way. An unswitched delete keeps
 * its intent in `source_delete_intents`, which the receiver reads. A switched
 * delete keeps its intent in the stream-sync database, which the receiver
 * cannot read; the host asks `sourceDeletesOwed` instead.
 */
import Database from "better-sqlite3";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import type { ReplicaOperation } from "@opendatalabs/personal-server-ts-core/replication/envelope";
import type { MergeContext } from "@opendatalabs/personal-server-ts-core/replication/merge-plan";
import { PdppBindingError } from "./pdpp-records-sqlite-store.js";
import { createTestReplicaSigner } from "@opendatalabs/personal-server-ts-core/replication/writer-identity.test-utils";
import type { DeclarationSnapshot } from "@opendatalabs/personal-server-ts-core/pdpp";
import type { ReplicationTimers } from "@opendatalabs/personal-server-ts-core/replication/host-driver";
import {
  clock,
  network,
  owner as hostOwner,
} from "./pdpp-replica-contract.test-utils.js";
import { REPLICA_TEST_CHAIN_ID } from "./pdpp-replica-writer-identity.test-utils.js";
import { createReplicaRecordStore } from "./pdpp-replica-canonical-port.js";
import { createReplicaReceiver } from "./pdpp-replication-receiver.js";
import { createNodeReplication } from "./pdpp-replication-host.js";
import { sourceDeleteJournal } from "./source-delete-journal.js";
import {
  CONNECTOR,
  closeWorldDrivers,
  tempDbFile,
  world,
} from "../localdb/log-world.test-utils.js";
import { openBetterSqlite3 } from "../localdb/better-sqlite3-driver.js";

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
function device(initial = declarations) {
  let known = initial;
  const db = new Database(join(scratch(), "db.sqlite"));
  const store = createReplicaRecordStore(db);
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

const upsert = (connectionId = "conn_a", counter = 20): ReplicaOperation => ({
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
  options: {
    sourceDeletesOwed?: () => boolean | Promise<boolean>;
  } = {},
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
    ...options,
  });
  if (runtime.state !== "started") throw new Error(runtime.reason);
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
  return { db, runtime, baselined, payloadCopies };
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

it("holds the first baseline across a restart until a switched delete has erased the source", async () => {
  // The real stream-sync delete, interrupted before its last step erased the
  // legacy copy. Its intent is in the stream-sync database; the replica host
  // learns of it only through `deletesOwed`, as the bootstrap passes it.
  const dbFile = tempDbFile();
  const running: { deleter?: { deletesOwed(): Promise<boolean> } } = {};
  const h = bootWithReplication({
    sourceDeletesOwed: async () =>
      (await running.deleter?.deletesOwed()) ?? false,
  });
  if (h.runtime.state !== "started") throw new Error("not started");
  const { store } = h.runtime;
  let erased = 0;
  const w = await world({
    streams: 1,
    database: () => openBetterSqlite3(dbFile),
  });
  const first = await w.device("first", {
    dbFile,
    eraseLegacy: async () => {
      if (++erased === 1)
        throw new Error("the process stopped before the erase");
      store.deleteConnection("conn");
    },
  });
  await first.begin("unpublished", { connect: true });
  await first.sync.deleter.requestConnectionDelete(CONNECTOR);
  await vi.waitFor(() => expect(erased).toBe(1));
  await first.sync.close();
  const restarted = await first.restart();
  const { deleter } = restarted.sync;
  running.deleter = deleter;
  expect(await deleter.deletesOwed()).toBe(true);

  await step(h.runtime);
  expect(h.baselined()).toBe(false);
  expect(h.payloadCopies()).toBe(0);

  await restarted.sync.deleter.resumeDeletes();
  await vi.waitFor(async () => expect(await deleter.deletesOwed()).toBe(false));
  expect(store.getRecord("conn", "messages", "a")).toBeUndefined();
  await step(h.runtime);
  expect(h.baselined()).toBe(true);
  expect(h.payloadCopies()).toBe(0);
});

it("copies the source once no delete is pending", async () => {
  const h = bootWithReplication({ sourceDeletesOwed: async () => false });
  await step(h.runtime);
  expect(h.baselined()).toBe(true);
  expect(h.payloadCopies()).toBeGreaterThan(0);
});
