import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
import type * as LegacyConnectionLink from "../../../core/src/localdb/connection-link.js";
import type * as LegacyQuery from "../../../core/src/localdb/query.js";
import type { openLocalDb } from "../../../core/src/localdb/open.js";
import { createHash } from "node:crypto";
import { afterEach, expect, it, vi } from "vitest";
import {
  createMemoryRecordStore,
  createStreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import type { LocalSync } from "../../../core/src/localdb/sync.js";
import type { PdppTokenContext } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import {
  decodeCursor,
  encodeCursor,
} from "../../../core/src/storage/pdpp-records/cursor.js";
import { pdppRecordsRoutes } from "../../../core/src/pdpp-http/pdpp-records.js";
import { readAttempt } from "../../../core/src/localdb/log-attempt.js";
import { legacyCursorBasis } from "../../../core/src/localdb/log-cutover-cursors.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import type { LocalSyncDeps } from "../../../core/src/localdb/deps.js";
import type { LegacyCutoverBasis } from "../../../core/src/localdb/log-cutover-reads.js";
import type {
  StreamLogAcceptance,
  StreamLogAttempt,
} from "../../../core/src/localdb/log-replication-evidence.js";
import type { StreamLogMetadata } from "../../../core/src/stream-sync/log-metadata.js";
import {
  AmbiguousRegistryReplyError,
  RegistryBatchLockLimitError,
  RegistryScopeRetiredError,
} from "../../../core/src/stream-sync/ports.js";
import {
  closeWorldDrivers,
  CONTROL,
  CONNECTOR,
  LOG,
  OWNER,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

import { suppressOwnerRecord } from "../../../core/src/localdb/log-owner-suppression.js";
import { grantBlobStore } from "./grant-blobs.js";

afterEach(closeWorldDrivers);

async function fixture() {
  const w = await world({ streams: 1 });
  const objects = new Map<string, Uint8Array>();
  const attempts: StreamLogAttempt[] = [];
  const receipts = new Map<number, StreamLogAcceptance>();
  const interrupts = new Set<number>();
  /** Positions whose submission never reaches the Gateway (a crash before send). */
  const drops = new Set<number>();
  /** Positions the Gateway refuses with 422 batch_lock_limit. */
  const lockLimited = new Set<number>();
  /** A one-shot head another device has already moved past our predecessor. */
  const movedHead: { position?: number } = {};
  const awaitingFinality = new Set<number>();
  const cutover: NonNullable<LocalSyncDeps["cutover"]> = {
    replication: {
      environment: "test",
      custody: (lifetime) => ({
        async create(ref, bytes) {
          const key = `${lifetime}/${ref.cipherSha256}`;
          const old = objects.get(key);
          if (old) expect(old).toEqual(bytes);
          else objects.set(key, bytes);
        },
        async get(ref) {
          return objects.get(`${lifetime}/${ref.cipherSha256}`) ?? null;
        },
      }),
      async readSlot({ scope, position }) {
        const receipt = receipts.get(position);
        if (receipt?.scope !== scope) return { kind: "absent" };
        return {
          kind: "receipt",
          receipt,
          metadata: attempts
            .find((a) => a.attemptId === receipt.attemptId)
            ?.request.rows.find((row) => row.scope === scope)?.metadata,
        };
      },
      async readHead(scope) {
        const top = [...receipts.values()]
          .filter((receipt) => receipt.scope === scope)
          .sort((a, b) => b.position - a.position)[0];
        const moved = movedHead.position;
        delete movedHead.position;
        const member = top?.members.find((row) => row.scope === scope);
        const zero = `0x${"00".repeat(32)}`;
        return {
          kind: "head",
          head: {
            owner: OWNER,
            scope,
            position: moved ?? top?.position ?? 0,
            dataHash: member?.dataHash ?? zero,
            metadataHash: member?.metadataHash ?? zero,
            attemptId:
              moved === undefined
                ? (top?.attemptId ?? null)
                : `0x${"77".repeat(32)}`,
            state: top ? "finalized" : "absent",
            issuedAt: Date.now(),
          },
        };
      },
      async verifyReceipt(receipt) {
        return receipt.signature === "0xface";
      },
      async verifyFinality(receipt) {
        return (
          !awaitingFinality.has(receipt.position) &&
          receipt.disposition?.block.number === receipt.position
        );
      },
      async writerAuthority() {
        return "current";
      },
      writer: {
        async canSubmit() {
          return true;
        },
        async submit(attempt) {
          if (lockLimited.delete(attempt.position))
            throw new RegistryBatchLockLimitError(30, 24);
          if (drops.delete(attempt.position))
            throw new AmbiguousRegistryReplyError("lost before the Gateway");
          attempts.push(attempt);
          expect(receipts.has(attempt.position)).toBe(false);
          for (const row of attempt.request.rows)
            w.gateway.write(row.scope, row);
          receipts.set(attempt.position, {
            ...attempt,
            environment: "test",
            acceptedAt: 1000,
            writer: OWNER,
            signature: "0xface",
            disposition: {
              kind: "finalized",
              block: { number: attempt.position, hash: "0xface" },
              signature: "0xface",
            },
            members: attempt.request.rows.map((row) => ({
              scope: row.scope,
              position: Number(row.expectedVersion),
              dataHash: row.dataHash,
              metadataHash: row.metadataHash,
            })),
          });
          if (interrupts.delete(attempt.position))
            throw new AmbiguousRegistryReplyError(
              "reply lost after acceptance",
            );
        },
      },
    },
    reads: {
      async legacyBasis(scope) {
        const row = w.gateway.versions.get(scope)?.at(-1);
        return row
          ? {
              scope,
              position: w.gateway.rowsOf(scope),
              dataHash: row.dataHash,
              metadataHash: row.metadataHash,
              metadata: null,
              finalized: true,
              blockNumber: 42,
              observedAt: "2026-12-08T00:00:00.000Z",
            }
          : null;
      },
      async repairLegacyBasis(
        head: LegacyCutoverBasis,
        metadata: StreamLogMetadata,
      ) {
        return { ...head, metadata };
      },
      async successor(scope) {
        const acceptance = receipts.get(1);
        const lifetime = attempts[0]?.control.scope;
        return scope === CONTROL && acceptance && lifetime
          ? { lifetime, acceptance }
          : null;
      },
    },
  };
  const dbFile = tempDbFile();
  const writer = await w.device("writer", { dbFile, cutover });
  const peer = (options?: Parameters<typeof w.device>[1]) =>
    w.device("peer", { ...options, cutover });
  return {
    w,
    writer,
    peer,
    attempts,
    awaitingFinality,
    interrupts,
    drops,
    lockLimited,
    movedHead,
    objects,
    dbFile,
  };
}

function keys(device: { db: SqlDriver }, lifetime: string) {
  return device.db.query<{ record_key: string; body_bytes: number }>(
    "SELECT record_key, length(CAST(body AS BLOB)) AS body_bytes FROM log_final_records WHERE connection_id=? ORDER BY record_key",
    [lifetime],
  );
}

it("publishes 40 MiB of unsent edits in ordinary groups and recovers an accepted append after reopen", async () => {
  const { writer, peer, attempts, interrupts } = await fixture();
  await writer.run("seed", [{ stream: "s0", id: "seed" }]);
  await writer.cycle();
  const edits = Array.from({ length: 40 }, (_, index) => ({
    stream: "s0",
    id: `unsent-${String(index).padStart(2, "0")}`,
    pad: 1024 * 1024,
  }));
  await writer.run("unsent", edits, { full: false });
  const activation = await writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  expect(activation.kind).toBe("activated");
  if (activation.kind !== "activated") return;

  const { lifetime } = activation;
  await writer.sync.apply();
  const genesis = await keys(writer, lifetime);
  expect(genesis.length).toBeGreaterThan(1);
  expect(genesis.length).toBeLessThan(edits.length + 1);
  interrupts.add(2);
  await publishLog(writer.deps, lifetime);
  expect(attempts.map(({ position }) => position)).toEqual([1, 2]);
  expect(await keys(writer, lifetime)).toEqual(genesis);
  expect((await readAttempt(writer.db, lifetime))?.attemptId).toBe(
    attempts[1]?.attemptId,
  );

  const reopened = await writer.restart();
  await reopened.sync.drainReplicationAttempts();
  const second = await peer();
  await second.sync.apply();
  const rows = await keys(second, lifetime);
  expect(rows.map(({ record_key }) => record_key)).toEqual([
    "seed",
    ...edits.map(({ id }) => id),
  ]);
  expect(
    rows.slice(1).reduce((bytes, row) => bytes + row.body_bytes, 0),
  ).toBeGreaterThanOrEqual(40 * 1024 * 1024);
  expect(attempts.length).toBeGreaterThan(2);
  expect(attempts.map(({ position }) => position)).toEqual(
    attempts.map((_, i) => i + 1),
  );
  expect(
    (await reopened.sync.cycle()).connections.every(
      ({ error }) => error === null,
    ),
  ).toBe(true);
}, 120_000);

it.each(["G3", "409"] as const)(
  "rebases a peer's legacy edits on %s only once",
  async (discovery) => {
    const { w, writer, peer, attempts } = await fixture();
    await writer.run("seed", [
      { stream: "s0", id: "seed" },
      { stream: "s0", id: "peer-deletes" },
    ]);
    await writer.cycle();
    const second = await peer({ dbFile: tempDbFile() });
    await second.sync.apply();
    await second.run("peer-unsent", [
      { stream: "s0", id: "peer-only" },
      { stream: "s0", id: "peer-deletes", remove: true },
    ]);
    await writer.run("writer-unsent", [{ stream: "s0", id: "writer-only" }], {
      full: false,
    });
    const activation = await writer.sync.seedReplicationLifetime({
      connectionId: CONTROL,
    });
    expect(activation.kind).toBe("activated");
    if (activation.kind !== "activated") return;
    if (discovery === "G3") {
      const ns = activation.lifetime.split("~")[1]!;
      await second.db.batch([
        {
          sql: "INSERT INTO connections(connection_id,connector,ns,generation,control_state,control_version) VALUES (?,?,?,1,'active',1)",
          params: [activation.lifetime, CONNECTOR, ns],
        },
        {
          sql: `INSERT INTO stream_state(connection_id,stream,primary_key,semantics,incremental)
            SELECT ?,stream,primary_key,semantics,incremental FROM stream_state WHERE connection_id=?`,
          params: [activation.lifetime, CONTROL],
        },
      ]);
      await second.sync.apply();
    } else {
      const retired = vi.fn(async () => {
        throw new RegistryScopeRetiredError(activation.lifetime);
      });
      second.deps.registry.postBatch = retired;
      await publishLog(second.deps, CONTROL);
      expect(retired).toHaveBeenCalledOnce();
    }
    const reopened = await second.restart();
    await reopened.sync.cycle();
    await reopened.sync.cycle();
    await writer.sync.apply();
    expect(
      (await keys(writer, activation.lifetime)).map(
        ({ record_key }) => record_key,
      ),
    ).toEqual(["peer-only", "seed", "writer-only"]);
    expect(attempts.map(({ position }) => position)).toEqual([1, 2]);
    expect(w.gateway.rowsOf(LOG)).toBe(1);
    expect(
      await reopened.sync.query.getRecord({
        connectionId: CONTROL,
        stream: "s0",
        recordKey: "seed",
      }),
    ).toBeNull();
  },
);

it.each(["present", "missing", "corrupt", "unavailable"] as const)(
  "migrates a %s uncached attachment with a durable seed report",
  async (condition) => {
    const { w, writer, peer, interrupts } = await fixture();
    const bytes = new Uint8Array([3, 1, 4]);
    const blobId = createHash("sha256").update(bytes).digest("hex");
    await writer.run(
      "with-attachment",
      [{ stream: "s0", id: "seed", blobId: `sha256:${blobId}` }],
      {
        blob: { hash: blobId, bytes },
      },
    );
    await writer.cycle();
    const legacyKey = `${CONTROL}.s0/g1-b-${blobId}`;
    if (condition === "missing") w.innerBlobs.delete(legacyKey);
    if (condition === "corrupt")
      await w.innerBlobs.put(legacyKey, new Uint8Array([1]));
    const seeder = await peer({
      dbFile: tempDbFile(),
      async beforeGet(key) {
        if (condition === "unavailable" && key === legacyKey)
          throw new Error("legacy object is unavailable");
      },
    });
    await seeder.sync.apply();
    expect(await seeder.db.query("SELECT blob_id FROM blobs")).toEqual([]);
    interrupts.add(1);
    await seeder.sync.seedReplicationLifetime({ connectionId: CONTROL });
    const reopened = await seeder.restart();
    const activation = await reopened.sync.seedReplicationLifetime({
      connectionId: CONTROL,
    });
    expect(activation).toMatchObject({
      kind: "activated",
      report:
        condition === "present"
          ? { attachmentLossCount: 0, attachmentLosses: [] }
          : {
              attachmentLossCount: 1,
              attachmentLosses: [{ stream: "s0", blobId }],
            },
    });
    if (activation.kind !== "activated") return;
    w.innerBlobs.delete(legacyKey);
    const second = await w.device("fresh", { cutover: seeder.deps.cutover });
    await second.sync.apply();
    const blob = await second.sync.blobs.get(blobId);
    expect(blob?.bytes ?? null).toEqual(condition === "present" ? bytes : null);
    expect(await keys(second, activation.lifetime)).toHaveLength(1);
  },
);

const grantLink = () => ({ connector: CONNECTOR, namespace: "" });
const grantPage = { instanceIds: ["handle"], limit: 1 };

async function sourceHistory(sync: LocalSync) {
  const readSource = await sync.recordsForSource({
    sourceId: `https://registry.pdpp.dev/sources/${CONNECTOR}`,
    connector: CONNECTOR,
    instance: "handle",
    stream: "s0",
    primaryKey: ["id"],
  });
  if (!readSource) throw new Error("Grant source is unavailable");
  return (options: Parameters<ReturnType<LocalSync["changesFor"]>>[1]) =>
    readSource(({ recordHistory }) => recordHistory!("s0", options));
}

it("resumes a source-bound grant page at the seed basis and delivers later accepted changes once", async () => {
  const { writer, awaitingFinality } = await fixture();
  await writer.run("older", [{ stream: "s0", id: "a", v: 1 }]);
  await writer.cycle();
  await writer.run("basis", [
    { stream: "s0", id: "a", v: 2 },
    { stream: "s0", id: "b" },
    { stream: "s0", id: "c" },
  ]);
  await writer.cycle();
  const first = await (await sourceHistory(writer.sync))(grantPage);

  expect(first.data.map((row) => row.recordKey)).toEqual(["a"]);
  expect(first.nextCursor).toBeDefined();

  await writer.run(
    "different-connection",
    [{ stream: "s0", id: "elsewhere" }],
    {
      connector: "other",
    },
  );
  const activation = await writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  expect(activation.kind).toBe("activated");
  if (activation.kind !== "activated")
    throw new Error("Seed was not activated");
  await writer.sync.apply();
  awaitingFinality.add(2);
  await writer.run("later", [{ stream: "s0", id: "aa" }], { full: false });
  await writer.cycle();
  const { sync } = await writer.restart();

  const read = await sourceHistory(sync);
  const second = await read({ ...grantPage, cursor: first.nextCursor });
  expect(second.data.map((row) => row.recordKey)).toEqual(["b"]);
  expect(second.nextCursor).toBeDefined();
  const third = await read({ ...grantPage, cursor: second.nextCursor });
  expect(third.data.map((row) => row.recordKey)).toEqual(["c"]);
  const translated = decodeCursor(third.nextChangesSince!);
  expect(translated).toMatchObject({ lifetimes: [activation.lifetime] });
  const legacy = decodeCursor(first.nextCursor!);
  if (translated.kind !== "changes_since" || legacy.kind !== "changes_since")
    throw new Error("Unexpected grant cursor kind");
  expect(translated.horizon).not.toBe(legacy.horizon);
  const { lifetimes: _lifetimes, ...withoutLifetimeTag } = legacy;
  expect(
    (
      await read({ ...grantPage, cursor: encodeCursor(withoutLifetimeTag) })
    ).data.map((row) => row.recordKey),
  ).toEqual(["b"]);
  const later = await read({
    ...grantPage,
    changesSince: third.nextChangesSince,
  });
  expect(later.data.map((row) => row.recordKey)).toEqual(["aa"]);
  expect(
    await read({ ...grantPage, changesSince: later.nextChangesSince }),
  ).toMatchObject({ data: [] });

  const invalid = [
    { ...translated, lifetimes: ["some-other-connection"] },
    { ...legacy, horizon: String(Number(legacy.horizon) + 1) },
    { ...legacy, epoch: translated.epoch },
  ];
  for (const binding of invalid)
    await expect(
      read({ ...grantPage, cursor: encodeCursor(binding) }),
    ).rejects.toMatchObject({ reason: "lifetime-switched" });
});

it("expires a grant cursor when genesis also includes work absent from the legacy reader", async () => {
  const { writer, peer } = await fixture();
  await writer.run(
    "basis",
    ["a", "b"].map((id) => ({ stream: "s0", id })),
  );
  await writer.cycle();
  const reader = await peer();
  await reader.sync.apply();
  const read = reader.sync.changesFor(grantLink);
  const first = await read("s0", grantPage);
  expect(first.data.map((row) => row.recordKey)).toEqual(["a"]);
  expect(first.nextCursor).toBeDefined();

  await writer.run("unpublished", [{ stream: "s0", id: "aa" }], {
    full: false,
  });
  expect(
    await writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
  ).toMatchObject({ kind: "activated" });
  await reader.sync.apply();
  await expect(
    read("s0", { ...grantPage, cursor: first.nextCursor }),
  ).rejects.toMatchObject({ reason: "lifetime-switched" });
  const restarted = await read("s0", { ...grantPage, limit: 10 });
  expect(restarted.data.map((row) => row.recordKey)).toEqual(["a", "aa", "b"]);
});

it("expires at the signed basis when a legacy seen stamp did not survive the fold", async () => {
  const { writer } = await fixture();
  const observation = { stream: "s0", id: "a" };
  await writer.run("older", [observation]);
  await writer.cycle();
  await writer.run("refresh", [observation, { stream: "s0", id: "b" }]);
  await writer.cycle();
  const read = writer.sync.changesFor(grantLink);
  const first = await read("s0", grantPage);
  expect(first.data[0]?.recordKey).toBe("a");
  expect(first.nextCursor).toBeDefined();

  expect(
    await writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
  ).toMatchObject({ kind: "activated" });
  await writer.sync.apply();
  const fresh = await read("s0", grantPage);
  expect(fresh.data[0]?.recordKey).toBe("a");
  expect(fresh.data[0]!.emittedAt < first.data[0]!.emittedAt).toBe(true);
  await expect(
    read("s0", { ...grantPage, cursor: first.nextCursor }),
  ).rejects.toMatchObject({ reason: "lifetime-switched" });
});

it("reports a typed expiry for a grant behind the seed and still rejects a revoked grant", async () => {
  const { writer } = await fixture();
  await writer.run("formerly", [{ stream: "s0", id: "a" }]);
  await writer.cycle();

  const tokens: Record<string, PdppTokenContext> = {
    token: {
      active: true,
      tokenKind: "client",
      subjectId: OWNER,
      grant: {
        version: "0.1.0",
        grant_id: "g",
        issued_at: "2026-12-01T00:00:00Z",
        subject: { id: OWNER },
        client: { client_id: "client" },
        source: { kind: "provider_native", id: "source" },
        source_declaration: { version: "1" },
        purpose_code: "test",
        access_mode: "continuous",
        streams: [{ name: "s0", instance_ids: ["handle"], fields: ["id"] }],
      },
    },
  };
  const store = createMemoryRecordStore();
  try {
    const app = pdppRecordsRoutes({
      store,
      accountStorageMode: { owner: OWNER, read: () => "switched" },
      auth: createFixtureAuthorizationService(tokens),
      declarations: createStreamDeclarationRegistry([
        {
          name: "s0",
          semantics: "mutable_state",
          primaryKey: ["id"],
          cursorField: "emitted_at",
          requiredFields: ["id"],
        },
      ]),
      recordQuery: writer.sync.recordsFor(grantLink),
      recordHistory: writer.sync.changesFor(grantLink),
    });
    const get = (token: string) =>
      app.request(
        `/streams/s0/records?changes_since=${encodeURIComponent(token)}`,
        { headers: { Authorization: "Bearer token" } },
      );
    const initial = await get("beginning");
    expect(initial.status).toBe(200);
    const checkpoint = (await initial.json()).next_changes_since;
    expect(checkpoint).toEqual(expect.any(String));

    await writer.run("basis", [{ stream: "s0", id: "b" }], { full: false });
    await writer.cycle();
    const atBasis = (await (await get("beginning")).json()).next_changes_since;
    expect(atBasis).toEqual(expect.any(String));
    expect(
      await writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
    ).toMatchObject({ kind: "activated" });
    await writer.sync.apply();
    const expired = await get(checkpoint);
    expect(expired.status).toBe(410);
    expect((await expired.json()).error.code).toBe("cursor_expired");
    expect(expired.headers.get("PDPP-Refusal-Reason")).toBe(
      "lifetime-switched",
    );
    const resumed = await get(atBasis);
    expect(resumed.status).toBe(200);
    expect((await resumed.json()).data).toEqual([]);

    tokens.token = {
      active: false,
      tokenKind: "client",
      subjectId: OWNER,
      inactiveReason: "grant_revoked",
    };
    const revoked = await get(atBasis);
    expect(revoked.status).toBe(401);
    expect((await revoked.json()).error.code).toBe("grant_revoked");
  } finally {
    store.close();
  }
});

it("serves linked record and blob reads and deletes the record after cutover", async () => {
  const { writer } = await fixture();
  const bytes = new Uint8Array([3, 1, 4]);
  const blobId = createHash("sha256").update(bytes).digest("hex");
  await writer.run(
    "with-attachment",
    [{ stream: "s0", id: "a", blobId: `sha256:${blobId}` }],
    { blob: { hash: blobId, bytes } },
  );
  await writer.cycle();
  expect(
    await writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
  ).toMatchObject({ kind: "activated" });
  await writer.sync.apply();
  const tokens: Record<string, PdppTokenContext> = {
    owner: {
      active: true,
      tokenKind: "owner",
      subjectId: OWNER,
      instanceIds: ["handle"],
    },
    token: {
      active: true,
      tokenKind: "client",
      subjectId: OWNER,
      grant: {
        version: "0.1.0",
        grant_id: "g",
        issued_at: "2026-12-01T00:00:00Z",
        subject: { id: OWNER },
        client: { client_id: "client" },
        source: { kind: "provider_native", id: "source" },
        source_declaration: { version: "1" },
        purpose_code: "test",
        access_mode: "continuous",
        streams: [
          { name: "s0", instance_ids: ["handle"], fields: ["id", "blob_ref"] },
        ],
      },
    },
  };

  const declarations = createStreamDeclarationRegistry([
    {
      name: "s0",
      semantics: "mutable_state",
      primaryKey: ["id"],
      requiredFields: ["id"],
      fields: ["id", "blob_ref"],
    },
  ]);
  const store = createMemoryRecordStore();
  const owner = writer.sync.ownerRecordsFor(grantLink);
  const query = writer.sync.recordsFor(grantLink);
  try {
    const app = pdppRecordsRoutes({
      store,
      accountStorageMode: { owner: OWNER, read: () => "switched" },
      auth: createFixtureAuthorizationService(tokens),
      declarations,
      recordQuery: query,
      ownerRecordGet: owner.getRecord,
      instancesForSubject: () => ["handle"],
    });
    const get = (token: string) =>
      app.request("/streams/s0/records/a", {
        headers: { Authorization: `Bearer ${token}` },
      });
    const client = await get("token");
    expect(client.status, await client.clone().text()).toBe(200);
    expect(await client.json()).not.toHaveProperty("confirmation");
    const owned = await get("owner");
    expect(owned.status, await owned.clone().text()).toBe(200);
    expect(await owned.json()).toMatchObject({ confirmation: "finalized" });
    const blob = await grantBlobStore({
      local: writer.sync,
      link: grantLink,
      declarations,
      context: tokens.token!,
      blobId: `sha256:${blobId}`,
      ownerInstances: ["handle"],
    });
    expect([...blob.getBlobBytes(`sha256:${blobId}`)!]).toEqual([...bytes]);
    expect(await blob.validate?.()).toBe(true);
    expect(
      await writer.sync.ownerRecordDelete(
        grantLink,
        () => CONNECTOR,
      )({
        instance: "handle",
        stream: "s0",
        recordKey: "a",
      }),
    ).toMatchObject({ kind: "deleted" });
    expect(
      await owner.getRecord({
        connectionId: "handle",
        stream: "s0",
        recordKey: "a",
      }),
    ).toBeNull();
  } finally {
    store.close();
  }
});

it("suppresses an owner delete on a cutover host and refuses a later replay", async () => {
  const { writer } = await fixture();
  await writer.run("seed", [{ stream: "s0", id: "a" }]);
  await writer.cycle();
  const seed = await writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  await writer.sync.apply();
  expect(
    await writer.sync.ownerRecordDelete(
      grantLink,
      () => CONNECTOR,
    )({
      instance: "handle",
      stream: "s0",
      recordKey: "a",
    }),
  ).toMatchObject({ kind: "deleted" });
  await writer.run("replay", [{ stream: "s0", id: "a" }], { full: false });
  await writer.cycle();
  expect(
    await writer.db.query(
      "SELECT stream FROM log_owner_suppression WHERE connection_id=?",
      [seed.lifetime],
    ),
  ).toEqual([{ stream: "s0" }]);
  expect(
    await writer.sync.ownerRecords.getRecord({
      connectionId: seed.lifetime,
      stream: "s0",
      recordKey: "a",
    }),
  ).toBeNull();
});

it("replans the retained unsubmitted append after an owner suppression and reopen", async () => {
  const { writer, attempts } = await fixture();
  await writer.run("seed", [{ stream: "s0", id: "erase" }]);
  await writer.cycle();
  const seed = await writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  await writer.sync.apply();
  const canSubmit = vi
    .spyOn(writer.deps.cutover!.replication.writer!, "canSubmit")
    .mockResolvedValue(false);
  await writer.run("pending", [{ stream: "s0", id: "kept" }], { full: false });
  await publishLog(writer.deps, seed.lifetime);
  const prior = await readAttempt(writer.db, seed.lifetime);
  expect(prior?.position).toBe(2);
  expect(attempts).toHaveLength(1);
  const record = await writer.sync.ownerRecords.getRecord({
    connectionId: seed.lifetime,
    stream: "s0",
    recordKey: "erase",
  });
  if (!record) throw new Error("Record missing before suppression");
  await suppressOwnerRecord(
    writer.deps,
    {
      connector: CONNECTOR,
      connectionId: seed.lifetime,
    },
    record,
  );
  canSubmit.mockResolvedValue(true);
  const reopened = await writer.restart();
  await reopened.sync.drainReplicationAttempts();
  expect(attempts).toHaveLength(2);
  expect(attempts[1]?.attemptId).not.toBe(prior?.attemptId);
  expect(await keys(reopened, seed.lifetime)).toEqual([
    { record_key: "kept", body_bytes: expect.any(Number) },
  ]);
});

it("uses the same confirmation on legacy owner lists and detail on a cutover host", async () => {
  const { writer } = await fixture();
  await writer.run("legacy", [{ stream: "s0", id: "a" }]);
  await writer.cycle();
  const owner = writer.sync.ownerRecordsFor(grantLink);
  const detail = await owner.getRecord({
    connectionId: "handle",
    stream: "s0",
    recordKey: "a",
  });
  expect(detail).toMatchObject({ confirmation: "finalized", acceptedAt: null });
  const list = await owner.listRecords("s0", {
    instanceIds: ["handle"],
    purpose: "listing",
    limit: 25,
  });
  expect(list.data).toMatchObject([
    {
      ownerConfirmation: {
        confirmation: "finalized",
        acceptedAt: null,
      },
    },
  ]);
});

const publishedCore = process.env.PS_CORE_1_52_1_ROOT;
it.skipIf(!publishedCore)(
  "fences an open 1.52.1 reader and its cached grant and refuses reopen after cutover",
  async () => {
    const { writer, dbFile } = await fixture();
    await writer.run("before", [
      { stream: "s0", id: "persisted" },
      { stream: "s0", id: "second" },
    ]);
    await writer.cycle();
    const load = (entry: string) =>
      import(
        pathToFileURL(join(publishedCore!, "dist/localdb", entry + ".js")).href
      );
    const { openLocalDb: open } = (await load("open")) as {
      openLocalDb: typeof openLocalDb;
    };
    const { createLinkedRecordQuery } = (await load(
      "connection-link",
    )) as typeof LegacyConnectionLink;
    const { createGrantHistory } = (await load("query")) as typeof LegacyQuery;
    const identity = { owner: OWNER, network: "test", deviceId: "writer" };
    // Node grants keep the driver's reader, which shares the writer's SQLite
    // file lock. Bind the released reader code to that already-open handle.
    const reader = writer.db.reads ?? writer.db;
    const cached = createGrantHistory(reader, grantLink);
    const { nextCursor } = await cached("s0", grantPage);
    expect(nextCursor).toBeDefined();
    const link = createLinkedRecordQuery(reader, grantLink);
    const record = {
      connectionId: "handle",
      stream: "s0",
      recordKey: "persisted",
    };
    expect(await link.getRecord(record)).toMatchObject({
      recordKey: "persisted",
    });
    expect(
      await writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
    ).toMatchObject({ kind: "activated" });
    expect(await link.getRecord(record)).toBeNull();
    await expect(
      cached("s0", { ...grantPage, cursor: nextCursor }),
    ).rejects.toThrow("changes_since cursor has expired");
    await writer.sync.close();
    const reopening = openBetterSqlite3(dbFile);
    try {
      await expect(open(reopening, identity)).rejects.toMatchObject({
        name: "LocalDbTooNew",
        supported: 55,
      });
    } finally {
      await reopening.close();
    }
  },
);

it("keeps every read on the legacy view until the successor's genesis is applied, then serves the successor", async () => {
  const { writer } = await fixture();
  const bytes = new Uint8Array([2, 7, 1]);
  const blobId = createHash("sha256").update(bytes).digest("hex");
  await writer.run(
    "with-attachment",
    [
      { stream: "s0", id: "a", blobId: `sha256:${blobId}` },
      { stream: "s0", id: "b" },
    ],
    { blob: { hash: blobId, bytes } },
  );
  await writer.cycle();
  const seed = await writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");

  const context: PdppTokenContext = {
    active: true,
    tokenKind: "client",
    subjectId: OWNER,
    grant: {
      version: "0.1.0",
      grant_id: "g",
      issued_at: "2026-12-01T00:00:00Z",
      subject: { id: OWNER },
      client: { client_id: "client" },
      source: { kind: "provider_native", id: "source" },
      source_declaration: { version: "1" },
      purpose_code: "test",
      access_mode: "continuous",
      streams: [
        { name: "s0", instance_ids: ["handle"], fields: ["id", "blob_ref"] },
      ],
    },
  };
  const declarations = createStreamDeclarationRegistry([
    {
      name: "s0",
      semantics: "mutable_state",
      primaryKey: ["id"],
      requiredFields: ["id"],
      fields: ["id", "blob_ref"],
    },
  ]);
  const readAll = async () => {
    const at = { connectionId: "handle", stream: "s0", recordKey: "a" };
    const listed = await writer.sync.changesFor(grantLink)("s0", {
      instanceIds: ["handle"],
      limit: 10,
    });
    const blob = await grantBlobStore({
      local: writer.sync,
      link: grantLink,
      declarations,
      context,
      blobId: `sha256:${blobId}`,
      ownerInstances: ["handle"],
    });
    return {
      listed: listed.data.map((row) => row.recordKey),
      byKey: (await writer.sync.recordsFor(grantLink).getRecord(at))?.recordKey,
      owned: (await writer.sync.ownerRecordsFor(grantLink).getRecord(at))
        ?.recordKey,
      blob: [...(blob.getBlobBytes(`sha256:${blobId}`) ?? [])],
    };
  };
  const view = {
    listed: ["a", "b"],
    byKey: "a",
    owned: "a",
    blob: [...bytes],
  };

  // Accepted by the Gateway, not yet applied: the legacy view is still the view.
  expect(await readAll()).toEqual(view);
  const remove = writer.sync.ownerRecordDelete(grantLink, () => CONNECTOR);
  const target = { instance: "handle", stream: "s0", recordKey: "b" };
  expect(await remove(target)).toMatchObject({
    kind: "refused",
    code: "switch_pending",
    retryable: true,
  });
  await writer.sync.apply();
  // The successor's verified view and the switch land together.
  expect(await readAll()).toEqual(view);
  expect(await remove(target)).toMatchObject({ kind: "deleted" });
  expect(
    await writer.db.query(
      "SELECT published FROM log_cutovers WHERE legacy_id=?",
      [CONTROL],
    ),
  ).toEqual([{ published: 1 }]);
  expect(
    await writer.db.query(
      "SELECT control_state FROM connections WHERE connection_id=?",
      [CONTROL],
    ),
  ).toEqual([{ control_state: "foreign" }]);
});

it.each([
  { unsent: false, kind: "exact" },
  { unsent: true, kind: "unproven" },
] as const)(
  "pins a legacy cursor basis as $kind when the connection has unsent edits: $unsent",
  async ({ unsent, kind }) => {
    const { writer } = await fixture();
    await writer.run("basis", [{ stream: "s0", id: "a" }]);
    await writer.cycle();
    if (unsent)
      await writer.run("unsent", [{ stream: "s0", id: "b" }], { full: false });
    expect(
      await writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
    ).toMatchObject({ kind: "activated" });
    const [row] = await writer.db.query<{
      legacy_cursor_horizon: number | null;
      legacy_cursor_mark: string | null;
    }>(
      "SELECT legacy_cursor_horizon, legacy_cursor_mark FROM log_cutovers WHERE legacy_id=?",
      [CONTROL],
    );
    expect(legacyCursorBasis(row!).kind).toBe(kind);
  },
);

async function pendingAppendAfterSeed(
  fx: Awaited<ReturnType<typeof fixture>>,
  ids: readonly string[],
) {
  const { writer, drops } = fx;
  await writer.run("seed", [{ stream: "s0", id: "base" }]);
  await writer.cycle();
  const seed = await writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  await writer.sync.apply();
  drops.add(2);
  await writer.run(
    "pending",
    ids.map((id) => ({ stream: "s0", id })),
    { full: false },
  );
  await publishLog(writer.deps, seed.lifetime);
  return seed;
}

it("revives a retained append once after a crash before it reached the Gateway", async () => {
  const fx = await fixture();
  const seed = await pendingAppendAfterSeed(fx, ["kept"]);
  expect(fx.attempts).toHaveLength(1);
  const retained = await readAttempt(fx.writer.db, seed.lifetime);
  expect(retained?.position).toBe(2);

  const reopened = await fx.writer.restart();
  await reopened.sync.drainReplicationAttempts();
  await reopened.sync.drainReplicationAttempts();
  expect(fx.attempts.map(({ attemptId }) => attemptId)).toEqual([
    fx.attempts[0]!.attemptId,
    retained!.attemptId,
  ]);
  expect(
    (await keys(reopened, seed.lifetime)).map((row) => row.record_key),
  ).toEqual(["base", "kept"]);
});

it("publishes a local owner delete first and discards the retained append it contradicts", async () => {
  const fx = await fixture();
  const seed = await pendingAppendAfterSeed(fx, ["doomed", "kept"]);
  const retained = await readAttempt(fx.writer.db, seed.lifetime);
  const record = await fx.writer.sync.ownerRecords.getRecord({
    connectionId: seed.lifetime,
    stream: "s0",
    recordKey: "doomed",
  });
  if (!record) throw new Error("Pending record is not visible to its owner");
  await suppressOwnerRecord(
    fx.writer.deps,
    { connector: CONNECTOR, connectionId: seed.lifetime },
    record,
  );
  const peer = await fx.peer();
  await peer.sync.apply();

  const reopened = await fx.writer.restart();
  await reopened.sync.drainReplicationAttempts();
  expect(fx.attempts).toHaveLength(2);
  expect(fx.attempts[1]!.attemptId).not.toBe(retained!.attemptId);
  expect(fx.attempts.map(({ attemptId }) => attemptId)).not.toContain(
    retained!.attemptId,
  );
  await peer.sync.apply();
  for (const device of [reopened, peer])
    expect(
      (await keys(device, seed.lifetime)).map((row) => row.record_key),
    ).toEqual(["base", "kept"]);
});

it("drops a retained append once the signed head moved past its predecessor", async () => {
  const fx = await fixture();
  const seed = await pendingAppendAfterSeed(fx, ["kept"]);
  const retained = await readAttempt(fx.writer.db, seed.lifetime);
  fx.movedHead.position = 2;
  const reopened = await fx.writer.restart();
  await reopened.sync.drainReplicationAttempts();
  expect(fx.attempts).toHaveLength(2);
  expect(fx.attempts[1]!.attemptId).not.toBe(retained!.attemptId);
  expect(await readAttempt(reopened.db, seed.lifetime)).toBeNull();
  expect(
    (await keys(reopened, seed.lifetime)).map((row) => row.record_key),
  ).toEqual(["base", "kept"]);
});

it("drops a retained append the Gateway refuses for its lock budget instead of resending it forever", async () => {
  const fx = await fixture();
  const seed = await pendingAppendAfterSeed(fx, ["kept"]);
  // The seed helper's first send was dropped; the retained append is next.
  fx.lockLimited.add(2);
  await expect(publishLog(fx.writer.deps, seed.lifetime)).rejects.toMatchObject(
    { name: "RegistryBatchLockLimitError" },
  );
  expect(await readAttempt(fx.writer.db, seed.lifetime)).toBeNull();
});
