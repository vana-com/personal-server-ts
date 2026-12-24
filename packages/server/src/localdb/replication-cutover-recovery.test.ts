import { discoverReplicationSuccessor } from "../../../core/src/localdb/log-cutover.js";
import { verifyLegacyCutoverBasis } from "../../../core/src/localdb/log-cutover-basis.js";
import {
  createGatewayCutoverReads,
  type LegacyCutoverBasis,
  type StreamLogSuccessor,
} from "../../../core/src/localdb/log-cutover-reads.js";
import { GatewayCutoverRefusedError } from "../../../core/src/localdb/log-gateway-writer.js";
import type { StreamLogMetadata } from "../../../core/src/stream-sync/log-metadata.js";
import { createGatewayStreamLogEvidence } from "../../../core/src/localdb/log-gateway-evidence.js";
import { afterEach, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { zeroHash } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  createStorageLifetimeEraser,
  type EraseStorageLifetime,
} from "../../../core/src/stream-sync/lifetime-erase.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { TOMBSTONE_DATA_HASH } from "../../../core/src/sync/tombstone.js";
import {
  readAttempt,
  receiptMatchesAttempt,
  retainAttempt,
} from "../../../core/src/localdb/log-attempt.js";
import { phoneKeyPieceBudget } from "../../../core/src/localdb/log-key-pieces.js";
import { openSpool } from "../../../core/src/localdb/log-spool.js";
import type {
  StreamLogAttempt,
  StreamLogReplicationEvidence,
} from "../../../core/src/localdb/log-replication-evidence.js";
import {
  closeWorldDrivers,
  CONNECTOR,
  CONTROL,
  LOG,
  OWNER,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

it("reopens the exact retained genesis of a successor after acceptance and before activation", async () => {
  const w = await world({ streams: 1 });
  const device = await w.device("writer", { dbFile: tempDbFile() });
  const successor = "pdpp.fixture~0123456789abcdef";
  const scope = `${successor}.~log`;
  const dataHash = `0x${"11".repeat(32)}` as const;
  const metadataHash = `0x${"22".repeat(32)}` as const;
  const attempt: StreamLogAttempt = {
    owner: OWNER,
    scope,
    generation: 1,
    position: 1,
    attemptId: `0x${"33".repeat(32)}`,
    predecessor: null,
    suppressionCount: 0,
    control: {
      scope: successor,
      position: 0,
      dataHash: zeroHash,
      metadataHash: zeroHash,
    },
    cutover: {
      control: { scope: CONTROL, position: 1, dataHash, metadataHash },
      head: { scope: LOG, position: 1, dataHash, metadataHash },
    },
    request: {
      ownerAddress: OWNER,
      requires: [],
      rows: [successor, scope].map((scope) => ({
        scope,
        expectedVersion: "1",
        dataHash,
        metadataHash,
        signature: "0x01",
      })),
    },
  };
  const spool = openSpool(device.db, CONTROL);
  await spool.add("sealed-genesis", Uint8Array.of(1, 2, 3));
  await retainAttempt(device.db, CONTROL, attempt, spool.objects(), []);
  await spool.discard();
  for (const row of attempt.request.rows) w.gateway.write(row.scope, row);

  const reopened = await device.restart();
  const retained = await readAttempt(reopened.db, CONTROL);
  expect(retained).toEqual(attempt);

  const slot = (commitment: StreamLogAttempt["control"]) => ({
    scope: commitment.scope,
    version: String(commitment.position),
    dataHash: commitment.dataHash,
    metadataHash: commitment.metadataHash,
  });
  const origin = "https://gateway.test";
  const chainId = 14800;
  const registry = `0x${"22".repeat(20)}` as const;
  // Signed with replicationAcceptanceTypedData from the Gateway cutover branch.
  const acceptance = {
    environment: { origin, chainId: String(chainId), registry },
    protocolVersion: 1,
    ownerAddress: OWNER,
    writer: OWNER,
    lifetime: successor,
    attemptId: attempt.attemptId,
    acceptedAt: 1000,
    control: slot(attempt.control),
    members: attempt.request.rows.map((row) => ({
      scope: row.scope,
      version: row.expectedVersion,
      dataHash: row.dataHash,
      metadataHash: row.metadataHash,
      predecessor: slot({ ...attempt.control, scope: row.scope }),
    })),
    cutover: {
      control: slot(attempt.cutover!.control),
      head: slot(attempt.cutover!.head),
    },
    signature:
      "0x33a3e7e5875f2f7a74ccfc649bb8079ced7606ca9ff93016ef1cc49576a5ccf95703e19b3a3363432911bcdaccb689ddd6837a1c856cc4199c007302994293fd1c",
  };
  const unexpected = async (): Promise<never> => {
    throw new Error("no RPC expected");
  };
  const evidence = createGatewayStreamLogEvidence({
    origin,
    chainId,
    registry,
    gatewayReceiptSigner: "0x8fd379246834eac74B8419FfdA202CF8051F7A03",
    inventory: { page: unexpected },
    finality: {
      getChainId: unexpected,
      getBlock: unexpected,
      readContract: unexpected,
    },
    writerAuthority: unexpected,
  });
  const reads = createGatewayCutoverReads({
    origin,
    ownerAddress: OWNER,
    requestSigner: {
      async signRequest() {
        return "signed";
      },
    },
    verifySuccessor: evidence.verifySuccessor,
    fetch: async () => Response.json({ lifetime: successor, acceptance }),
  });
  const recovered = await reads.successor(LOG);
  expect(recovered?.lifetime).toBe(successor);
  expect(receiptMatchesAttempt(recovered!.acceptance, retained!)).toBe(true);
  await expect(reads.successor("pdpp.other~.~log")).rejects.toThrow(
    "Unverified replication successor",
  );
  await expect(
    evidence.verifySuccessor({
      owner: OWNER,
      legacyScope: LOG,
      lifetime: successor,
      acceptance: {
        ...acceptance,
        cutover: {
          ...acceptance.cutover,
          head: { ...acceptance.cutover.head, metadataHash: zeroHash },
        },
      },
    }),
  ).resolves.toBeUndefined();
  expect(w.gateway.rowsOf(scope)).toBe(1);
});

it("repairs missing v2 basis metadata from the locally verified legacy head and leaves unsent rows pending", async () => {
  const w = await world({ streams: 1 });
  const device = await w.device("writer");
  await device.run("saved", [{ stream: "s0", id: "published" }]);
  await device.cycle();
  await device.run("pending", [{ stream: "s0", id: "local-only" }], {
    full: false,
  });
  const row = w.gateway.versions.get(LOG)![0]!;
  const control = w.gateway.versions.get(CONTROL)![0]!;
  const basis = (scope: string, version: number, row: typeof control) => ({
    scope,
    position: version,
    dataHash: row.dataHash,
    metadataHash: row.metadataHash,
    metadata: null,
    finalized: true,
    blockNumber: 42,
    observedAt: "2026-12-08T00:00:00.000Z",
  });
  const read = vi.fn(async (scope: string) =>
    scope === CONTROL ? basis(CONTROL, 1, control) : basis(LOG, 1, row),
  );
  const repair = vi.fn(async (head, metadata) => ({ ...head, metadata }));
  const reads = { legacyBasis: read, repairLegacyBasis: repair };
  await expect(
    verifyLegacyCutoverBasis(device.deps, CONTROL, reads),
  ).resolves.toMatchObject({
    kind: "verified",
    cutover: {
      control: { scope: CONTROL, position: 1 },
      head: {
        scope: LOG,
        position: 1,
        dataHash: row.dataHash,
        metadataHash: row.metadataHash,
      },
    },
  });
  expect(repair).toHaveBeenCalledOnce();
  expect(repair.mock.calls[0]![1]).toMatchObject({ v: 2, scope: LOG });
  expect(await device.records()).toContain('s0/local-only={"id":"local-only"}');
  expect(w.gateway.rowsOf(LOG)).toBe(1);

  repair.mockImplementation(async (head, metadata) => ({
    ...head,
    position: 2,
    metadata,
  }));
  await expect(
    verifyLegacyCutoverBasis(device.deps, CONTROL, reads),
  ).resolves.toEqual({
    kind: "retry",
    code: "legacy-head-moved",
  });
});

it.each([
  { scenario: "reconnects after confirmed erasure", large: false },
  {
    scenario:
      "reconnects after Storage confirms a lifetime with a digest it never admitted",
    large: false,
    neverStored: true,
  },
  {
    scenario:
      "preserves large keys and withholds confirmation for retained legacy pieces",
    large: true,
  },
])("recovers an accepted seed and $scenario", async (row) => {
  const { large, neverStored } = row;
  const w = await world({
    streams: 1,
    ...(large && { partTargetBytes: 4096 }),
  });
  const keyPieceBudget = large
    ? { ...phoneKeyPieceBudget(4096), maxSealedPieceBytes: 256 }
    : undefined;
  const seedKey = "seed".repeat(large ? 128 : 1);
  const pendingKey = "pending".repeat(large ? 96 : 1);
  const deletedKey = "delete".repeat(large ? 128 : 1);
  const objects = new Map<string, Uint8Array>();
  const addresses = new Map<string, Set<string>>();
  const attempts: StreamLogAttempt[] = [];
  let accepted: StreamLogSuccessor | null = null;
  const receipts = new Map<string, StreamLogSuccessor["acceptance"]>();
  const slotKey = (scope: string, position: number) => `${scope}:${position}`;
  let allowErasure = false;
  const finalityState: { freshScope?: string } = {};
  let admit = false;
  let race = false;
  let loseReply = false;
  const replication: StreamLogReplicationEvidence = {
    environment: "test",
    custody: (lifetime) => ({
      async create(ref, bytes) {
        const inventory = addresses.get(lifetime) ?? new Set<string>();
        inventory.add(ref.cipherSha256.slice(2));
        addresses.set(lifetime, inventory);
        const old = objects.get(ref.cipherSha256);
        if (old) expect(old).toEqual(bytes);
        else objects.set(ref.cipherSha256, bytes);
      },
      async get(ref) {
        return addresses.get(lifetime)?.has(ref.cipherSha256.slice(2))
          ? (objects.get(ref.cipherSha256) ?? null)
          : null;
      },
    }),
    async readHead() {
      return { kind: "unknown" };
    },
    async readSlot({ scope, position }) {
      const receipt = receipts.get(slotKey(scope, position));
      if (!receipt) return { kind: "absent" };
      return {
        kind: "receipt",
        receipt:
          position === 1 && scope === finalityState.freshScope
            ? {
                ...receipt,
                disposition: {
                  kind: "finalized",
                  block: { number: 42, hash: zeroHash },
                  signature: "0xface",
                },
              }
            : receipt,
        metadata: attempts
          .find(({ attemptId }) => attemptId === receipt.attemptId)
          ?.request.rows.find((row) => row.scope === scope)?.metadata,
      };
    },
    async verifyReceipt(receipt) {
      return receipt.signature === "0xface";
    },
    async verifyFinality(receipt) {
      return receipt.scope === finalityState.freshScope;
    },
    async writerAuthority() {
      return "current";
    },
    writer: {
      async canSubmit() {
        return true;
      },
      async prepareBody() {
        if (!admit)
          throw Object.assign(new Error("unqualified"), {
            code: "not-qualified",
          });
        return "exact request";
      },
      async submit(attempt) {
        attempts.push(attempt);
        if (race) {
          throw new GatewayCutoverRefusedError("legacy-head-moved");
        }
        if (!accepted) expect(attempt.cutover?.head.scope).toBe(LOG);
        expect(attempt.wireBody).toBe("exact request");
        if (attempt.cutover) expect(objects.size).toBeGreaterThan(1);
        for (const row of attempt.request.rows) w.gateway.write(row.scope, row);
        const receipt = {
          ...attempt,
          environment: "test",
          acceptedAt: 1000,
          writer: OWNER,
          signature: "0xface",
          members: attempt.request.rows.map((row) => ({
            scope: row.scope,
            position: Number(row.expectedVersion),
            dataHash: row.dataHash,
            metadataHash: row.metadataHash,
          })),
        };
        receipts.set(slotKey(attempt.scope, attempt.position), receipt);
        if (attempt.cutover)
          accepted = { lifetime: attempt.control.scope, acceptance: receipt };
        if (loseReply) throw new Error("reply lost after acceptance");
      },
    },
  };
  const reads = {
    async legacyBasis(scope: string) {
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
      expect(metadata).toMatchObject({ v: 2, scope: LOG });
      return { ...head, metadata };
    },
    async successor(scope: string) {
      return scope === CONTROL ? accepted : null;
    },
  };
  const cutover = { replication, reads };
  const finality = {
    tombstoneState: async () => ({ finalized: "99", rolledBack: null }),
  };
  const versions = {
    list: async (scope: string) => ({
      complete: true,
      versions: (w.gateway.versions.get(scope) ?? []).map((row, i) => ({
        expectedVersion: String(i + 1),
        dataHash: row.dataHash,
        metadataHash: row.metadataHash,
        metadata: attempts
          .flatMap(({ request }) => request.rows)
          .find(
            (candidate) =>
              candidate.scope === scope && candidate.dataHash === row.dataHash,
          )?.metadata,
        isTombstone: row.dataHash === TOMBSTONE_DATA_HASH,
      })),
    }),
  };
  const deleteBlobVersions = async (
    _scope: string,
    names: readonly string[],
  ) => ({
    deleted: [],
    missing: [...names],
    failed: [],
  });
  // The real verifier against a fake Storage that signs v2 statements for the
  // addresses the fake custody admitted.
  const storageSigner = privateKeyToAccount(`0x${"11".repeat(32)}`);
  const storageOrigin = "https://storage.example";
  let erasing = "";
  let erasure: Awaited<ReturnType<EraseStorageLifetime>> | undefined;
  const listHash = (list: readonly string[]) =>
    `0x${createHash("sha256")
      .update(list.map((digest) => digest + "\n").join(""))
      .digest("hex")}`;
  const storageEraser = createStorageLifetimeEraser({
    endpoint: storageOrigin,
    chainId: 1480,
    ownerAddress: OWNER,
    ownerRequestSigner: { signRequest: async () => "owner-signed" },
    storageEraseSigner: storageSigner.address,
    async fetch(input, init) {
      if (!allowErasure) return new Response(null, { status: 503 });
      const url = new URL(String(input));
      const marked = [...(addresses.get(erasing) ?? [])].sort();
      if (init?.method === "GET")
        return Response.json({ addresses: marked, next: null });
      for (const digest of marked) objects.delete(`0x${digest}`);
      const statement = {
        type: "vana-storage/replication-erase-v2",
        origin: storageOrigin,
        path: url.pathname,
        removedCount: marked.length,
        markedCount: marked.length,
        removedSha256: listHash(marked),
        markedSha256: listHash(marked),
      };
      return Response.json({
        statement,
        signature: await storageSigner.signMessage({
          message: JSON.stringify(statement),
        }),
      });
    },
  });
  const writer = await w.device("writer", {
    dbFile: tempDbFile(),
    keyPieceBudget,
    cutover,
    legacyDelete: () => ({
      scopesOf: () => [],
      mode: () => "allow",
      head: async () => ({ state: "absent" }),
      retire: async () => {
        throw new Error("No legacy scope to retire");
      },
      pendingBlobs: async () => 0,
      finality,
      versions,
      objects: { deleteBlobVersions },
    }),
    erasure: () => ({
      finality,
      versions,
      objects: { tombstone: w.tombstone, deleteBlobVersions },
      eraseStorageLifetime: async (scope, inventory, signal) => {
        if (neverStored) {
          erasing = scope;
          erasure = await storageEraser(scope, inventory, signal);
          return erasure;
        }
        if (!allowErasure) throw new Error("Storage confirmation pending");
        const digests = addresses.get(scope) ?? new Set<string>();
        for (const digest of digests) objects.delete(`0x${digest}`);
        return { removed: digests.size, neverStored: [] };
      },
    }),
  });
  const peer = await w.device("peer", { cutover, keyPieceBudget });
  await writer.run("published", [
    { stream: "s0", id: seedKey, ...(large && { pad: 8192 }) },
    { stream: "s0", id: deletedKey, remove: true },
  ]);
  await writer.cycle();
  await peer.sync.apply();
  await peer.begin("old-run");
  await writer.run("second-connection", [{ stream: "s0", id: "legacy" }], {
    connector: "other",
  });
  await writer.cycle();
  const other = "pdpp.other~";
  expect(w.gateway.rowsOf(`${other}.~log`)).toBe(1);
  await writer.run("pending", [{ stream: "s0", id: pendingKey }], {
    full: false,
  });
  const input = { connectionId: CONTROL };
  await expect(writer.sync.seedReplicationLifetime(input)).resolves.toEqual({
    kind: "refused",
    code: "not-qualified",
  });
  expect(await readAttempt(writer.db, CONTROL)).toBeNull();
  expect(objects.size).toBe(0);

  admit = true;
  race = true;
  await expect(writer.sync.seedReplicationLifetime(input)).resolves.toEqual({
    kind: "retry",
    code: "legacy-head-moved",
  });
  expect(await readAttempt(writer.db, CONTROL)).toBeNull();

  race = false;
  loseReply = true;
  await expect(writer.sync.seedReplicationLifetime(input)).resolves.toEqual({
    kind: "retry",
    code: "gateway-unavailable",
  });
  expect((await readAttempt(writer.db, CONTROL))?.attemptId).toBe(
    attempts.at(-1)?.attemptId,
  );
  expect(await writer.db.query("SELECT 1 FROM log_cutovers")).toEqual([]);

  const reopened = await writer.restart();
  await reopened.sync.drainReplicationAttempts();
  const lifetime = (await reads.successor(CONTROL))!.lifetime;
  await expect(reopened.sync.seedReplicationLifetime(input)).resolves.toEqual({
    kind: "activated",
    connectionId: CONTROL,
    lifetime,
    report: { attachmentLossCount: 0, attachmentLosses: [] },
  });
  expect(attempts).toHaveLength(2);
  expect(w.gateway.rowsOf(`${lifetime}.~log`)).toBe(1);
  expect(
    await reopened.db.query(
      "SELECT digest FROM log_custody_inventory WHERE lifetime=? ORDER BY digest",
      [lifetime],
    ),
  ).toEqual([...addresses.get(lifetime)!].sort().map((digest) => ({ digest })));
  await reopened.sync.apply();
  await peer.sync.apply();
  await expect(
    peer.sync.intake.batch("old-run", { batch: 0, records: [] }),
  ).rejects.toMatchObject({ code: "connection_stopped" });
  expect(
    await reopened.sync.query.getRecord({
      connectionId: other,
      stream: "s0",
      recordKey: "legacy",
    }),
  ).toMatchObject({ recordKey: "legacy" });
  expect(
    await peer.sync.listing.listScopes({
      canRead: () => true,
      includeIncomplete: true,
    }),
  ).toBeInstanceOf(Array);

  for (const device of [reopened, peer]) {
    expect(
      await device.sync.query.getRecord({
        connectionId: CONTROL,
        stream: "s0",
        recordKey: seedKey,
      }),
    ).toBeNull();
    expect(
      await device.sync.ownerRecords.getRecord({
        connectionId: CONTROL,
        stream: "s0",
        recordKey: seedKey,
      }),
    ).toBeNull();
    expect(
      await device.sync.ownerRecords.getRecord({
        connectionId: lifetime,
        stream: "s0",
        recordKey: seedKey,
      }),
    ).toMatchObject({ confirmation: "provisional" });
    expect(
      await device.db.query(
        "SELECT record_key FROM log_accepted_records WHERE connection_id=? ORDER BY record_key",
        [lifetime],
      ),
    ).toEqual([{ record_key: pendingKey }, { record_key: seedKey }]);
    expect(
      await device.db.query(
        "SELECT record_key FROM log_preview_tombstones WHERE connection_id=?",
        [lifetime],
      ),
    ).toEqual([{ record_key: deletedKey }]);
    expect(
      await device.db.query(
        "SELECT control_state FROM connections WHERE connection_id=?",
        [CONTROL],
      ),
    ).toEqual([{ control_state: "foreign" }]);
  }
  const request = {
    connector: CONNECTOR,
    artifactDigest: CONNECTOR,
    connect: true,
    join: true,
    expectedControlVersion: 2,
    owner: { address: OWNER, leaseId: null },
  } as const;
  expect(
    await reopened.sync.deleter.requestConnectionDelete(CONNECTOR),
  ).toMatchObject({ fenced: true });
  await reopened.sync.deleter.resumeDeletes();
  await expect(
    reopened.sync.intake.begin("waiting", request),
  ).rejects.toMatchObject({ code: "delete_pending" });
  expect(attempts).toHaveLength(2);

  // A digest journaled before a PUT that never reached Storage.
  const neverAdmitted = "00".repeat(32);
  if (neverStored)
    await reopened.db.batch([
      {
        sql: "INSERT INTO log_custody_inventory(lifetime, digest, uploaded) VALUES (?, ?, 0)",
        params: [lifetime, neverAdmitted],
      },
    ]);
  allowErasure = true;
  if (large) {
    await vi.waitFor(async () => {
      await reopened.sync.deleter.resumeDeletes();
      expect(
        (await reopened.sync.deleter.deleteStatus(CONNECTOR)).storage,
      ).toEqual({ state: "blocked", reason: "body_pieces_retained" });
      for (const digest of addresses.get(lifetime)!)
        expect(objects.has(`0x${digest}`)).toBe(false);
    });
  } else
    await vi.waitFor(async () => {
      await reopened.sync.deleter.resumeDeletes();
      expect(
        await reopened.db.query(
          "SELECT 1 FROM delete_tombstones WHERE connector=? AND ns=? AND done_at IS NOT NULL",
          [CONNECTOR, lifetime.split("~").at(-1)!],
        ),
      ).toHaveLength(1);
    });
  if (neverStored)
    expect(erasure).toEqual({
      removed: addresses.get(lifetime)!.size,
      neverStored: [neverAdmitted],
    });
  const fresh = await writer.restart();
  loseReply = true;
  await expect(
    fresh.sync.intake.begin("reconnect", request),
  ).resolves.toMatchObject({ status: "collecting" });
  loseReply = false;
  const genesis = attempts.at(-1)!;
  const newLifetime = genesis.control.scope;
  expect(newLifetime).not.toBe(lifetime);
  expect(genesis).toMatchObject({ position: 1, predecessor: null });
  expect(genesis.cutover).toBeUndefined();
  expect((await readAttempt(fresh.db, newLifetime))?.attemptId).toBe(
    genesis.attemptId,
  );
  await fresh.sync.intake.batch("reconnect", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "fresh" } }],
  });
  await fresh.sync.intake.end(
    "reconnect",
    endRequest({
      lastBatch: 0,
      streams: ["s0"],
      live: ["s0"],
      provenFullStreams: ["s0"],
    }),
  );
  finalityState.freshScope = `${newLifetime}.~log`;
  await fresh.sync.apply();
  expect(await readAttempt(fresh.db, newLifetime)).toBeNull();
  await fresh.sync.publishRun("reconnect");
  expect(w.gateway.rowsOf(`${newLifetime}.~log`)).toBe(2);
  expect(
    await fresh.sync.ownerRecords.getRecord({
      connectionId: newLifetime,
      stream: "s0",
      recordKey: "fresh",
    }),
  ).toMatchObject({ recordKey: "fresh" });
  await peer.sync.apply();
  expect(
    await peer.sync
      .ownerRecordsFor(() => ({ connector: CONNECTOR, namespace: "" }))
      .getRecord({
        connectionId: "owner",
        stream: "s0",
        recordKey: "fresh",
      }),
  ).toMatchObject({ recordKey: "fresh" });
  expect(
    await peer.sync
      .ownerRecordsFor(() => ({ connector: CONNECTOR, namespace: "" }))
      .listRecords("s0", {
        purpose: "listing",
        instanceIds: ["owner"],
        limit: 5,
      }),
  ).toMatchObject({ data: [{ recordKey: "fresh" }] });
  for (const connectionId of [lifetime, newLifetime]) {
    expect(
      await fresh.sync.ownerRecords.getRecord({
        connectionId,
        stream: "s0",
        recordKey: seedKey,
      }),
    ).toBeNull();
  }
});

it("leaves a legacy connection usable when a retirement hint cannot be verified", async () => {
  const w = await world({ streams: 1 });
  const writer = await w.device("writer", { dbFile: tempDbFile() });
  await writer.run("published", [{ stream: "s0", id: "seed" }]);
  await writer.cycle();
  const query = { connectionId: CONTROL, stream: "s0", recordKey: "seed" };
  expect(await writer.sync.query.getRecord(query)).toMatchObject({
    recordKey: "seed",
  });

  await discoverReplicationSuccessor(
    writer.deps,
    CONTROL,
    `${CONTROL}0123456789abcdef`,
  );
  const reopened = await writer.restart();
  expect(await reopened.sync.query.getRecord(query)).toMatchObject({
    recordKey: "seed",
  });
  expect(await reopened.sync.ownerRecords.getRecord(query)).toMatchObject({
    recordKey: "seed",
  });
  await reopened.sync.apply();
  expect(
    await reopened.db.query(
      "SELECT control_state FROM connections WHERE connection_id=?",
      [CONTROL],
    ),
  ).toEqual([{ control_state: "active" }]);
});
