import { createHash } from "node:crypto";
import { afterEach, expect, it, vi } from "vitest";
import { readAttempt } from "../../../core/src/localdb/log-attempt.js";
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
  RegistryScopeRetiredError,
} from "../../../core/src/stream-sync/ports.js";
import {
  closeWorldDrivers,
  CONTROL,
  LOG,
  OWNER,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

async function fixture() {
  const w = await world({ streams: 1 });
  const objects = new Map<string, Uint8Array>();
  const attempts: StreamLogAttempt[] = [];
  const receipts = new Map<number, StreamLogAcceptance>();
  const interrupts = new Set<number>();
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
      async verifyReceipt(receipt) {
        return receipt.signature === "0xface";
      },
      async verifyFinality(receipt) {
        return receipt.disposition?.block.number === receipt.position;
      },
      async writerAuthority() {
        return "current";
      },
      writer: {
        async canSubmit() {
          return true;
        },
        async submit(attempt) {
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
  const writer = await w.device("writer", { dbFile: tempDbFile(), cutover });
  const peer = (options?: Parameters<typeof w.device>[1]) =>
    w.device("peer", { ...options, cutover });
  return { w, writer, peer, attempts, interrupts, objects };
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
