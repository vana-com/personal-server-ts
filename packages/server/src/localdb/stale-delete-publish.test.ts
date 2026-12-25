import { ConnectionEvidence } from "../../../core/src/localdb/log-observation.js";
import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
import { keccak_256 } from "@noble/hashes/sha3";
import { afterEach, expect, it, vi } from "vitest";
import {
  connectionQueue,
  createLocalSync,
  openLocalDb,
  type SqlDriver,
} from "../../../core/src/localdb/index.js";
import {
  createMemoryStreamSyncBlobs,
  createMemoryStreamSyncRegistry,
  type MemoryStreamSyncRegistry,
  type SignedRegistryBatch,
} from "../../../core/src/stream-sync/index.js";
import { adoptDelete } from "../../../core/src/localdb/purge.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import {
  controlHashes,
  controlScope,
  deriveKeyCheck,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

// A repeated delete: this device applied delete version V of a connection, the
// user reconnected (V+1), the device collected new rows, and the same old V
// is then read again by publish (a stale control read or a stale precondition
// verdict). Publish must not purge the V+1 lifetime on it.

const owner = `0x${"11".repeat(20)}` as const;
const connectionId = "pdpp.fixture~";
const control = controlScope("fixture", "");
const drivers: SqlDriver[] = [];
afterEach(async () => {
  for (const db of drivers.splice(0)) await db.close();
});

async function world() {
  const registry = createMemoryStreamSyncRegistry() as MemoryStreamSyncRegistry;
  const keyCheck = await deriveKeyCheck(async () => new Uint8Array(32));
  const hashes = await controlHashes(async (b) => keccak_256(b), keyCheck);
  const db = await openLocalDb(openBetterSqlite3(":memory:"), {
    owner,
    network: "test",
    deviceId: "a",
  });
  drivers.push(db);
  let now = 1000;
  let op = 0;
  const deps = {
    db,
    queue: connectionQueue(),
    registry,
    blobs: createMemoryStreamSyncBlobs(),
    ownerAddress: owner,
    keys: {
      namespaceHmac: async () => new Uint8Array(32),
      encrypt: async (_s: string, b: Uint8Array) => b,
      encryptPart: async (_s: string, b: Uint8Array) => b,
      decrypt: async (_s: string, b: Uint8Array) => b,
    },
    signer: { signAddData: async () => "0x00" },
    logger: { info: vi.fn(), warn: vi.fn() },
    stampClock: testStampClock(() => now),
    now: () => now,
    newOp: () => `a-${++op}`,
    recordsCommitted: vi.fn(),
  };
  const sync = createLocalSync(deps, {
    resolveArtifact: () => ({
      connector: "fixture",
      version: "1",
      streams: [
        {
          name: "items",
          semantics: "mutable_state",
          primaryKey: ["id"],
          coverageStrategy: "full_inventory",
        },
      ],
    }),
  });
  const request = (extra: Record<string, unknown> = {}) => ({
    connector: "fixture",
    artifactDigest: "fixture",
    wantFull: true,
    source_account: { kind: "fixture", id: "one" },
    owner: { address: owner, leaseId: null },
    ...extra,
  });
  /** One run of one batch (batch 0), ended. */
  const run = async (
    id: string,
    ids: string[],
    extra: Record<string, unknown> = {},
  ) => {
    now++;
    deps.stampClock.refresh(now);
    await sync.intake.begin(id, request(extra));
    await sync.intake.batch(id, {
      batch: 0,
      records: ids.map((k) => ({ stream: "items", data: { id: k } })),
    });
    await sync.intake.end(
      id,
      endRequest({ lastBatch: 0, streams: ["items"], live: ["items"] }),
    );
  };
  const publish = () => sync.cycle();
  /** Another writer's control row, written straight to the registry. */
  const peerWrites = async (version: number, kind: "active" | "tombstone") =>
    expect(
      await registry.post({
        ownerAddress: owner,
        scope: control,
        dataHash: kind === "active" ? hashes.activeData : hashes.tombstoneData,
        metadataHash:
          kind === "active" ? hashes.activeMetadata : hashes.tombstoneMetadata,
        expectedVersion: String(version),
        signature: "0x01",
      }),
    ).toEqual({ kind: "committed" });
  const keys = async () =>
    (
      await db.query<{ record_key: string }>(
        "SELECT record_key FROM records WHERE connection_id=? ORDER BY record_key",
        [connectionId],
      )
    ).map((r) => r.record_key);
  const state = async () =>
    (
      await db.query<{
        control_state: string;
        control_version: number;
        generation: number;
      }>(
        "SELECT control_state, control_version, generation FROM connections WHERE connection_id=?",
        [connectionId],
      )
    )[0];
  return {
    db,
    deps,
    sync,
    registry,
    hashes,
    run,
    publish,
    peerWrites,
    keys,
    state,
    request,
  };
}

/**
 * The device holds connection generation 3 (reconnect of delete V=2) with two
 * ended runs: batch 0 of each, both committed to `records`, none published.
 */
async function reconnected() {
  const w = await world();
  // Lifetime 1: saved and published (control v1).
  await w.run("r1", ["old"]);
  await w.publish();
  expect((await w.registry.read(control)).found).toBe(true);
  // Delete V=2 is written elsewhere and adopted here.
  await w.peerWrites(2, "tombstone");
  await w.publish();
  expect(await w.state()).toMatchObject({
    control_state: "deleted",
    control_version: 2,
  });
  expect(await w.keys()).toEqual([]);
  const deleted = await w.registry.read(control);
  // Explicit reconnect: control v3, active.
  await w.run("r2", ["new-1"], { connect: true });
  expect(await w.state()).toMatchObject({
    control_state: "active",
    control_version: 3,
    generation: 3,
  });
  // A second run ends with rows committed and unpublished.
  await w.run("r3", ["new-2"]);
  expect(await w.keys()).toEqual(["new-1", "new-2"]);
  return { ...w, deleted };
}

it("a stale delete V seen by publish's precondition verdict does not purge the reconnected V+1 lifetime", async () => {
  const w = await reconnected();
  // The barrier: the registry answers publish's commit with the old verdict
  // (control row deleted at V=2) once, then behaves as it did.
  let stale = true;
  let reached!: () => void;
  const staleServed = new Promise<void>((resolve) => (reached = resolve));
  const postBatch = w.registry.postBatch!.bind(w.registry);
  w.registry.postBatch = async (request: SignedBatchRequest) => {
    if (stale && request.requires.some((r) => r.scope === control)) {
      stale = false;
      reached();
      return {
        kind: "precondition_failed",
        failure: {
          scope: control,
          reason: "deleted",
          latestVersion: "2",
          deleted: true,
        },
      };
    }
    return postBatch(request);
  };
  await w.publish();
  await staleServed;

  // The registry itself never moved past the reconnect: control v3, active.
  expect(await w.registry.read(control)).toMatchObject({
    found: true,
    version: 3,
    deleted: false,
  });
  // The V+1 control row and both runs' rows survive.
  expect(await w.state()).toMatchObject({
    control_state: "active",
    control_version: 3,
    generation: 3,
  });
  expect(await w.keys()).toEqual(["new-1", "new-2"]);
});

it("adopting a delete older than the local control version changes nothing", async () => {
  const w = await reconnected();
  const evidence = new ConnectionEvidence(w.deps, connectionId, control);
  const deleted = await evidence.control(w.deleted);
  expect(deleted).toMatchObject({ found: true, version: 2 });
  await expect(
    adoptDelete(w.deps, connectionId, { controlVersion: 2 }, evidence),
  ).resolves.toEqual({ result: "stale" });
  expect(await w.state()).toMatchObject({
    control_state: "active",
    control_version: 3,
  });
  expect(await w.keys()).toEqual(["new-1", "new-2"]);
});

it("a duplicate batch 0 is a replay, and a genuine V+2 still purges", async () => {
  const w = await reconnected();
  const batch0 = {
    batch: 0,
    records: [{ stream: "items", data: { id: "new-2" } }],
  };
  // The ended run's batch 0 again: a replay, never a second apply or a purge.
  await w.sync.intake.batch("r3", batch0).catch(() => undefined);
  expect(await w.keys()).toEqual(["new-1", "new-2"]);
  // A genuine delete V+2 = 4 of the live lifetime still purges.
  await w.peerWrites(4, "tombstone");
  await w.publish();
  expect(await w.state()).toMatchObject({
    control_state: "deleted",
    control_version: 4,
  });
  expect(await w.keys()).toEqual([]);
});

type SignedBatchRequest = SignedRegistryBatch;
