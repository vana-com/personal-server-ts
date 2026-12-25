import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
// Durable run publication state: "is ended run R saved?" answered from the
// database alone, after a lost publish reply or a restart.
import { createHash, createHmac } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  canonicalJson,
  controlHashes,
  controlScope,
  deriveKeyCheck,
  logScope,
  pkHash,
} from "@opendatalabs/personal-server-ts-stream-sync";
import {
  MemoryStreamSyncRegistry,
  createMemoryStreamSyncBlobs,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import { RunIntakeError } from "../../../core/src/stream-sync/intake.js";
import type { LocalSyncDeps } from "../../../core/src/localdb/deps.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import { openLocalDb } from "../../../core/src/localdb/open.js";
import { connectionQueue } from "../../../core/src/localdb/queue.js";
import { MIGRATIONS } from "../../../core/src/localdb/schema.js";
import { withOrigin } from "../../../core/src/localdb/merge.js";
import { applyConnection } from "../../../core/src/localdb/device-apply.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import { purgeConnection } from "../../../core/src/localdb/purge.js";
import { createRunEndStore } from "../../../core/src/localdb/run-end.js";
import { unwriteRefusedRun } from "../../../core/src/localdb/unwrite.js";
import { createLocalSync } from "../../../core/src/localdb/sync.js";
import {
  readBeginReceipt,
  readEndReceipt,
  readPublicationStatus,
} from "../../../core/src/localdb/run-receipts.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

const CONNECTOR = "test-conn";
const NS = "";
const OWNER = "0x0000000000000000000000000000000000000001";
const CONNECTION_ID = controlScope(CONNECTOR, NS);
const A = "stream-a";
const B = "stream-b";
const CONTROL = controlScope(CONNECTOR, NS);
const keccak = async (data: Uint8Array) => keccak_256(data);
const sha256 = (data: string) =>
  createHash("sha256").update(data).digest("hex");

type World = {
  dir: string;
  driver: SqlDriver;
  deps: LocalSyncDeps;
  registry: MemoryStreamSyncRegistry;
};
const worlds: World[] = [];
afterEach(async () => {
  for (const world of worlds.splice(0)) {
    await world.driver.close().catch(() => {});
    rmSync(world.dir, { recursive: true, force: true });
  }
});

async function openDeps(world: Pick<World, "dir" | "registry">, blobs: object) {
  const driver = openBetterSqlite3(join(world.dir, "db.sqlite"));
  await openLocalDb(driver, {
    owner: OWNER,
    network: "test",
    deviceId: "test-device",
  });
  let op = 0;
  const deps: LocalSyncDeps = {
    db: driver,
    queue: connectionQueue(),
    ownerAddress: OWNER,
    registry: world.registry,
    blobs: blobs as LocalSyncDeps["blobs"],
    keys: {
      namespaceHmac: async (message) =>
        createHmac("sha256", Buffer.from("test-namespace-key"))
          .update(message)
          .digest(),
      encrypt: async (_scope, clear) => clear,
      encryptPart: async (_scope, clear) => clear,
      decrypt: async (_scope, cipher) => cipher,
    },
    signer: {
      signAddData: async () => ("0x" + "0".repeat(128)) as `0x${string}`,
    },
    logger: { info: () => {}, warn: () => {} },
    stampClock: testStampClock(() => 1780000000000),
    now: () => 1780000000000,
    newOp: () => `op-${++op}`,
    partTargetBytes: 4096,
  };
  return { driver, deps };
}

const blobsByWorld = new WeakMap<World, object>();

async function makeWorld(
  streams: readonly string[] = [A],
  existingDir?: string,
): Promise<World> {
  const dir =
    existingDir ?? mkdtempSync(join(process.cwd(), ".run-publication-"));
  const registry = new MemoryStreamSyncRegistry();
  const blobs = createMemoryStreamSyncBlobs();
  const { driver, deps } = await openDeps({ dir, registry }, blobs);
  const world: World = { dir, driver, deps, registry };
  blobsByWorld.set(world, blobs);
  worlds.push(world);
  const hashes = await controlHashes(
    keccak,
    await deriveKeyCheck(deps.keys.namespaceHmac),
  );
  await registry.post({
    ownerAddress: OWNER,
    scope: CONTROL,
    dataHash: hashes.activeData,
    metadataHash: hashes.activeMetadata,
    expectedVersion: "1",
    signature: "0x00",
  });
  await driver.batch([
    {
      sql: `INSERT INTO connections (connection_id, connector, ns, generation, control_state, control_version)
            VALUES (?, ?, ?, 1, 'active', 1)`,
      params: [CONNECTION_ID, CONNECTOR, NS],
    },
    ...streams.map((stream) => ({
      sql: `INSERT INTO stream_state (connection_id, stream, primary_key, semantics, incremental, publish_watermark)
            VALUES (?, ?, '["id"]', 'mutable_state', 0, 0)`,
      params: [CONNECTION_ID, stream],
    })),
  ]);
  return world;
}

/** Close the database and open the same file again: a process restart. */
async function restart(world: World): Promise<void> {
  await world.driver.close();
  const { driver, deps } = await openDeps(world, blobsByWorld.get(world)!);
  world.driver = driver;
  world.deps = deps;
}

/** One publish of the connection through its log (a registry with the batch route). */
async function publish(deps: LocalSyncDeps, connectionId: string) {
  const results = await publishLog(deps, connectionId);
  if (results === null) throw new Error("the registry has no batch route");
  return results;
}

const BEGIN_REQUEST = JSON.stringify({
  connector: CONNECTOR,
  artifactDigest: "digest",
});

/** A run that collected rows for its streams, as begin and batch leave it. */
async function collect(
  world: World,
  runId: string,
  o: number,
  streams: Readonly<Record<string, readonly string[]>> = { [A]: ["x"] },
  options: { full?: boolean } = {},
): Promise<void> {
  const statements = [
    {
      sql: `INSERT INTO runs (run_id, connection_id, o, generation, artifact_version, collection_mode,
              state, last_batch, begin_request, begin_response, delete_connector, delete_epoch, account)
            VALUES (?, ?, ?, 1, '1.0.0', 'incremental', 'collecting', 0, ?, ?, ?, 0, 'one')`,
      params: [
        runId,
        CONNECTION_ID,
        o,
        BEGIN_REQUEST,
        JSON.stringify({ runId, status: "collecting" }),
        CONNECTOR,
      ],
    },
  ];
  for (const [stream, ids] of Object.entries(streams)) {
    statements.push({
      sql: `INSERT INTO run_streams (run_id, stream, delete_snapshot, primary_key, profile_version, full_read)
            VALUES (?, ?, 0, '["id"]', '1.0.0', ?)`,
      params: [runId, stream, options.full === false ? 0 : 1],
    });
    for (const id of ids) {
      const body = canonicalJson({ id });
      statements.push({
        sql: `INSERT INTO run_rows (run_id, stream, pk_hash, record_key, body, body_sha256) VALUES (?, ?, ?, ?, ?, ?)`,
        params: [
          runId,
          stream,
          await pkHash(
            async (b) =>
              new Uint8Array(createHash("sha256").update(b).digest()),
            JSON.parse(body),
            ["id"],
          ),
          id,
          body,
          sha256(body),
        ],
      });
    }
  }
  await world.deps.db.batch(statements);
}

async function endRun(world: World, runId: string, streams = [A]) {
  return createRunEndStore(world.deps).end(
    runId,
    endRequest({ lastBatch: 0, live: streams }),
  );
}

const status = (world: World, runId: string) =>
  readPublicationStatus(world.deps.db, runId);
const stateOf = (result: Awaited<ReturnType<typeof status>>, stream: string) =>
  result.streams.find((s) => s.name === stream);
const LOG = logScope(CONNECTOR, NS);
/** The registry row a publication lands on: the connection's log. */
const head = async (world: World) => {
  const read = await world.registry.read(LOG);
  if (!read.found) throw new Error("no registry log row");
  return read;
};
const logPosts = (world: World) =>
  world.registry.log.filter((post) => post.scope === LOG);
const failLog = (world: World, active: () => boolean) => {
  world.registry.beforePost = async (request) => {
    if (active() && request.scope === LOG)
      throw new Error("storage unavailable");
  };
};

describe("run publication state", () => {
  it("answers saved after the publish reply is lost and the process restarts", async () => {
    const world = await makeWorld();
    await collect(world, "r1", 1000);
    const endReceipt = await endRun(world, "r1");
    const savedReceipt = JSON.stringify(
      (await world.deps.db.query("SELECT end_response FROM runs"))[0],
    );
    expect((await status(world, "r1")).state).toBe("pending");

    await publish(world.deps, CONNECTION_ID); // the reply is dropped
    await restart(world);

    const after = await status(world, "r1");
    const registered = await head(world);
    expect(after).toEqual({
      runId: "r1",
      state: "published",
      streams: [
        {
          name: A,
          state: "published",
          publication: {
            generation: 1,
            version: registered.version,
            dataHash: registered.dataHash,
            watermark: 1,
          },
        },
      ],
    });
    // The end receipt is immutable, and a repeated begin still gets it back.
    expect(
      JSON.stringify(
        (await world.deps.db.query("SELECT end_response FROM runs"))[0],
      ),
    ).toBe(savedReceipt);
    expect(
      await readBeginReceipt(world.deps.db, "r1", JSON.parse(BEGIN_REQUEST)),
    ).toMatchObject({
      status: "ended",
      receipt: { ...endReceipt, stuck: false },
    });
    // Asking uploads nothing and posts nothing.
    const posts = world.registry.log.length;
    await status(world, "r1");
    expect(world.registry.log).toHaveLength(posts);
  });

  it("stays pending while the publication fails, then flips in the publishing batch", async () => {
    const world = await makeWorld();
    await collect(world, "r1", 1000);
    await endRun(world, "r1");
    const before = await readEndReceipt(world.deps.db, "r1");
    let down = true;
    failLog(world, () => down);

    await expect(publish(world.deps, CONNECTION_ID)).rejects.toThrow(
      "storage unavailable",
    );
    expect((await status(world, "r1")).state).toBe("pending");
    expect(await readEndReceipt(world.deps.db, "r1")).toEqual(before);

    down = false;
    await publish(world.deps, CONNECTION_ID);
    expect((await status(world, "r1")).state).toBe("published");
    // Head and evidence moved together: the stored head is the evidence's head.
    const [state] = await world.deps.db.query(
      "SELECT head_version, head_data_hash FROM stream_state",
    );
    expect(stateOf(await status(world, "r1"), A)?.publication).toMatchObject({
      version: state!.head_version,
      dataHash: state!.head_data_hash,
    });
  });

  it("writes evidence when no new publication is needed, so the watermark does not grow", async () => {
    const world = await makeWorld();
    await collect(world, "r1", 1000, { [A]: ["x"] }, { full: false });
    await endRun(world, "r1");
    await publish(world.deps, CONNECTION_ID);
    const posts = logPosts(world).length;

    // A later run found nothing new. Nothing is posted, yet it is saved.
    await collect(world, "r2", 2000, { [A]: [] }, { full: false });
    await endRun(world, "r2");
    expect((await status(world, "r2")).state).toBe("pending");
    const [again] = await publish(world.deps, CONNECTION_ID);
    // The call started with pending run evidence. Completion reports its
    // durable acknowledgement even though no segment needed posting.
    expect(again).toMatchObject({
      outcome: "published",
      watermark: 1,
      publication: { runIds: ["r2"], head: { version: 1 } },
    });
    expect(logPosts(world)).toHaveLength(posts);
    expect(stateOf(await status(world, "r2"), A)?.publication).toMatchObject({
      version: 1,
      watermark: 1,
    });
    expect((await status(world, "r2")).state).toBe("published");
    // Older evidence is not rewritten by the later publication.
    expect((await status(world, "r1")).state).toBe("published");
  });

  it("does not promote a noop run while a local change is still unacknowledged", async () => {
    const world = await makeWorld();
    await collect(world, "r1", 1000, { [A]: ["x"] }, { full: false });
    await endRun(world, "r1");
    await publish(world.deps, CONNECTION_ID);

    // A local change the registry head does not hold yet, then a run that
    // found nothing: its plan is a noop, but "saved" would be false.
    const localBody = canonicalJson({ id: "local-only" });
    const localKey = await pkHash(
      async (b) => new Uint8Array(createHash("sha256").update(b).digest()),
      JSON.parse(localBody),
      ["id"],
    );
    await world.deps.db.batch(
      withOrigin("local", [
        {
          sql: `INSERT INTO records (connection_id, stream, pk_hash, record_key, stamp_o, stamp_r, body, body_sha256)
                VALUES (?, ?, ?, 'local-only', 1500, 'local', ?, ?)`,
          params: [CONNECTION_ID, A, localKey, localBody, sha256(localBody)],
        },
      ]),
    );
    await collect(world, "r2", 2000, { [A]: [] }, { full: false });
    await endRun(world, "r2");
    failLog(world, () => true);

    await expect(publish(world.deps, CONNECTION_ID)).rejects.toThrow(
      "storage unavailable",
    );
    expect((await status(world, "r2")).state).toBe("pending");
  });

  it("reads an empty full run as published once the log carries what it removed", async () => {
    const world = await makeWorld();
    await collect(world, "r1", 1000, { [A]: ["x"] }, { full: false });
    await endRun(world, "r1");
    await publish(world.deps, CONNECTION_ID);
    await collect(world, "r2", 2000, { [A]: [] });
    await endRun(world, "r2");
    expect((await status(world, "r2")).state).toBe("pending");
    await publish(world.deps, CONNECTION_ID);
    expect((await status(world, "r2")).state).toBe("published");
    const posts = logPosts(world).length;
    await publish(world.deps, CONNECTION_ID);
    expect(logPosts(world)).toHaveLength(posts);
  });

  it("never marks published when the crash is after the CAS, then recovers through the hash-equal path", async () => {
    const world = await makeWorld();
    await collect(world, "r1", 1000);
    await endRun(world, "r1");
    world.registry.afterPost = async (request) => {
      if (request.scope === LOG)
        throw new Error("crash after the registry committed");
    };
    await expect(publish(world.deps, CONNECTION_ID)).rejects.toThrow(
      "crash after",
    );
    expect(logPosts(world)).toHaveLength(1);
    expect((await status(world, "r1")).state).toBe("pending");

    world.registry.afterPost = undefined;
    await restart(world);
    await publish(world.deps, CONNECTION_ID);
    expect(logPosts(world)).toHaveLength(1); // matched the head, no second post
    expect(stateOf(await status(world, "r1"), A)?.publication?.version).toBe(1);
    expect((await status(world, "r1")).state).toBe("published");
  });

  describe("pending work already overtaken locally", () => {
    // The real apply sees the registry; the test only changes what it reads.
    async function hashesOf(world: World) {
      return controlHashes(
        keccak,
        await deriveKeyCheck(world.deps.keys.namespaceHmac),
      );
    }
    async function pendingRun() {
      const world = await makeWorld();
      await collect(world, "r1", 1000);
      await endRun(world, "r1");
      expect((await status(world, "r1")).state).toBe("pending");
      return world;
    }
    const readsAs =
      (
        world: World,
        scope: string,
        row: { version: number; data: string; metadata: string },
        deleted: boolean,
      ) =>
      (deps: LocalSyncDeps): LocalSyncDeps => ({
        ...deps,
        registry: {
          ...world.registry,
          read: async (s: string) =>
            s === scope
              ? {
                  found: true as const,
                  version: row.version,
                  dataHash: row.data,
                  metadataHash: row.metadata,
                  deleted,
                }
              : world.registry.read(s),
          listStreamRows: async () => [],
          listControlRows: async () => [],
          post: world.registry.post.bind(world.registry),
        } as LocalSyncDeps["registry"],
      });

    it("reads superseded right after an applied generation reset, with no publish between", async () => {
      const world = await pendingRun();
      const hashes = await hashesOf(world);
      await applyConnection(
        readsAs(
          world,
          CONTROL,
          {
            version: 2,
            data: hashes.activeData,
            metadata: hashes.activeMetadata,
          },
          false,
        )(world.deps),
        CONNECTION_ID,
      );
      const [connection] = await world.deps.db.query(
        "SELECT generation, control_state FROM connections",
      );
      expect(connection).toMatchObject({
        generation: 2,
        control_state: "active",
      });
      expect(await status(world, "r1")).toMatchObject({
        state: "superseded",
        streams: [
          { name: A, state: "superseded", reason: "generation_changed" },
        ],
      });
    });

    it("keeps a run with no admitted generation pending", async () => {
      const world = await pendingRun();
      await world.deps.db.batch([
        { sql: "UPDATE runs SET generation = NULL" },
        { sql: "UPDATE connections SET generation = 2" },
      ]);
      expect((await status(world, "r1")).state).toBe("pending");
    });

    it("keeps a run admitted at the current generation pending", async () => {
      const world = await pendingRun();
      expect((await status(world, "r1")).streams[0]?.state).toBe("pending");
    });
  });

  describe("after publication", () => {
    async function published(streams: readonly string[] = [A, B]) {
      const world = await makeWorld(streams);
      await collect(
        world,
        "r1",
        1000,
        Object.fromEntries(streams.map((stream) => [stream, ["x"]])),
      );
      await endRun(world, "r1", [...streams]);
      await publish(world.deps, CONNECTION_ID);
      expect((await status(world, "r1")).state).toBe("published");
      return world;
    }

    it("is superseded once the connection is deleted, whatever the old watermark", async () => {
      const world = await published();
      const [mark] = await world.deps.db.query(
        "SELECT MIN(publish_watermark) AS w FROM stream_state",
      );
      expect(mark!.w).toBeGreaterThan(0);
      await purgeConnection(world.deps, CONNECTION_ID, { controlVersion: 2 });
      const result = await status(world, "r1");
      expect(result.state).toBe("superseded");
      expect(result.streams.map((s) => s.reason)).toEqual([
        "connection_deleted",
        "connection_deleted",
      ]);
      // The evidence stays; only the verdict changes.
      expect(result.streams[0]?.publication).toBeDefined();
    });

    it("is superseded when the generation changed or a delete is requested", async () => {
      const world = await published();
      await world.deps.db.batch([
        { sql: "UPDATE connections SET generation = 2" },
      ]);
      expect(await status(world, "r1")).toMatchObject({
        state: "superseded",
        streams: [
          { reason: "generation_changed" },
          { reason: "generation_changed" },
        ],
      });
      await world.deps.db.batch([
        { sql: "UPDATE connections SET generation = 1" },
        {
          sql: "INSERT INTO delete_intents (connector, delete_id, intent) VALUES (?, 'd', 'x')",
          params: [CONNECTOR],
        },
      ]);
      expect((await status(world, "r1")).streams[0]?.reason).toBe(
        "connection_delete_requested",
      );
    });

    it("is superseded when the stream was deleted after publication", async () => {
      const world = await published([A]);
      await world.deps.db.batch([
        { sql: "UPDATE stream_state SET last_delete_version = 5" },
      ]);
      expect((await status(world, "r1")).streams[0]).toMatchObject({
        state: "superseded",
        reason: "stream_deleted",
      });
    });

    it("reads one snapshot while a delete lands", async () => {
      const world = await published();
      const reads: Awaited<ReturnType<typeof status>>[] = [];
      await Promise.all([
        purgeConnection(world.deps, CONNECTION_ID, { controlVersion: 2 }),
        ...Array.from({ length: 40 }, async () => {
          reads.push(await status(world, "r1"));
        }),
      ]);
      expect(reads.length).toBe(40);
      // Every read is wholly before or wholly after the delete.
      for (const read of reads)
        expect(new Set(read.streams.map((s) => s.state)).size).toBe(1);
      expect((await status(world, "r1")).state).toBe("superseded");
    });

    it("keeps its evidence after record changes are compacted and staged rows are gone", async () => {
      const world = await published([A]);
      const counts = await world.deps.db.query(
        `SELECT (SELECT COUNT(*) FROM record_changes) AS changes,
                (SELECT COUNT(*) FROM run_rows) AS staged`,
      );
      expect(counts).toEqual([{ changes: 0, staged: 0 }]);
      await restart(world);
      expect((await status(world, "r1")).state).toBe("published");
    });
  });

  it("commits a multi-stream run in one log write: pending in every stream while it fails, published in every stream after", async () => {
    const world = await makeWorld([A, B]);
    await collect(world, "r1", 1000, { [A]: ["a1"], [B]: ["b1"] });
    await endRun(world, "r1", [A, B]);
    let down = true;
    failLog(world, () => down);
    await expect(publish(world.deps, CONNECTION_ID)).rejects.toThrow();

    const partial = await status(world, "r1");
    expect(partial.state).toBe("pending");
    expect(partial.streams.map((s) => [s.name, s.state])).toEqual([
      [A, "pending"],
      [B, "pending"],
    ]);

    await restart(world);
    down = false;
    await publish(world.deps, CONNECTION_ID);
    const done = await status(world, "r1");
    expect(done.state).toBe("published");
    expect(stateOf(done, A)?.publication?.version).toBe(1);
    expect(stateOf(done, B)?.publication?.version).toBe(1);
    expect(logPosts(world)).toHaveLength(1);
  });

  it("never compares the publish watermark with the run's observation time", async () => {
    // A tiny observation time under a large prior watermark: not saved.
    const small = await makeWorld();
    await small.deps.db.batch([
      { sql: "UPDATE stream_state SET publish_watermark = 100" },
    ]);
    await collect(small, "r1", 1);
    await endRun(small, "r1");
    expect((await status(small, "r1")).state).toBe("pending");

    // A huge observation time over a tiny sequence: saved once published.
    const huge = await makeWorld();
    await collect(huge, "r1", 8_000_000_000_000_000);
    await endRun(huge, "r1");
    await publish(huge.deps, CONNECTION_ID);
    expect(stateOf(await status(huge, "r1"), A)?.publication?.watermark).toBe(
      1,
    );
    expect((await status(huge, "r1")).state).toBe("published");
  });

  it("leaves a run from before the column unknown, even after a later publication", async () => {
    const dir = mkdtempSync(join(process.cwd(), ".run-publication-"));
    const old = openBetterSqlite3(join(dir, "db.sqlite"));
    const last = MIGRATIONS.findIndex((statements) =>
      statements.some((sql) =>
        sql.includes("ALTER TABLE run_streams ADD COLUMN publication_state"),
      ),
    );
    for (const [index, sqls] of MIGRATIONS.slice(0, last).entries())
      await old.batch([
        ...sqls.map((sql) => ({ sql })),
        { sql: `PRAGMA user_version = ${index + 1}` },
      ]);
    await old.batch([
      {
        sql: `INSERT INTO runs (run_id, connection_id, o, generation, artifact_version, collection_mode, state, last_batch)
              VALUES ('old', ?, 500, 1, '1.0.0', 'incremental', 'ended', 0)`,
        params: [CONNECTION_ID],
      },
      {
        sql: `INSERT INTO run_streams (run_id, stream, delete_snapshot, primary_key, profile_version, full_read, decision)
              VALUES ('old', 'stream-a', 0, '["id"]', '1.0.0', 1, 'publish')`,
      },
    ]);
    await old.close();
    const world = await makeWorld([A], dir);

    expect(await status(world, "old")).toMatchObject({
      state: "unknown",
      streams: [{ name: A, state: "unknown" }],
    });
    await collect(world, "new", 2000);
    await endRun(world, "new");
    await publish(world.deps, CONNECTION_ID);
    expect((await status(world, "new")).state).toBe("published");
    expect((await status(world, "old")).state).toBe("unknown");
  });

  it("never reads a run that was refused, discarded or checkpoint-only as saved", async () => {
    // Refused at publish: accepted at end, then the registry head needs a newer connector.
    const refused = await makeWorld();
    await collect(refused, "r1", 1000);
    await endRun(refused, "r1");
    expect((await status(refused, "r1")).state).toBe("pending");
    await refused.deps.db.batch([
      {
        sql: `UPDATE stream_state SET floor_version = '2.0.0'`,
      },
    ]);
    await publish(refused.deps, CONNECTION_ID);
    expect(await status(refused, "r1")).toMatchObject({
      state: "unknown",
      reason: "no_accepted_streams",
      streams: [
        { name: A, state: "superseded", reason: "connector_update_required" },
      ],
    });

    // Failed run: every stream discarded.
    const failed = await makeWorld();
    await collect(failed, "r1", 1000);
    await createRunEndStore(failed.deps).abort("r1", "failed");
    expect(await status(failed, "r1")).toMatchObject({
      state: "unknown",
      streams: [{ state: "superseded", reason: "failed" }],
    });

    // A run that ended with no stream at all: checkpoint only.
    const bare = await makeWorld();
    await bare.deps.db.batch([
      {
        sql: `INSERT INTO runs (run_id, connection_id, o, generation, artifact_version, collection_mode, state, last_batch, delete_connector, delete_epoch)
              VALUES ('r1', ?, 1000, 1, '1.0.0', 'incremental', 'collecting', 0, ?, 0)`,
        params: [CONNECTION_ID, CONNECTOR],
      },
    ]);
    await createRunEndStore(bare.deps).end(
      "r1",
      endRequest({ lastBatch: 0, checkpoints: { x: 1 } }),
    );
    expect(await readEndReceipt(bare.deps.db, "r1")).toMatchObject({
      result: "checkpoint_only",
    });
    expect(await status(bare, "r1")).toEqual({
      runId: "r1",
      state: "unknown",
      reason: "no_accepted_streams",
      streams: [],
    });

    // A run still collecting is not saved either.
    const open = await makeWorld();
    await collect(open, "r1", 1000);
    expect(await status(open, "r1")).toEqual({
      runId: "r1",
      state: "unknown",
      reason: "run_not_ended",
      streams: [],
    });
  });

  it("marks a run refused after end superseded with the refusal reason", async () => {
    const world = await makeWorld();
    await collect(world, "r1", 1000);
    await endRun(world, "r1");
    await unwriteRefusedRun(world.deps, {
      connectionId: CONNECTION_ID,
      stream: A,
      runId: "r1",
      reason: "out_of_order",
    });
    expect((await status(world, "r1")).streams[0]).toMatchObject({
      state: "superseded",
      reason: "out_of_order",
    });
    expect(
      await world.deps.db.query(
        "SELECT decision, publication_state, publication_reason FROM run_streams",
      ),
    ).toEqual([
      {
        decision: "refused",
        publication_state: "superseded",
        publication_reason: "out_of_order",
      },
    ]);
  });

  it("a run refused after end leaves no cursor to publish", async () => {
    const world = await makeWorld();
    await collect(world, "r1", 1000);
    await createRunEndStore(world.deps).end(
      "r1",
      endRequest({ lastBatch: 0, live: [A], checkpoints: { [A]: "C1" } }),
    );
    const pending = () =>
      world.deps.db.query<{ cursor_unpublished: string | null }>(
        "SELECT cursor_unpublished FROM stream_state WHERE stream = ?",
        [A],
      );
    expect((await pending())[0]!.cursor_unpublished).not.toBeNull();
    await unwriteRefusedRun(world.deps, {
      connectionId: CONNECTION_ID,
      stream: A,
      runId: "r1",
      reason: "connector_update_required",
    });
    expect(await pending()).toEqual([{ cursor_unpublished: null }]);
  });

  it("says a newer replacing run supersedes older runs, but a per-key overwrite does not", async () => {
    const world = await makeWorld();
    await collect(world, "r1", 1000, { [A]: ["a", "b"] });
    await endRun(world, "r1");
    await publish(world.deps, CONNECTION_ID);

    // A later incremental run overwrites key a. The old run was still saved:
    // "saved" is a historical fact, not a claim that its bodies are current.
    await collect(world, "r2", 2000, { [A]: ["a"] }, { full: false });
    await endRun(world, "r2");
    await publish(world.deps, CONNECTION_ID);
    expect((await status(world, "r1")).state).toBe("published");
    expect((await status(world, "r2")).state).toBe("published");

    // A newer replacing run drops everything below it.
    await collect(world, "r3", 3000, { [A]: ["c"] });
    const head1 = await head(world);
    await endRun(world, "r3");
    await world.deps.db.batch([
      {
        sql: `UPDATE run_streams SET replace = 1, basis_version = ?, basis_generation = 1, basis_data_hash = ? WHERE run_id = 'r3'`,
        params: [head1.version, head1.dataHash],
      },
    ]);
    await publish(world.deps, CONNECTION_ID);
    expect((await status(world, "r3")).state).toBe("published");
    for (const older of ["r1", "r2"])
      expect((await status(world, older)).streams[0]).toMatchObject({
        state: "superseded",
        reason: "replaced_by:r3",
        publication: { version: expect.any(Number) },
      });
  });

  describe("authorization and binding", () => {
    it("fails like the other intake reads for an unknown run, another owner or another connector", async () => {
      const world = await makeWorld();
      await collect(world, "r1", 1000);
      await endRun(world, "r1");
      const sync = createLocalSync(world.deps, {
        resolveArtifact: () => null,
      });
      const code = (work: Promise<unknown>) =>
        work.then(
          () => "answered",
          (error) => (error instanceof RunIntakeError ? error.code : error),
        );
      expect(await code(sync.intake.publicationStatus("missing"))).toBe("gone");
      expect(
        await code(
          sync.intake.publicationStatus("r1", {
            owner: "0x0000000000000000000000000000000000000002",
          }),
        ),
      ).toBe("owner_mismatch");
      expect(
        await code(
          sync.intake.publicationStatus("r1", { connector: "other-conn" }),
        ),
      ).toBe("run_conflict");
      expect(
        await code(
          sync.intake.publicationStatus("r1", {
            owner: OWNER.toUpperCase().replace("0X", "0x"),
            connector: CONNECTOR,
          }),
        ),
      ).toBe("answered");
    });
  });
});
