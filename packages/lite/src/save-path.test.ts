import { testStampClock } from "../../core/src/test-utils/stamp-clock.js";
// The save path of a Web write: begin, batch and end a run on a Personal Server
// that has the log protocol and publish-while-collecting on, a sync manager
// running, then `handle.publish()`: what a connect-sheet save awaits.
//
// Real Lite runtime, real SQLite, the real gateway adapter over a fake gateway.
// Only the wire is simulated: every registry request and every blob PUT takes
// a fixed delay, so what overlaps and what waits for what shows in the times.
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import {
  createOwnerKeyring,
  signOwnerMasterKey,
} from "@opendatalabs/personal-server-ts-core/keys";
import {
  TOMBSTONE_DATA_HASH,
  TOMBSTONE_METADATA_HASH,
} from "@opendatalabs/personal-server-ts-core/sync";
import type {
  SqlDriver,
  SqlValue,
} from "@opendatalabs/personal-server-ts-core/localdb";
import {
  createGatewayStreamSyncRegistry,
  createMemoryStreamSyncBlobs,
  createStreamSyncKeyPorts,
  type RawEndV1,
  type StreamSyncBlobs,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import {
  controlScope,
  decodeSegment,
  logScope,
  streamScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { openBetterSqlite3 } from "../../server/src/localdb/better-sqlite3-driver.js";
import { createFakeGateway } from "../../server/src/localdb/fake-gateway.js";
import { endRequest } from "../../core/src/test-utils/run-end.js";
import {
  startPersonalServer,
  type PersonalServerLitePublishOptions,
} from "./client.js";
import { createMockPsLiteGateway } from "./test-support/gateway.js";
import { createBearerTokenPsLiteAuth } from "./runtime.js";
import {
  createMemoryModeRecordStore,
  type ModeRecordStore,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import type { PsLitePersistenceBundle } from "./persistence.js";
import {
  createMemoryPsLiteAccessLogStore,
  createMemoryPsLiteStateStore,
  createMemoryPsLiteStorage,
  createMemoryPsLiteTokenStore,
} from "./test-support/memory.js";
import {
  createInMemoryMcpConnectionStore,
  createInMemoryMcpOAuthAuthorizationStore,
} from "@opendatalabs/personal-server-ts-core/mcp";

function memoryBundle(): PsLitePersistenceBundle {
  return {
    storage: createMemoryPsLiteStorage(),
    state: createMemoryPsLiteStateStore(),
    tokens: createMemoryPsLiteTokenStore(),
    accessLog: createMemoryPsLiteAccessLogStore(),
    mcpConnections: createInMemoryMcpConnectionStore(),
    mcpOAuthAuthorizations: createInMemoryMcpOAuthAuthorizationStore(),
    relayTlsIdentity: { read: () => null, write: () => {} },
  };
}

const WIRE_MS = 40;
const CONNECTOR = "acme";
const OWNER_TOKEN = "save-path-owner";
const LOG = logScope(CONNECTOR, "");
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

let ownerAddress: `0x${string}`;
let ownerSignature: `0x${string}`;
beforeAll(async () => {
  const account = privateKeyToAccount(`0x${"11".repeat(32)}`);
  ownerAddress = account.address;
  ownerSignature = await signOwnerMasterKey(account);
});

const servers: Awaited<ReturnType<typeof startPersonalServer>>[] = [];
afterEach(async () => {
  for (const server of servers.splice(0)) await server.stop();
  vi.unstubAllGlobals();
});

/** One Personal Server over a timed wire, and what the wire saw. */
async function savePathWorld(
  autoStartSync = true,
  publishWhileCollecting = true,
  {
    streams = { items: undefined },
    putMs = WIRE_MS,
    active = autoStartSync,
    beforePut,
  }: {
    streams?: Readonly<
      Record<string, "singleton_presence" | "full_inventory" | undefined>
    >;
    putMs?: number;
    active?: boolean;
    beforePut?: () => Promise<void>;
  } = {},
) {
  const gateway = createFakeGateway({
    owner: ownerAddress,
    isTombstone: ({ dataHash, metadataHash }) =>
      dataHash === TOMBSTONE_DATA_HASH &&
      metadataHash === TOMBSTONE_METADATA_HASH,
  });
  /** Each registry commit of the connection's log that was sent, and whether it landed. */
  const commits: { readonly landed: boolean }[] = [];
  const registryCalls: { method: string; path: string; ms: number }[] = [];
  /** Holds every registry listing until `releaseListings` (see the second test). */
  let releaseListings!: () => void;
  const listingsHeld = new Promise<void>((r) => (releaseListings = r));
  let holdListings = false;
  let failListings = false;
  const reads: string[] = [];
  const timedFetch = (async (input: string, init?: RequestInit) => {
    const started = performance.now();
    const method = init?.method ?? "GET";
    const path = new URL(input).pathname;
    if (method === "GET") reads.push(path);
    await sleep(WIRE_MS);
    if (
      failListings &&
      (init?.method ?? "GET") === "GET" &&
      new URL(input).pathname === "/v1/data"
    )
      throw new TypeError("listing unreachable");
    if (
      holdListings &&
      (init?.method ?? "GET") === "GET" &&
      new URL(input).pathname === "/v1/data"
    )
      await listingsHeld;
    const response = await gateway.fetch(input, init);
    registryCalls.push({
      method,
      path,
      ms: Math.round(performance.now() - started),
    });
    if (method === "POST" && path === "/v1/data/batch") {
      const body = JSON.parse(String(init?.body)) as {
        rows: { scope: string }[];
      };
      if (body.rows.some((row) => row.scope === LOG))
        commits.push({ landed: response.ok });
    }
    return response;
  }) as unknown as typeof fetch;
  const inner = createMemoryStreamSyncBlobs();
  const segmentPuts: string[] = [];
  const puts: { key: string; bytes: number; at: number; ms: number }[] = [];
  let siblingUploadDelay = 0;
  const blobs: StreamSyncBlobs = {
    ...inner,
    governor: inner.governor,
    async put(key, bytes) {
      const at = performance.now();
      if (beforePut) await beforePut();
      await sleep(putMs);
      if (key.startsWith(`${LOG}/s-`)) segmentPuts.push(key);
      else if (siblingUploadDelay > 0) await sleep(siblingUploadDelay);
      await inner.put(key, bytes);
      puts.push({
        key,
        bytes: bytes.length,
        at,
        ms: Math.round(performance.now() - at),
      });
    },
    get: inner.get,
    exists: inner.exists,
  };
  const modes: ModeRecordStore = createMemoryModeRecordStore();
  await modes.save(ownerAddress.toLowerCase(), {
    answer: "on",
    generation: 0,
    receivedAt: 1,
  });
  const timings: { connectionId: string; totalMs: number; phases: string[] }[] =
    [];
  const logger = {
    info: (payload: (typeof timings)[number], message: string) => {
      if (message === "stream sync: log publish timings") timings.push(payload);
    },
    warn: () => {},
    error: () => {},
    debug: () => {},
  } as never;
  const sqlCalls = { queries: 0, batches: 0 };
  let queryDelayMs = 0;
  const openDriver = async (): Promise<SqlDriver> => {
    const db = await openBetterSqlite3(":memory:");
    return {
      ...db,
      async query<R extends Record<string, SqlValue>>(
        ...args: Parameters<SqlDriver["query"]>
      ) {
        sqlCalls.queries++;
        if (queryDelayMs > 0) await sleep(queryDelayMs);
        return db.query<R>(...args);
      },
      batch(statements) {
        sqlCalls.batches++;
        return db.batch(statements);
      },
    };
  };
  const server = await startPersonalServer({
    ownerAddress,
    ownerSignature,
    active,
    persistence: memoryBundle(),
    accountModeStore: modes,
    gateway: {
      ...createMockPsLiteGateway(),
      // Keep commit wakes out of tests that drive the writer explicitly.
      getServer: async () =>
        (autoStartSync ? { id: "server-1" } : null) as never,
    },
    relay: false as const,
    auth: createBearerTokenPsLiteAuth({
      ownerToken: OWNER_TOKEN,
      builderToken: "save-path-builder",
    }),
    logger,
    localDb: { openDriver },
    streamSyncStampClock: testStampClock(() => Date.now()),
    streamSyncRegistry: createGatewayStreamSyncRegistry({
      gatewayUrl: "https://gateway.test",
      ownerAddress,
      fetch: timedFetch,
    }),
    streamSyncBlobs: blobs,
    streamSyncPublishWhileCollecting: publishWhileCollecting,
    streamSyncDeclaredStreams: () => Object.keys(streams),
    streamSyncDeclarations: (connector: string) => ({
      connector,
      version: "1",
      streams: Object.entries(streams).map(([name, coverageStrategy]) => ({
        name,
        semantics: "mutable_state" as const,
        primaryKey: ["id"],
        coverageStrategy,
      })),
    }),
    configDefaults: {
      gateway: { url: "https://gateway.local" },
      sync: { enabled: autoStartSync },
    },
  } as never);
  servers.push(server);
  const stage = async (runId: string, connector = CONNECTOR) => {
    await server.streamSyncIntake!.begin(runId, {
      connector,
      artifactDigest: connector,
      join: true,
      owner: { address: ownerAddress, leaseId: null },
      observedAt: Date.now(),
      connect: true,
    });
    await server.streamSyncIntake!.batch(runId, {
      batch: 0,
      records: [
        { stream: "items", data: { id: "1", value: runId } },
        { stream: "items", data: { id: "2" } },
      ],
    });
    return () =>
      server.streamSyncIntake!.end(
        runId,
        endRequest({
          live: ["items"],
          provenFullStreams: ["items"],
          lastBatch: 0,
        }),
      );
  };
  return {
    server,
    stage,
    collect: async (runId: string, connector?: string) => {
      await (
        await stage(runId, connector)
      )();
    },
    commits,
    segmentPuts,
    gateway,
    reads,
    timings,
    puts,
    readBlob: inner.get,
    registryCalls,
    sqlCalls,
    delayQueries: (ms: number) => {
      queryDelayMs = ms;
    },
    delaySiblingUploads: (ms: number) => {
      siblingUploadDelay = ms;
    },
    /** From now on every registry listing rejects. */
    failListings: () => {
      failListings = true;
    },
    /** From now on a registry listing answers only after the returned release. */
    holdListings: () => {
      holdListings = true;
      return releaseListings;
    },
  };
}

describe("the save path of a Web write", () => {
  it("confirms an ended run while four other connections still owe publication", async () => {
    const { server, collect, stage, delaySiblingUploads } = await savePathWorld(
      false,
      false,
    );
    const siblings = ["beta", "gamma", "delta", "epsilon"];
    for (const sibling of siblings) await collect(sibling, sibling);
    const runId = "phone-save";
    const end = await stage(runId);
    delaySiblingUploads(400);

    const started = performance.now();
    await end();
    await server.publish({ runId });
    const confirmation = await server.publicationStatus(runId);
    process.stdout.write(
      `end to confirmation with ${siblings.length} owed connections: ${Math.round(performance.now() - started)} ms\n`,
    );

    expect(confirmation.streams).toMatchObject([
      { name: "items", state: "published" },
    ]);
    for (const sibling of siblings)
      expect((await server.publicationStatus(sibling)).state).toBe("pending");

    // The account pass can still settle all the work the run did not await.
    await server.publish();
    for (const sibling of siblings)
      expect((await server.publicationStatus(sibling)).state).toBe("published");
  });

  it("still publishes other ended runs on the background commit wake", async () => {
    const { server, collect, delaySiblingUploads } = await savePathWorld(
      true,
      false,
    );
    delaySiblingUploads(250);
    await collect("sibling", "beta");
    await collect("phone-save");
    await server.publish({ runId: "phone-save" });
    expect((await server.publicationStatus("phone-save")).state).toBe(
      "published",
    );
    await vi.waitFor(
      async () => {
        expect((await server.publicationStatus("sibling")).state).toBe(
          "published",
        );
      },
      { timeout: 3000 },
    );
  });

  it("rejects an unknown run without publishing the account", async () => {
    const { server, collect } = await savePathWorld(false, false);
    await collect("phone-save");
    await expect(server.publish({ runId: "unknown" })).rejects.toMatchObject({
      code: "gone",
    });
    expect((await server.publicationStatus("phone-save")).state).toBe(
      "pending",
    );
  });

  it("rejects conflicting run and connection scopes before publishing", async () => {
    const { server, collect, segmentPuts } = await savePathWorld(false, false);
    await collect("phone-save");
    const conflictingOptions = {
      runId: "phone-save",
      connections: [controlScope("beta", "")],
    } as unknown as PersonalServerLitePublishOptions;

    await expect(server.publish(conflictingOptions)).rejects.toMatchObject({
      code: "invalid_request",
    });
    expect(segmentPuts).toHaveLength(0);
  });

  it("rejects a saved run when its connection was deleted before publication", async () => {
    const { server, collect, segmentPuts } = await savePathWorld(false, false, {
      active: true,
    });
    await collect("phone-save");
    expect((await server.publicationStatus("phone-save")).state).toBe(
      "pending",
    );
    const deletion = await server.fetch(`/v1/owner/connectors/${CONNECTOR}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${OWNER_TOKEN}` },
    });
    expect(deletion.status).toBe(202);
    expect(await deletion.json()).toMatchObject({ fenced: true });

    await expect(server.publish({ runId: "phone-save" })).rejects.toMatchObject(
      {
        code: "connection_stopped",
      },
    );
    expect(segmentPuts).toHaveLength(0);
  });

  it("does not commit a saved run whose connection was deleted during upload", async () => {
    const uploading = Promise.withResolvers<void>();
    const releaseUpload = Promise.withResolvers<void>();
    const { server, collect, commits } = await savePathWorld(false, false, {
      active: true,
      beforePut: () => {
        uploading.resolve();
        return releaseUpload.promise;
      },
    });
    await collect("phone-save");
    const publish = server.publish({ runId: "phone-save" });
    try {
      await Promise.race([uploading.promise, publish]);
      const deletion = await server.fetch(`/v1/owner/connectors/${CONNECTOR}`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${OWNER_TOKEN}` },
      });
      expect(deletion.status).toBe(202);
      expect(await deletion.json()).toMatchObject({ fenced: true });
    } finally {
      releaseUpload.resolve();
    }
    await expect(publish).rejects.toMatchObject({ code: "connection_stopped" });
    expect(commits).toHaveLength(0);
  });

  it("admits and publishes a first full collection with one registry GET and a warm one with none", async () => {
    const { server, collect, reads, segmentPuts, commits } =
      await savePathWorld(false);
    for (const id of ["first", "warm"]) {
      reads.length = 0;
      await collect(id);
      await server.publish();
      // The first save asks the registry once whether the connection already
      // exists (the join gate); a joined device then admits without a GET.
      expect(reads).toHaveLength(id === "first" ? 1 : 0);
    }
    expect(segmentPuts).toHaveLength(2);
    expect(commits).toEqual([{ landed: true }, { landed: true }]);
  });

  it("publishes a save's records once: one segment PUT and one registry commit", async () => {
    const { server, collect, commits, segmentPuts } = await savePathWorld();
    await collect("run-1");
    const receipt = await server.publish();
    expect(receipt.publications.map((p) => p.runIds)).toEqual([["run-1"]]);
    // A second publish waits for any publish still running, so what it sees
    // afterwards is everything the save sent.
    await server.publish();
    expect(segmentPuts).toHaveLength(1);
    expect(commits).toHaveLength(1);
  });

  it("rejects a save whose registry commit fails", async () => {
    const { server, collect, commits, gateway } = await savePathWorld();
    gateway.beforeBatch = () => {
      throw new TypeError("commit timed out");
    };
    await collect("run-1");
    await expect(server.publish()).rejects.toThrow(/no reply/);
    expect(commits).toEqual([]);
  });

  describe("when a sibling connection's registry commit fails", () => {
    const SIBLING = "beta";
    async function withFailingSibling() {
      // No background cycle: it could publish the caller's run before the
      // publish under test, leaving that publish nothing to receipt.
      const world = await savePathWorld(false);
      world.gateway.beforeBatch = (call) => {
        if (call.body.rows.some((row) => row.scope === logScope(SIBLING, "")))
          throw new TypeError("commit timed out");
      };
      await world.collect("run-own");
      await world.collect("run-sibling", SIBLING);
      return world;
    }

    it("resolves for the caller's own connection and returns every connection's result", async () => {
      const { server } = await withFailingSibling();
      const own = controlScope(CONNECTOR, "");
      const receipt = await server.publish({ connections: [own] });
      expect(receipt.outcome).toBe("published");
      expect(receipt.publications.map((p) => p.runIds)).toEqual([["run-own"]]);
      expect(
        receipt.connections.map((c) => [c.connectionId, c.outcome]),
      ).toEqual(
        expect.arrayContaining([
          [own, "published"],
          [controlScope(SIBLING, ""), "failed"],
        ]),
      );
      expect(
        receipt.connections.find(
          (c) => c.connectionId === controlScope(SIBLING, ""),
        )?.error,
      ).toMatch(/no reply/);
    });

    it("keeps the caller's acknowledged receipt when the fallback's registry listing rejects", async () => {
      const { server, failListings } = await withFailingSibling();
      failListings();
      const own = controlScope(CONNECTOR, "");
      const receipt = await server.publish({ connections: [own] });
      expect(receipt.outcome).toBe("published");
      expect(receipt.publications.map((p) => p.runIds)).toEqual([["run-own"]]);
    });

    it("keeps the caller's receipt when its own log holds a row this build cannot read", async () => {
      const { server, gateway } = await withFailingSibling();
      // A later build reserved another `~` name beside the caller's log.
      gateway.write(streamScope(CONNECTOR, "", "~future"), {
        dataHash: `0x${"ab".repeat(32)}`,
        metadataHash: `0x${"cd".repeat(32)}`,
      });
      const own = controlScope(CONNECTOR, "");
      const receipt = await server.publish({ connections: [own] });
      expect(receipt.outcome).toBe("published");
      expect(receipt.publications.map((p) => p.runIds)).toEqual([["run-own"]]);
      const mine = receipt.connections.find((c) => c.connectionId === own);
      expect(mine).toMatchObject({ connectionId: own, outcome: "published" });
      // The fallback does not apply the caller's connection.
      expect(mine).not.toHaveProperty("error");
    });

    it("still rejects for the sibling when the caller names it", async () => {
      const { server } = await withFailingSibling();
      await expect(
        server.publish({ connections: [controlScope(SIBLING, "")] }),
      ).rejects.toThrow(/no reply/);
    });

    it("still rejects a publish that names no connection", async () => {
      const { server } = await withFailingSibling();
      await expect(server.publish()).rejects.toThrow(/no reply/);
    });
  });

  it("treats an empty connections list as no scope", async () => {
    const { server, collect } = await savePathWorld(false);
    await collect("run-own");
    const receipt = await server.publish({ connections: [] });
    expect(receipt.outcome).toBe("published");
    expect(receipt.publications.map((p) => p.runIds)).toEqual([["run-own"]]);
  });

  it("resolves publish() at the registry commit, with every registry listing still unanswered", async () => {
    const { server, collect, commits, holdListings } = await savePathWorld();
    const release = holdListings();
    // Always release the fake wire, including on an intake failure.
    try {
      await collect("run-1");
      // A publish that waited for the cycle's listing and apply would wait here
      // for ever; the bound only turns that into a failure.
      const outcome = await Promise.race([
        server.publish().then(() => "resolved"),
        sleep(5000).then(() => "waited for a listing"),
      ]);
      release();
      expect(outcome).toBe("resolved");
      expect(commits).toHaveLength(1);
    } finally {
      release();
    }
  });
});

describe("phone-sized full collection publication", () => {
  it("measures a first save, identical repeat and one changed row across 379 records and six streams", async () => {
    const counts = {
      profile: 1,
      experience: 6,
      education: 1,
      skills: 16,
      languages: 1,
      connections: 354,
    };
    const streams = Object.keys(counts);
    const {
      server,
      timings,
      puts,
      readBlob,
      registryCalls,
      sqlCalls,
      delayQueries,
    } = await savePathWorld(false, false, {
      streams: Object.fromEntries(
        streams.map((stream) => [
          stream,
          stream === "profile" ? "singleton_presence" : "full_inventory",
        ]),
      ),
      putMs: 520,
    });
    const intake = server.streamSyncIntake!;
    const keys = createStreamSyncKeyPorts(
      createOwnerKeyring({ legacySignature: ownerSignature }),
    );
    // Optional bridge-latency sensitivity probe. Normal tests use real SQLite
    // without an added delay on its query transport.
    const queryDelayMs = Number(process.env.PS_SAVE_REPLAY_SQL_QUERY_MS ?? 0);
    for (const [run, expectedUpserts] of [
      ["first", 379],
      ["identical", 0],
      ["one-change", 1],
    ] as const) {
      const records = Object.entries(counts).flatMap(([stream, count]) =>
        Array.from({ length: count }, (_, index) => ({
          stream,
          data: {
            id: String(index),
            text:
              run === "one-change" && stream === "connections" && index === 0
                ? "changed"
                : "a".repeat(240),
          },
        })),
      );
      await intake.begin(run, {
        connector: CONNECTOR,
        artifactDigest: CONNECTOR,
        selectedStreams: streams,
        join: true,
        connect: run === "first",
        owner: { address: ownerAddress, leaseId: null },
        observedAt: Date.now(),
      });
      const endBody: RawEndV1 = {
        wireDialect: "connector-end-evidence/1",
        lastBatch: streams.length - 1,
        selectedStreams: streams,
        covered: streams,
        done: { status: "succeeded", recordsEmitted: records.length },
        errors: [],
        checkpoints: {},
        preflightExcludedStreams: [],
        detailCoverage: {},
        invalidDetailCoverageStreams: [],
        wholeStreamEvidence: Object.entries(counts)
          .filter(([stream]) => stream !== "profile")
          .map(([stream, count]) => ({
            stream,
            report: { considered: count, covered: count, gap_keys: [] },
          })),
      };
      for (const [batch, stream] of streams.entries())
        await intake.batch(run, {
          batch,
          records: records.filter((record) => record.stream === stream),
        });
      await intake.end(run, endBody);
      timings.length = puts.length = registryCalls.length = 0;
      sqlCalls.queries = sqlCalls.batches = 0;

      const started = performance.now();
      delayQueries(queryDelayMs);
      await server.publish({ runId: run });
      const confirmation = await server.publicationStatus(run);
      delayQueries(0);
      const confirmationMs = Math.round(performance.now() - started);
      const upserts = [];
      for (const { key } of puts) {
        const encrypted = await readBlob(key);
        const decoded = decodeSegment(await keys.decrypt(LOG, encrypted!));
        if (decoded.kind !== "ok")
          throw new Error("Expected a readable log segment");
        upserts.push(
          ...decoded.segment.operations.filter(
            ({ kind }) => kind === "upsert" || kind === "upsert-ref",
          ),
        );
      }
      process.stdout.write(
        JSON.stringify({
          run,
          records: records.length,
          recordBytes: new TextEncoder().encode(
            JSON.stringify(records.map(({ data }) => data)),
          ).length,
          confirmationMs,
          recordUpserts: upserts.length,
          log: timings,
          sql: sqlCalls,
          puts: puts.map(({ at, bytes, ms }) => ({
            bytes,
            ms,
            atMs: Math.round(at - started),
          })),
          registry: registryCalls,
        }) + "\n",
      );
      expect(confirmation.streams).toHaveLength(6);
      expect(confirmation.state).toBe("published");
      expect(upserts).toHaveLength(expectedUpserts);
      expect(sqlCalls.queries).toBeLessThanOrEqual(65);
    }
  });
});
