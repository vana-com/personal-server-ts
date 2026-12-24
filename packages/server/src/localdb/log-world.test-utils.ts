import { randomBytes } from "node:crypto";
import {
  isStreamAead,
  openBytes,
  sealBytes,
} from "../../../core/src/stream-sync/stream-aead.js";
import {
  decryptWithPassword,
  encryptWithPassword,
} from "@opendatalabs/vana-sdk/browser";
import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
import type { DeleteDataPort } from "../../../core/src/ports/index.js";
import type { SaveWorkAdmission } from "../../../core/src/localdb/save-work-admission.js";
import type { LegacyRetirePipelinePorts } from "../../../core/src/localdb/legacy-retire-pipeline.js";
// A shared world for log-protocol tests: one fake gateway and one blob store,
// and any number of devices of one owner, each with its own real SQLite and the
// real publish and apply drivers (see log-protocol.test.ts).
import { AsyncLocalStorage } from "node:async_hooks";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keccak_256 } from "@noble/hashes/sha3";
import type {
  StreamLogAttempt,
  StreamLogReplicationEvidence,
} from "../../../core/src/localdb/log-replication-evidence.js";
import { ciphertextLogMetadata } from "../../../core/src/stream-sync/log-metadata.js";
import type { StreamCryptoPort } from "../../../core/src/stream-sync/crypto-port.js";
import {
  controlHashes,
  controlScope,
  decodeSegment,
  decodeSnapshotPart,
  deriveKeyCheck,
  digestSegment,
  encodeSegment,
  segmentRemoves,
  type SegmentRef,
  logScope,
  pkHash,
  type JsonValue,
  type WireSegment,
  type WireSnapshotPart,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { sha256 } from "@noble/hashes/sha2";
import {
  connectionQueue,
  createLocalSync,
  openLocalDb,
  type LocalSyncDeps,
  type LogErasurePorts,
  type SqlDriver,
} from "../../../core/src/localdb/index.js";
import {
  createGatewayStreamSyncRegistry,
  createMemoryStreamSyncBlobs,
} from "../../../core/src/stream-sync/index.js";
import {
  createStorageAccess,
  DEFAULT_STORAGE_ACCESS_POLICY,
} from "../../../core/src/stream-sync/storage-retry.js";
import {
  assertStreamLogDeclaration,
  snapshotPartDeclaration,
  streamLogMetadataHash,
  streamLogRunStamps,
  streamLogRunStampsDigest,
  type StreamLogDeclaration,
} from "../../../core/src/stream-sync/log-metadata.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
import { createFakeGateway, type FakeGatewayOptions } from "./fake-gateway.js";
import type { RequestTrace } from "./request-trace.test-utils.js";

export const OWNER = `0x${"11".repeat(20)}` as const;
export const CONNECTOR = "fixture";
export const CONNECTION_ID = `pdpp.${CONNECTOR}~`;
export const CONTROL = controlScope(CONNECTOR, "");
export const LOG = logScope(CONNECTOR, "");
export const sName = (i: number) => `s${i}`;
export const idHash = (id: string | number) =>
  pkHash(async (b) => sha256(b), { id }, ["id"]);

/** The blob store a world's devices share. */
export interface WorldBlobStore {
  put(key: string, bytes: Uint8Array): Promise<void>;
  get(key: string): Promise<Uint8Array | null>;
  exists(key: string): Promise<boolean>;
  keys(): readonly string[];
  delete(key: string): boolean;
}

const drivers: SqlDriver[] = [];
/**
 * Closes the databases of the devices a test opened; call it from `afterEach`.
 * A database its test already closed is skipped.
 */
export async function closeWorldDrivers(): Promise<void> {
  for (const db of drivers.splice(0)) {
    // A test may have closed its device's sync, which closes the database.
    await db.close().catch((error: unknown) => {
      if (!(error instanceof Error && error.message === "sqlite_driver_closed"))
        throw error;
    });
  }
  for (const dir of tempDirs.splice(0))
    rmSync(dir, { recursive: true, force: true });
}
const tempDirs: string[] = [];
/**
 * A database file of one test, on disk, for a device that restarts
 * (`dbFile`). Removed by `closeWorldDrivers`. Under the system's temporary
 * directory: a home-relative path exists on one machine only.
 */
export function tempDbFile(): string {
  const dir = mkdtempSync(join(tmpdir(), "ps-restart-"));
  tempDirs.push(dir);
  return join(dir, "device.sqlite");
}

export async function world(options: {
  streams: number;
  realCiphertext?: boolean;
  publishWhileCollecting?: boolean;
  /** The registry's rule that refuses a stream row write beside a log row (default on). */
  connectionLogFence?: boolean;
  partTargetBytes?: number;
  /** The key types every stream's schema declares (none: undeclared). */
  keyTypes?: readonly ("string" | "number" | "integer" | "boolean" | null)[];
  /** Every gateway and storage request of every device goes through this trace. */
  trace?: RequestTrace;
  /** The `Batch-Policy` the gateway advertises and enforces (`FakeGatewayOptions.policy`). */
  policy?: FakeGatewayOptions["policy"];
  /** Each stream's declared state parents (none: no parents). */
  stateParents?: Readonly<Record<string, readonly string[]>>;
  /**
   * Where each device's database lives (default: in memory). A memory
   * measurement gives it a file, so the source's bytes are not process memory.
   */
  database?: (deviceId: string) => SqlDriver;
  /**
   * The blob store the devices share (default: a map in memory). Each `get`
   * must return fresh bytes, as a network or disk read does.
   */
  blobStore?: WorldBlobStore;
  /**
   * Appended to every device's operation ids. A world that reopens databases
   * an earlier process wrote gives each process its own, so ids do not repeat.
   */
  opSalt?: string;
}) {
  const keyCheck = await deriveKeyCheck(async () => new Uint8Array(32));
  const hashes = await controlHashes(async (b) => keccak_256(b), keyCheck);
  const gateway = createFakeGateway({
    owner: OWNER,
    refresh: true,
    connectionLogFence: options.connectionLogFence ?? true,
    ...(options.policy && { policy: options.policy }),
    isTombstone: (v) =>
      v.dataHash === hashes.tombstoneData &&
      v.metadataHash === hashes.tombstoneMetadata,
  });
  const store = new Map<string, Uint8Array>();
  const innerBlobs: WorldBlobStore & {
    governor: ReturnType<typeof createMemoryStreamSyncBlobs>["governor"];
  } = {
    governor: createMemoryStreamSyncBlobs().governor,
    ...(options.blobStore ?? {
      put: async (key: string, bytes: Uint8Array) => {
        store.set(key, bytes.slice());
      },
      get: async (key: string) => store.get(key) ?? null,
      exists: async (key: string) => store.has(key),
      keys: () => [...store.keys()],
      delete: (key: string) => store.delete(key),
    }),
  };
  const trace = options.trace;
  const names = Array.from({ length: options.streams }, (_, i) => sName(i));
  let clock = 1000;

  async function device(
    deviceId: string,
    hooks: {
      beforePut?: (key: string) => Promise<void>;
      replication?: LocalSyncDeps["replication"];
      keyPieceBudget?: LocalSyncDeps["keyPieceBudget"];
      cutover?: LocalSyncDeps["cutover"];
      saveWorkAdmission?: SaveWorkAdmission;
      /** Awaited before a blob is returned: stops an apply where it fetches. */
      beforeGet?: (key: string, signal?: AbortSignal) => Promise<void>;
      /** Test-only arrival barrier, before entering the real listing coalescer. */
      beforeListStreamRows?: (connector: string) => Promise<void>;
      /** A host that serves a first load's applied parts while it fills. */
      progressiveFirstLoad?: boolean;
      /**
       * `false` applies a first load segment by segment, never key by key
       * (`LocalSyncDeps.keyedFirstLoad`): the result a keyed load is compared with.
       */
      keyedFirstLoad?: boolean;
      /**
       * The byte budget of this device's transfers. A budget below one
       * segment makes an apply fetch and commit one segment at a time.
       */
      maxBytesInFlight?: number;
      /** Connector-level cleanup that runs after a delete intent is durable. */
      eraseLegacy?: (connector: string) => Promise<void>;
      /** The host's hash and cipher port (`LocalSyncDeps.streamCrypto`). */
      streamCrypto?: StreamCryptoPort;
      /** The host's ports for erasing a deleted connection's log objects. */
      erasure?: () => LogErasurePorts | undefined;
      /** The host's ports for retiring a deleted connection's legacy copy. */
      legacyRetire?: () => LegacyRetirePipelinePorts | undefined;
      legacyDelete?: () => LegacyDeletePorts | undefined;
      /** The host's write authority for a legacy retirement. */
      legacyWriteReady?: () => boolean;
      /** Waits between retries of a delete or erasure (shortened for tests). */
      deleteRetryMs?: { first: number; max: number };
      /**
       * A database file for this device (default: in memory). With a file the
       * device can `restart`: a new process over the same database.
       */
      dbFile?: string;
      /** The device runs with cloud sync off (`createLocalSync`'s `localOnly`). */
      localOnly?: boolean;
      batch?: (
        statements: Parameters<SqlDriver["batch"]>[0],
        commit: SqlDriver["batch"],
      ) => ReturnType<SqlDriver["batch"]>;
    } = {},
  ) {
    const identity = { owner: OWNER, network: "test", deviceId };
    const raw =
      options.database?.(deviceId) ??
      openBetterSqlite3(hooks.dbFile ?? ":memory:");
    if (hooks.batch) {
      const physical = raw.batch.bind(raw);
      raw.batch = (statements) => hooks.batch!(statements, physical);
    }
    const db = await openLocalDb(raw, identity, {
      durableReplication: (hooks.replication ?? hooks.cutover) !== undefined,
    });
    drivers.push(db);
    const puts: string[] = [];
    const gets: string[] = [];
    let op = 0;
    const logicalCall = new AsyncLocalStorage<string>();
    const registry = createGatewayStreamSyncRegistry({
      gatewayUrl: "https://gateway.test",
      ownerAddress: OWNER,
      fetch: trace
        ? (((input: string, init?: RequestInit) => {
            const url = new URL(input);
            const method = init?.method ?? "GET";
            const kind =
              url.pathname === "/v1/data/batch"
                ? "batch"
                : url.pathname === "/v1/data"
                  ? method === "GET"
                    ? "list"
                    : "post"
                  : "read";
            const label =
              kind === "list"
                ? `${logicalCall.getStore() ?? "unlabelled"} limit=${url.searchParams.get("limit") ?? ""} cursor=${url.searchParams.get("cursor") ?? "<first>"}`
                : "";
            return trace.track(kind, label, () => gateway.fetch(input, init));
          }) as unknown as typeof fetch)
        : gateway.fetch,
    });
    const deps: LocalSyncDeps = {
      db,
      // Ordinary-path reference fixtures opt out; bootstrap tests opt in.
      bootstrapFirstLoad: false,
      ...(hooks.replication && { replication: hooks.replication }),
      ...(hooks.keyPieceBudget && { keyPieceBudget: hooks.keyPieceBudget }),
      ...(hooks.cutover && { cutover: hooks.cutover }),
      queue: connectionQueue(),
      registry: {
        ...registry,
        listControlRows: () =>
          logicalCall.run("listControlRows", () => registry.listControlRows()),
        listOwnerRows: () =>
          logicalCall.run("listOwnerRows", () => registry.listOwnerRows()),
        listStreamRows: async (connector) => {
          if (hooks.beforeListStreamRows)
            await hooks.beforeListStreamRows(connector);
          return logicalCall.run(`listStreamRows(${connector})`, () =>
            registry.listStreamRows(connector),
          );
        },
        ...(registry.probeChange && {
          probeChange: (signal?: AbortSignal) =>
            logicalCall.run("probeChange", () => registry.probeChange!(signal)),
        }),
      },
      blobs: {
        governor:
          hooks.maxBytesInFlight === undefined
            ? innerBlobs.governor
            : createStorageAccess({
                ...DEFAULT_STORAGE_ACCESS_POLICY,
                maxBytesInFlight: hooks.maxBytesInFlight,
              }),
        async get(key, signal?: AbortSignal) {
          gets.push(key);
          await hooks.beforeGet?.(key, signal);
          return trace
            ? trace.track("get", "", () => innerBlobs.get(key))
            : innerBlobs.get(key);
        },
        async getBounded(key, maxBytes, signal) {
          gets.push(key);
          await hooks.beforeGet?.(key, signal);
          const bytes = await innerBlobs.get(key);
          if (bytes && bytes.length > maxBytes)
            throw new Error("blob exceeds read limit");
          return bytes;
        },
        exists: (key) =>
          trace
            ? trace.track("exists", "", () => innerBlobs.exists(key))
            : innerBlobs.exists(key),
        async put(key, bytes) {
          await hooks.beforePut?.(key);
          if (trace)
            await trace.track("put", "", () => innerBlobs.put(key, bytes));
          else await innerBlobs.put(key, bytes);
          puts.push(key);
        },
      },
      ownerAddress: OWNER,
      keys: {
        namespaceHmac: async () => new Uint8Array(32),
        encrypt: async (_s, b) =>
          options.realCiphertext
            ? encryptWithPassword(b, "recovery fixture key")
            : b,
        encryptPart: async (_s, b) =>
          options.realCiphertext || hooks.replication || hooks.cutover
            ? sealBytes(new Uint8Array(32), b, randomBytes)
            : b,
        decryptPart: async (_s, b) =>
          isStreamAead(b) ? openBytes(new Uint8Array(32), b) : b,
        decrypt: async (_s, b) =>
          isStreamAead(b)
            ? openBytes(new Uint8Array(32), b)
            : options.realCiphertext
              ? decryptWithPassword(b, "recovery fixture key")
              : b,
      },
      signer: { signAddData: async () => "0x00" },
      logger: { info: () => {}, warn: () => {} },
      stampClock: testStampClock(() => clock),
      now: () => clock,
      newOp: () => `${deviceId}${options.opSalt ?? ""}-${++op}`,
      ...(options.publishWhileCollecting
        ? { publishWhileCollecting: true }
        : {}),
      ...(hooks.progressiveFirstLoad ? { progressiveFirstLoad: true } : {}),
      ...(hooks.keyedFirstLoad === false ? { keyedFirstLoad: false } : {}),
      ...(hooks.streamCrypto ? { streamCrypto: hooks.streamCrypto } : {}),
      ...(options.partTargetBytes !== undefined
        ? { partTargetBytes: options.partTargetBytes }
        : {}),
    };
    const syncOptions = {
      ...(hooks.saveWorkAdmission && {
        saveWorkAdmission: hooks.saveWorkAdmission,
      }),
      ...(hooks.eraseLegacy ? { eraseLegacy: hooks.eraseLegacy } : {}),
      ...(hooks.erasure ? { erasure: hooks.erasure } : {}),
      ...(hooks.legacyRetire ? { legacyRetire: hooks.legacyRetire } : {}),
      ...(hooks.legacyDelete ? { legacyDelete: hooks.legacyDelete } : {}),
      ...(hooks.legacyWriteReady
        ? { legacyWriteReady: hooks.legacyWriteReady }
        : {}),
      ...(hooks.deleteRetryMs ? { deleteRetryMs: hooks.deleteRetryMs } : {}),
      // A digest `<connector>@<version>` names a connector version; a bare
      // connector name is version 1.
      streamScopeDeclarations: [
        {
          connector: CONNECTOR,
          sourceId: `https://registry.pdpp.dev/sources/${CONNECTOR}`,
          streams: names,
        },
      ],
      resolveArtifact: (digest) => ({
        connector: digest.split("@")[0]!,
        version: digest.split("@")[1] ?? "1",
        streams: names.map((name) => ({
          name,
          semantics: "mutable_state" as const,
          primaryKey: ["id"],
          coverageStrategy: "full_inventory" as const,
          ...(options.keyTypes ? { keyTypes: options.keyTypes } : {}),
          ...(options.stateParents?.[name]
            ? { stateParents: options.stateParents[name] }
            : {}),
        })),
      }),
    };
    const sync = createLocalSync(deps, {
      ...syncOptions,
      ...(hooks.localOnly ? { localOnly: true } : {}),
    });
    /**
     * The process ends and starts again over the same database file: a new
     * handle, a new queue and a new sync, with this device's ports. Nothing
     * the old process held in memory is left. `localOnly` is the cloud sync
     * setting the new process starts with (default: the device's own). The
     * device's `run`, `cycle` and reads go to the newest process.
     */
    let live: { db: typeof db; sync: typeof sync } = { db, sync };
    const restart = async (
      setting: { localOnly?: boolean } = { localOnly: hooks.localOnly },
    ) => {
      if (!hooks.dbFile) throw new Error("a restart needs a dbFile");
      await live.sync.close();
      const at = drivers.indexOf(live.db);
      if (at >= 0) drivers.splice(at, 1);
      const reopened = await openLocalDb(
        openBetterSqlite3(hooks.dbFile),
        identity,
        {
          durableReplication:
            (hooks.replication ?? hooks.cutover) !== undefined,
        },
      );
      drivers.push(reopened);
      const next: LocalSyncDeps = {
        ...deps,
        db: reopened,
        queue: connectionQueue(),
      };
      const restarted = createLocalSync(next, {
        ...syncOptions,
        ...(setting.localOnly ? { localOnly: true } : {}),
      });
      live = { db: reopened, sync: restarted };
      return { db: reopened, deps: next, sync: restarted };
    };
    /** A run's begin: the mode and state the connector starts from. */
    const begin = (
      runId: string,
      opts: {
        full?: boolean;
        observedAt?: number;
        connect?: boolean;
        connector?: string;
        version?: string;
        join?: boolean;
      } = {},
    ) => {
      clock++;
      // This fixture's explicit observation times describe its authority timeline.
      // Clock-boundary regressions inject the production clock separately.
      deps.stampClock.refresh(Math.max(clock, opts.observedAt ?? 0));
      const connector = opts.connector ?? CONNECTOR;
      return live.sync.intake.begin(runId, {
        connector,
        artifactDigest:
          opts.version === undefined
            ? connector
            : `${connector}@${opts.version}`,
        wantFull: opts.full ?? true,
        ...(opts.connect ? { connect: true } : {}),
        ...(opts.join === false ? {} : { join: true as const }),
        observedAt: opts.observedAt,
        owner: { address: OWNER, leaseId: null },
      });
    };
    /** One run that writes `records` and ends covering `covered`. */
    const run = async (
      runId: string,
      records: readonly {
        stream: string;
        id: string | number;
        v?: number;
        pad?: number;
        /** The character `pad` repeats (default "p"): a quote or a backslash is escaped in JSON, a euro sign is three bytes. */
        padWith?: string;
        blobId?: string;
        remove?: boolean;
      }[],
      opts: {
        /** The streams the run selected (default: every stream). */
        selected?: readonly string[];
        /** The selected streams it covers; the others were skipped. */
        covered?: readonly string[];
        full?: boolean;
        observedAt?: number;
        /** An explicit connect by the owner: the only start of a deleted connection. */
        connect?: boolean;
        /** Bytes the record named by `blobId` carries, sent before the run ends. */
        blob?: { hash: string; bytes: Uint8Array };
        /** The connector the run collects for (default: the world's one connector). */
        connector?: string;
        /** The connector version the run's artifact declares (default "1"). */
        version?: string;
        /**
         * The host's accepted join prompt. On by default, so a second device
         * collects as it did before the join gate; `false` is a device the
         * user has not asked to continue the connection.
         */
        join?: boolean;
        /** The connector cursor the run ends with, per stream. */
        checkpoints?: Readonly<Record<string, JsonValue>>;
        /** What the run observed per stream (for example a retryable skip). */
        observe?: Readonly<Record<string, { retryableSkip?: boolean }>>;
        /** What happens on the device while the run collects, before it ends. */
        during?: () => Promise<unknown>;
      } = {},
    ) => {
      const begun = await begin(runId, opts);
      await live.sync.intake.batch(runId, {
        batch: 0,
        records: records.map(
          ({ stream, id, v, pad, padWith, blobId, remove }) => ({
            stream,
            ...(remove ? { op: "delete" as const } : {}),
            data: {
              id,
              ...(v === undefined ? {} : { v }),
              ...(pad === undefined
                ? {}
                : { pad: (padWith ?? "p").repeat(pad) }),
              ...(blobId === undefined
                ? {}
                : { blob_ref: { blob_id: blobId } }),
            },
          }),
        ),
      });
      if (opts.blob)
        await live.sync.blobs.put({
          runId,
          sha256: opts.blob.hash,
          mimeType: "application/octet-stream",
          bytes: opts.blob.bytes,
        });
      await opts.during?.();
      const selected = opts.selected ?? names;
      const covered = opts.covered ?? selected;
      await live.sync.intake.end(
        runId,
        endRequest({
          lastBatch: 0,
          streams: selected,
          live: records
            .filter((record) => !record.remove)
            .map((record) => record.stream),
          deleted: records
            .filter((record) => record.remove)
            .map((record) => record.stream),
          skipped: selected.filter((name) => !covered.includes(name)),
          ...(opts.full === false ? {} : { provenFullStreams: selected }),
          ...(opts.checkpoints ? { checkpoints: opts.checkpoints } : {}),
          ...(opts.observe ? { observe: opts.observe } : {}),
        }),
      );
      return begun;
    };
    const cycle = async () => {
      const report = await live.sync.cycle();
      const failed = report.connections.find((c) => c.error !== null);
      if (failed) throw new Error(`cycle failed: ${failed.error}`);
      return report;
    };
    const records = async () =>
      (
        await live.db.query<{
          stream: string;
          record_key: string;
          body: string;
        }>(
          "SELECT stream, record_key, body FROM records ORDER BY stream, record_key",
        )
      ).map((r) => `${r.stream}/${r.record_key}=${r.body}`);
    /** Every column the log promises a caught-up reader agrees on. */
    const rows = async () =>
      (
        await live.db.query<{
          stream: string;
          record_key: string;
          body: string;
          stamp_o: number;
          stamp_r: string;
          stamp_n: number;
          first_o: number | null;
        }>(
          "SELECT stream, record_key, body, stamp_o, stamp_r, stamp_n, first_o FROM records ORDER BY stream, record_key",
        )
      ).map((r) => JSON.stringify(r));
    const position = async () =>
      (
        await live.db.query<{ position: number }>(
          "SELECT position FROM log_state WHERE connection_id = ?",
          [CONNECTION_ID],
        )
      )[0]?.position ?? 0;
    return {
      db,
      deps,
      sync,
      begin,
      run,
      cycle,
      records,
      rows,
      position,
      puts,
      gets,
      restart,
    };
  }

  /** The decoded segments in the blob store, by position. */
  const segments = async () => {
    const out = new Map<number, WireSegment>();
    for (const key of innerBlobs.keys()) {
      if (!key.startsWith(`${LOG}/s-`)) continue;
      const bytes = await innerBlobs.get(key);
      const decoded = decodeSegment(bytes!);
      if (decoded.kind === "ok")
        out.set(decoded.segment.position, decoded.segment);
    }
    return out;
  };
  /** Segment blob keys by position. */
  const segmentKeys = async () => {
    const out = new Map<number, string>();
    for (const key of innerBlobs.keys()) {
      if (!key.startsWith(`${LOG}/s-`)) continue;
      const decoded = decodeSegment((await innerBlobs.get(key))!);
      if (decoded.kind === "ok") out.set(decoded.segment.position, key);
    }
    return out;
  };
  /** The snapshot parts a head points at, decoded, in pointer order. */
  const snapshotParts = async (head: WireSegment) => {
    const parts: WireSnapshotPart[] = [];
    for (const ref of head.snapshot!.parts) {
      const decoded = decodeSnapshotPart(
        (await innerBlobs.get(`${LOG}/q-${ref.dataHash.slice(2)}`))!,
      );
      if (decoded.kind !== "ok")
        throw new Error("snapshot part did not decode");
      parts.push(decoded.part);
    }
    return parts;
  };
  const writes = () => ({
    batches: gateway.batches().length,
    posts: gateway.calls.filter((c) => c.kind === "post").length,
  });
  const tombstone: DeleteDataPort["tombstone"] = async (scope, fence) => {
    const rows = gateway.versions.get(scope) ?? [];
    const head = rows.at(-1);
    if (!head) return { status: "not-registered", dataPointId: scope };
    if (head.dataHash === hashes.tombstoneData)
      return {
        status: "already-deleted",
        dataPointId: scope,
        version: String(rows.length),
        deletedAt: "now",
      };
    if (
      fence &&
      (String(rows.length) !== fence.head.expectedVersion ||
        head.dataHash !== fence.head.dataHash ||
        head.metadataHash !== fence.head.metadataHash)
    )
      throw new Error("fenced head moved");
    gateway.write(scope, {
      dataHash: hashes.tombstoneData,
      metadataHash: hashes.tombstoneMetadata,
    });
    return {
      status: "tombstoned",
      dataPointId: scope,
      version: String(rows.length),
      deletedAt: "now",
    };
  };
  return {
    tombstone,
    device,
    gateway,
    names,
    innerBlobs,
    segments,
    segmentKeys,
    snapshotParts,
    writes,
    setClock: (t: number) => (clock = t),
  };
}

export async function publishFixtureSegment(
  fixture: Awaited<ReturnType<typeof world>>,
  segment: WireSegment,
  replace = false,
): Promise<SegmentRef> {
  const copiedMax = Math.max(
    0,
    ...(segment.snapshot?.parts ?? []).map((part) => {
      const declaration = snapshotPartDeclaration(part);
      if (!declaration)
        throw new Error("fixture snapshot must have a declaration");
      return declaration.maxRunStamp;
    }),
  );
  const stamps = streamLogRunStamps(segment.operations);
  const metadata: StreamLogDeclaration = {
    v: 2,
    scope: LOG,
    collectedAt: new Date(segment.observedAt).toISOString(),
    maxRunStamp: Math.max(stamps.at(-1) ?? 0, copiedMax),
    runStampsDigest: streamLogRunStampsDigest(stamps),
  };
  assertStreamLogDeclaration(metadata, LOG, segment.operations, copiedMax);
  const bytes = encodeSegment({ ...segment, metadata });
  const { dataHash, blobName } = await digestSegment(
    async (clear) => keccak_256(clear),
    bytes,
  );
  const metadataHash = await streamLogMetadataHash({
    ...metadata,
    sizeBytes: bytes.length,
  });
  await fixture.innerBlobs.put(`${LOG}/${blobName}`, bytes);
  if (replace) fixture.gateway.replaceHead(LOG, { dataHash, metadataHash });
  else fixture.gateway.write(LOG, { dataHash, metadataHash });
  return {
    declared: true,
    position: segment.position,
    dataHash,
    bytes: bytes.length,
    removes: segmentRemoves(segment.operations),
  };
}

export function fixtureEvidence(
  w: Awaited<ReturnType<typeof world>>,
  state: { finalizedThrough: number; revoked?: boolean },
  attempts: ReadonlyMap<number, StreamLogAttempt> = new Map(),
): StreamLogReplicationEvidence {
  return {
    environment: "test",
    async readHead() {
      return { kind: "unknown" };
    },
    async readSlot({ position }) {
      const log = w.gateway.versions.get(LOG) ?? [];
      const current = log[position - 1];
      if (!current) return { kind: "absent" };
      const previous = log[position - 2];
      const attempt = attempts.get(position);
      const control = w.gateway.versions.get(CONTROL)![0]!;
      return {
        kind: "receipt",
        metadata: attempt?.request.rows.find((row) => row.scope === LOG)
          ?.metadata,
        receipt: {
          environment: "test",
          owner: OWNER,
          generation: 1,
          scope: LOG,
          position,
          attemptId: attempt?.attemptId ?? current.dataHash,
          writer: current.signature ?? "0x01",
          acceptedAt: 1_000 * position,
          predecessor: previous
            ? {
                position: position - 1,
                dataHash: previous.dataHash,
                metadataHash: previous.metadataHash,
              }
            : null,
          control: attempt?.control ?? {
            position: 1,
            dataHash: control.dataHash,
            metadataHash: control.metadataHash,
          },
          members: attempt?.request.rows.map((row) => ({
            scope: row.scope,
            position: Number(row.expectedVersion),
            dataHash: row.dataHash,
            metadataHash: row.metadataHash,
          })) ?? [
            {
              scope: LOG,
              position,
              dataHash: current.dataHash,
              metadataHash: current.metadataHash,
            },
          ],
          ...(attempt?.cutover && { cutover: attempt.cutover }),
          signature: "0xface",
          ...(position <= state.finalizedThrough && {
            disposition: {
              kind: "finalized" as const,
              block: { number: position, hash: "0xface" },
              signature: "0xface",
            },
          }),
        },
      };
    },
    async verifyReceipt(receipt) {
      return receipt.signature === "0xface";
    },
    async verifyFinality(receipt) {
      return receipt.disposition?.block.number === receipt.position;
    },
    async writerAuthority() {
      return state.revoked ? "revoked" : "current";
    },
  };
}

export function replicaLogFixture(
  w: Awaited<ReturnType<typeof world>>,
  state = { finalizedThrough: Number.POSITIVE_INFINITY },
) {
  const attempts = new Map<number, StreamLogAttempt>();
  const evidence = fixtureEvidence(w, state, attempts);
  const replication: StreamLogReplicationEvidence = {
    ...evidence,
    writer: {
      async canSubmit() {
        return true;
      },
      async submit(attempt) {
        attempts.set(attempt.position, attempt);
        for (const row of attempt.request.rows) w.gateway.write(row.scope, row);
      },
    },
  };
  const segmentAt = async (position: number) => {
    const row = attempts
      .get(position)
      ?.request.rows.find(({ scope }) => scope === LOG);
    const locator = ciphertextLogMetadata(row?.metadata, LOG);
    if (!locator) throw new Error("Missing replicated fixture segment");
    const bytes = await w.innerBlobs.get(
      `${LOG}/${locator.cipherSha256.slice(2)}`,
    );
    if (!bytes) throw new Error("Missing replicated fixture ciphertext");
    const clear = await openBytes(new Uint8Array(32), bytes);
    const decoded = decodeSegment(clear);
    if (decoded.kind !== "ok")
      throw new Error("Invalid replicated fixture segment");
    return decoded.segment;
  };
  return { replication, evidence, segmentAt };
}
