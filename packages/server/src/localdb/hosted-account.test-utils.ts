// One switched account, for tests of a hosted server: a Desktop of the owner
// publishes real encrypted logs of real connectors to a fake gateway and a
// storage in memory, and `fetch` answers a server for both. Every request a
// server makes is recorded, and one that writes is refused.
import { keccak_256 } from "@noble/hashes/sha3";
import type { Hex } from "viem";
import type { privateKeyToAccount } from "viem/accounts";
import { createOwnerKeyring } from "@opendatalabs/personal-server-ts-core/keys";
import {
  connectionQueue,
  openLocalDb,
  type LocalSyncDeps,
} from "@opendatalabs/personal-server-ts-core/localdb";
import {
  createGatewayStreamSyncRegistry,
  createMemoryStreamSyncBlobs,
  createStreamSyncKeyPorts,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import { sourceStreams } from "@opendatalabs/personal-server-ts-core/stream-sync-read/source-streams";
import { STREAM_CUTOVER_POLICY_HASH } from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import {
  controlHashes,
  controlScope,
  deriveKeyCheck,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { nodeStreamCrypto } from "../stream-sync/node-stream-crypto.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
import { createFakeGateway } from "./fake-gateway.js";
import { createFakeCutover } from "./replication-cutover-fixture.test-utils.js";
import { createSignedMoves } from "./signed-moves.test-utils.js";
import { createServerLocalSync } from "./sync.js";

export const GATEWAY = "https://gateway.test";
export const STORAGE = "https://storage.test";

/** A device of the owner that the Gateway lists. */
const DEVICE = `0x${"d0".repeat(20)}` as const;

type Owner = ReturnType<typeof privateKeyToAccount>;
export type AccountRecord = Record<string, unknown> & { id: string | number };

export async function createHostedAccount(options: {
  readonly owner: Owner;
  readonly masterSignature: Hex;
  readonly drk: Hex;
  readonly streamRoot: "legacy-v1" | "drk";
  readonly chainId: number;
  readonly dataRegistry: Hex;
  readonly partTargetBytes?: number;
  /** The Gateway's own key, for an account whose sources can move. */
  readonly movesSigner?: Owner;
}) {
  const { owner, chainId, dataRegistry } = options;
  const hex = (value: Hex) =>
    Uint8Array.from(Buffer.from(value.slice(2), "hex"));
  const keyring = createOwnerKeyring({
    legacySignature: options.masterSignature,
    drk: hex(options.drk),
    streamRoot: options.streamRoot,
  });
  const keys = createStreamSyncKeyPorts(keyring, nodeStreamCrypto);
  const keyCheck = await deriveKeyCheck((message) =>
    keys.namespaceHmac(message),
  );
  const hashes = await controlHashes(async (b) => keccak_256(b), keyCheck);
  const gateway = createFakeGateway({
    owner: owner.address,
    refresh: true,
    connectionLogFence: true,
    isTombstone: (v) =>
      v.dataHash === hashes.tombstoneData &&
      v.metadataHash === hashes.tombstoneMetadata,
  });
  const blobs = new Map<string, Uint8Array>();
  let clock = Date.UTC(2026, 0, 21, 10);
  let operation = 0;

  const db = await openLocalDb(
    openBetterSqlite3(":memory:"),
    {
      owner: owner.address,
      network: "test",
      deviceId: "desktop",
    },
    { durableReplication: options.movesSigner !== undefined },
  );
  const { cutover, ...moves } = createFakeCutover({
    gateway,
    owner: owner.address,
    writer: DEVICE,
  });
  const signedMoves =
    options.movesSigner &&
    createSignedMoves({
      moves,
      cutover,
      gateway,
      signer: options.movesSigner,
      owner: owner.address,
      origin: () => remote.gatewayOrigin,
      chainId,
      registry: dataRegistry,
    });
  const registry = createGatewayStreamSyncRegistry({
    gatewayUrl: GATEWAY,
    ownerAddress: owner.address,
    fetch: gateway.fetch,
  });
  const deps: LocalSyncDeps = {
    db,
    bootstrapFirstLoad: false,
    ...(signedMoves && { cutover }),
    queue: connectionQueue(),
    registry,
    blobs: {
      governor: createMemoryStreamSyncBlobs().governor,
      get: async (key) => blobs.get(key) ?? null,
      exists: async (key) => blobs.has(key),
      put: async (key, bytes) => void blobs.set(key, bytes.slice()),
    },
    ownerAddress: owner.address,
    keys,
    streamCrypto: nodeStreamCrypto,
    signer: { signAddData: async () => "0x00" },
    logger: { info: () => {}, warn: () => {} },
    stampClock: testStampClock(() => clock),
    now: () => clock,
    newOp: () => `desktop-${++operation}`,
    ...(options.partTargetBytes && {
      partTargetBytes: options.partTargetBytes,
    }),
  };
  const streamsOf = (connector: string) => {
    const declared = sourceStreams.find((s) => s.connector === connector);
    if (!declared) throw new Error(`no declared connector ${connector}`);
    return declared.streams;
  };
  const desktop = createServerLocalSync(deps, {
    streamScopeDeclarations: sourceStreams,
    resolveArtifact: (digest) => ({
      connector: digest,
      version: "1",
      streams: streamsOf(digest).map((name) => ({
        name,
        semantics: "mutable_state" as const,
        primaryKey: ["id"],
        coverageStrategy: "full_inventory" as const,
      })),
    }),
  });

  let run = 0;
  /** One collection run, published. `removed` ids are deleted by it. */
  async function collect(
    connector: string,
    streams: Readonly<Record<string, readonly AccountRecord[]>>,
    removed: Readonly<Record<string, readonly (string | number)[]>> = {},
  ) {
    const runId = `run-${++run}`;
    clock += 1_000;
    await desktop.intake.begin(runId, {
      connector,
      artifactDigest: connector,
      wantFull: false,
      join: true,
      connect: true,
      observedAt: clock,
      owner: { address: owner.address, leaseId: null },
    });
    const rows = [
      ...Object.entries(streams).flatMap(([stream, records]) =>
        records.map((data) => ({ stream, data })),
      ),
      ...Object.entries(removed).flatMap(([stream, ids]) =>
        ids.map((id) => ({ stream, op: "delete" as const, data: { id } })),
      ),
    ];
    const size = 500;
    const batches = Math.max(1, Math.ceil(rows.length / size));
    for (let batch = 0; batch < batches; batch++)
      await desktop.intake.batch(runId, {
        batch,
        records: rows.slice(batch * size, (batch + 1) * size),
      });
    await desktop.intake.end(
      runId,
      endRequest({
        lastBatch: batches - 1,
        streams: [...new Set(rows.map(({ stream }) => stream))],
        live: rows.filter((r) => !("op" in r)).map(({ stream }) => stream),
        deleted: rows.filter((r) => "op" in r).map(({ stream }) => stream),
        skipped: [],
      }),
    );
    const report = await desktop.cycle();
    const failed = report.connections.find(({ error }) => error !== null);
    if (failed) throw new Error(`publish failed: ${failed.error}`);
  }

  async function switchReceipt() {
    return {
      chainId: String(chainId),
      registryAddress: dataRegistry.toLowerCase(),
      ownerAddress: owner.address.toLowerCase(),
      policyVersion: 3,
      policyHash: STREAM_CUTOVER_POLICY_HASH,
      deadline: "1600",
      signature: await owner.signTypedData({
        domain: {
          name: "Vana Data Portability",
          version: "1",
          chainId,
          verifyingContract: dataRegistry,
        },
        types: {
          ActivateOwnerStreamSync: [
            { name: "ownerAddress", type: "address" },
            { name: "policyVersion", type: "uint256" },
            { name: "policyHash", type: "bytes32" },
            { name: "deadline", type: "uint256" },
          ],
        },
        primaryType: "ActivateOwnerStreamSync",
        message: {
          ownerAddress: owner.address,
          policyVersion: 3n,
          policyHash: STREAM_CUTOVER_POLICY_HASH,
          deadline: 1600n,
        },
      }),
      signerAddress: null,
    };
  }

  const remote = {
    /** Every request a server made, as `METHOD host path`. */
    requests: [] as string[],
    /** The object keys it asked storage for. */
    gets: [] as string[],
    /** Anything but a read. Must stay empty. */
    writes: [] as string[],
    receipt: null as unknown,
    /** The address the Gateway signs its answers for. */
    gatewayOrigin: GATEWAY,
    /** Runs before an answer; what it returns is the answer. */
    intercept: undefined as
      | ((url: URL, key: string | null) => Promise<Response | undefined | void>)
      | undefined,
  };
  const blobPath = `/v1/chains/${chainId}/blobs/${owner.address.toLowerCase()}/`;
  const fetchRemote = (async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    const method = (init?.method ?? "GET").toUpperCase();
    remote.requests.push(`${method} ${url.host} ${url.pathname}`);
    if (method !== "GET" && method !== "HEAD") {
      remote.writes.push(`${method} ${url.href}`);
      return new Response("read only", { status: 403 });
    }
    const key =
      url.origin === STORAGE && url.pathname.startsWith(blobPath)
        ? url.pathname
            .slice(blobPath.length)
            .split("/")
            .map(decodeURIComponent)
            .join("/")
        : null;
    if (key !== null && method === "GET") remote.gets.push(key);
    init?.signal?.throwIfAborted();
    const given = await remote.intercept?.(url, key);
    if (given) return given;
    if (key !== null) {
      const bytes = blobs.get(key);
      if (!bytes) return new Response(null, { status: 404 });
      return new Response(method === "HEAD" ? null : bytes.slice());
    }
    if (url.pathname === "/v1/data/stream-cutover/status")
      return Response.json({
        success: true,
        data: {
          chainId: String(chainId),
          registryAddress: dataRegistry.toLowerCase(),
          ownerAddress: owner.address.toLowerCase(),
          receipt: remote.receipt,
          streamRows: gateway.versions.size > 0 && remote.receipt !== null,
        },
      });
    return (await signedMoves?.answer(url)) ?? gateway.fetch(url.href, init);
  }) as typeof fetch;

  return {
    gateway,
    blobs,
    desktop,
    collect,
    switchReceipt,
    remote,
    fetch: fetchRemote,
    /** The whole body a Desktop serves for a scope. */
    async desktopBody(scope: string): Promise<unknown> {
      const decision = await desktop.resolver.resolve({
        scope,
        connection: null,
        cursor: null,
        legacyFile: false,
        isOwnerView: false,
        includeIncomplete: true,
      });
      if (!("body" in decision))
        throw new Error(`Desktop answered ${decision.kind}`);
      return new Response(decision.body).json();
    },
    async deleteSource(connector: string) {
      clock += 1_000;
      await desktop.deleter.requestConnectionDelete(connector);
      const left = await desktop.deleter.resumeDeletes();
      if (left.length > 0) throw new Error("the delete did not finish");
    },
    /** Moves a source to record replication; the id of its new connection. */
    async move(connector: string): Promise<string> {
      const result = await desktop.seedReplicationLifetime({
        connectionId: controlScope(connector, ""),
      });
      if (result.kind !== "activated")
        throw new Error(`no move: ${result.kind}`);
      await desktop.apply();
      return result.lifetime;
    },
    close: () => desktop.close(),
  };
}
