/**
 * An always-on (enclave-profile) server learns the account mode from the
 * Gateway's switch receipt. Booted whole, over a fake Gateway and storage:
 * real receipts, real request proofs, real encryption, public routes.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { hexToBytes, keccak256, stringToHex, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  MASTER_KEY_MESSAGE,
  buildWeb3SignedHeader,
  drkId,
  encryptWithPassword,
  verifyWeb3Signed,
} from "@opendatalabs/vana-sdk/node";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import {
  createOwnerKeyring,
  createPublicOnlyAccount,
  openpgpWriteKey,
} from "@opendatalabs/personal-server-ts-core/keys";
import { buildBinaryEnvelopeData } from "@opendatalabs/personal-server-ts-core/contracts";
import { generateMcpGrantee } from "@opendatalabs/personal-server-ts-core/mcp";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import {
  STREAM_CUTOVER_POLICY_HASH,
  createMemoryModeRecordStore,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { computeDataPointId } from "@opendatalabs/personal-server-ts-core/sync";
import { wrapCapsule } from "@opendatalabs/vana-sdk/node";
import { createDockerRuntime } from "../../enclave/src/sandbox/docker-runtime.js";
import { createSandboxRegistry } from "../../enclave/src/sandbox/registry.js";
import {
  createServer,
  type CreateServerOptions,
  type ServerContext,
} from "./bootstrap.js";
import * as fileStore from "./storage/hierarchy.js";

const GATEWAY = "https://gateway.test";
const STORAGE = "https://storage.test";
const TOKEN = "sandbox-token";
const chainId = 14800;
const owner = privateKeyToAccount(`0x${"31".repeat(32)}`);
const server = privateKeyToAccount(`0x${"32".repeat(32)}`);
const stranger = privateKeyToAccount(`0x${"33".repeat(32)}`);
const ownerPath = owner.address.toLowerCase();
const SIGNATURE = await owner.signMessage({ message: MASTER_KEY_MESSAGE });
const DRK = `0x${"0d".repeat(32)}` as Hex;
const OLD = "chatgpt.conversations";
const UNDER_DRK = "spotify.profile";
const UNGRANTED = "gmail.messages";
const config = (syncEnabled = true) =>
  ServerConfigSchema.parse({
    tunnel: { enabled: false },
    sync: { enabled: syncEnabled },
    logging: { level: "fatal", pretty: false },
    gateway: { url: GATEWAY, chainId },
    storage: { config: { vana: { apiUrl: STORAGE } } },
  });
const dataRegistry = config().gateway.contracts.dataRegistry as Hex;
const identity = {
  chainId: String(chainId),
  registryAddress: dataRegistry.toLowerCase(),
  ownerAddress: ownerPath,
};

async function receiptSignedBy(signer: typeof owner) {
  const signature = await signer.signTypedData({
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
  });
  return {
    ...identity,
    policyVersion: 3,
    policyHash: STREAM_CUTOVER_POLICY_HASH,
    deadline: "1600",
    signature,
    signerAddress: null as string | null,
  };
}

/** The remote side of one account: registry rows, blobs and the receipt. */
let remote: {
  files: Map<string, Uint8Array>;
  blobReads: string[];
  statusReads: number;
  receipt: unknown;
  streamRows: boolean;
  /** Set to make the status read fail with this HTTP status. */
  statusFailure: number | null;
  registered: boolean;
  /** Set to make the server registration lookup fail. */
  registrationDown: boolean;
  /** Scopes whose blob answers with this HTTP status. */
  blobFailures: Map<string, number>;
  /** Scopes whose registry lookup fails. */
  lookupFailures: Set<string>;
  deleted: Set<string>;
  versions: Map<string, number>;
  /** Makes the status read and the registration lookup never answer. */
  hang: boolean;
  /** Scopes whose blob starts to answer and never ends. */
  stalledBlobs: Set<string>;
  /** Awaited by the n-th grant lookup from now on, counted from 1. */
  grantHold: { from: number; until: Promise<void> } | null;
  grantReads: number;
  grantRevoked: boolean;
  /** Called at the start of each download, which waits for it. */
  onBlobRead: () => void | Promise<void>;
  grantLookupDown: boolean;
  /**
   * What happens to the n-th check of a data read from now on, counted from 1.
   * Only a data read looks up the reader; the checks around a tool call do not.
   */
  readCheck: (nth: number) => "ok" | "down" | "hang";
  readChecks: number;
  /** Pages of the owner listing that were asked for. */
  listings: number;
  /** The signals of the registration lookups that the server sent itself. */
  registrationSignals: Array<AbortSignal | null | undefined>;
  /** Everything that would change the account: uploads, deletes, registrations. */
  writes: string[];
};

const hashes = new Map<string, { dataHash: Hex; metadataHash: Hex }>();
const never = (signal?: AbortSignal | null) =>
  new Promise<never>((_, reject) =>
    signal?.addEventListener("abort", () => reject(signal.reason)),
  );
const row = (scope: string) => ({
  id: computeDataPointId(owner.address, scope),
  ownerAddress: owner.address,
  scope,
  ...hashes.get(scope),
  expectedVersion: String(remote.versions.get(scope) ?? 1),
  addedAt: "2026-01-21T10:00:00.000Z",
  deletedAt: remote.deleted.has(scope) ? "2026-01-22T10:00:00.000Z" : null,
});

async function putFile(
  scope: string,
  text: string,
  drkActive = false,
  collectedAt = "2026-01-21T10:00:00Z",
  data: unknown = { text },
) {
  const keyring = createOwnerKeyring({
    legacySignature: SIGNATURE,
    drk: hexToBytes(DRK),
  });
  const key = openpgpWriteKey(keyring, scope, drkActive);
  const plaintext = new TextEncoder().encode(
    JSON.stringify({ version: "1.0", scope, collectedAt, data }),
  );
  const bytes = await encryptWithPassword(plaintext, key.password);
  const stored = key.store(bytes);
  const metadata = { scope, collectedAt, sizeBytes: stored.byteLength };
  hashes.set(scope, {
    dataHash: keccak256(plaintext),
    metadataHash: keccak256(stringToHex(JSON.stringify(metadata))),
  });
  remote.files.set(scope, stored);
}

const PDF = new TextEncoder().encode("%PDF-1.4 old-secret");
const PDF_BASE64 = Buffer.from(PDF).toString("base64");
/** A real binary scope: the raw routes refuse every other kind. */
const putPdf = (scope: string) =>
  putFile(
    scope,
    "",
    false,
    undefined,
    buildBinaryEnvelopeData({
      bytes: PDF,
      mimeType: "application/pdf",
      filename: "old-secret.pdf",
      contentHash: keccak256(PDF),
    }),
  );

const networkFetch = globalThis.fetch;
const remoteFetch = (async (
  input: string | URL | Request,
  init?: RequestInit,
) => {
  const url = new URL(String(input instanceof Request ? input.url : input));
  if (url.hostname === "127.0.0.1") return networkFetch(input, init);
  const method = (
    input instanceof Request ? input.method : (init?.method ?? "GET")
  ).toUpperCase();
  if (method !== "GET" && method !== "HEAD")
    remote.writes.push(`${method} ${url.href}`);
  if (url.origin === STORAGE) {
    const [scope] = url.pathname
      .split(`/blobs/${ownerPath}/`)[1]!
      .split("/")
      .map(decodeURIComponent);
    remote.blobReads.push(scope!);
    await remote.onBlobRead();
    const failure = remote.blobFailures.get(scope!);
    if (failure) return new Response("down", { status: failure });
    const bytes = remote.files.get(scope!);
    if (remote.stalledBlobs.has(scope!))
      return new Response(
        new ReadableStream({ start: (c) => c.enqueue(bytes!.slice(0, 8)) }),
      );
    return bytes
      ? new Response(new Uint8Array(bytes))
      : new Response(null, { status: 404 });
  }
  if (url.pathname === "/v1/data/stream-cutover/status") {
    remote.statusReads += 1;
    if (remote.hang) return never(init?.signal);
    if (remote.statusFailure)
      return new Response("down", { status: remote.statusFailure });
    const proof = await verifyWeb3Signed({
      headerValue: new Headers(init?.headers).get("authorization") ?? undefined,
      expectedOrigin: GATEWAY,
      expectedMethod: "GET",
      expectedPath: url.pathname + url.search,
      bodyBytes: new Uint8Array(),
    });
    if (proof.signer !== server.address)
      return Response.json({ code: "server_unregistered" }, { status: 403 });
    return Response.json({
      success: true,
      data: {
        ...identity,
        receipt: remote.receipt,
        streamRows: remote.streamRows,
      },
    });
  }
  // The owner listing names every file, granted or not.
  if (url.pathname === "/v1/data" && url.searchParams.get("user")) {
    remote.listings += 1;
    return Response.json({
      data: { dataPoints: [...remote.files.keys()].map(row) },
      pagination: {
        limit: Number(url.searchParams.get("limit")),
        hasMore: false,
        nextCursor: null,
      },
    });
  }
  if (url.pathname === `/v1/servers/${server.address}`) {
    remote.registrationSignals.push(init?.signal);
    if (remote.hang) return never(init?.signal);
    return Response.json({ data: { id: "server" } });
  }
  const versions = /^\/v1\/data\/(0x[0-9a-f]{64})\/versions$/.exec(
    url.pathname,
  );
  if (versions) {
    const scope = url.searchParams.get("scope")!;
    const known = remote.files.has(scope) ? row(scope) : null;
    const version = known && {
      expectedVersion: known.expectedVersion,
      dataHash: known.dataHash,
      metadataHash: known.metadataHash,
      status: "finalized",
    };
    return Response.json({
      data: {
        dataPointId: versions[1],
        ownerAddress: owner.address,
        scope,
        head: version && { ...version, deletedAt: null },
        versions: version
          ? [{ ...version, addedAt: known.addedAt, isTombstone: false }]
          : [],
      },
      pagination: {
        limit: Number(url.searchParams.get("limit")),
        hasMore: false,
        nextAfter: null,
      },
    });
  }
  for (const scope of remote.files.keys())
    if (url.pathname === `/v1/data/${computeDataPointId(owner.address, scope)}`)
      return remote.lookupFailures.has(scope)
        ? new Response("down", { status: 503 })
        : Response.json({ data: row(scope) });
  const unknownPoint = /^\/v1\/data\/0x[0-9a-f]{64}$/.test(url.pathname);
  return new Response("{}", { status: unknownPoint ? 404 : 503 });
}) as typeof fetch;

const grantee = generateMcpGrantee();
const connection = (scopes = [OLD, UNDER_DRK]) => ({
  id: "connection",
  displayName: "Assistant",
  granteeAddress: grantee.key.address,
  granteePublicKey: grantee.key.publicKey,
  encryptedGranteePrivateKey: grantee.key.encryptedPrivateKey,
  tokenHash: "00",
  status: "approved",
  grants: [{ grantId: "grant-1", scopes }],
  createdAt: "2026-01-21T10:00:00.000Z",
});
function gatewayClient(scopes: string[]): GatewayClient {
  return {
    isRegisteredBuilder: async () => true,
    getBuilder: async () => {
      const outcome = remote.readCheck((remote.readChecks += 1));
      if (outcome === "hang") return never();
      if (outcome === "down") throw new Error("gateway down");
      return {
        id: grantee.key.address,
        ownerAddress: owner.address,
        granteeAddress: grantee.key.address,
        publicKey: grantee.key.publicKey,
        appUrl: "https://assistant.test",
        addedAt: "2026-01-21T10:00:00.000Z",
      };
    },
    getGrant: async () => {
      remote.grantReads += 1;
      const { grantHold } = remote;
      if (grantHold && --grantHold.from <= 0) await grantHold.until;
      if (remote.grantLookupDown) throw new Error("gateway down");
      return {
        id: "grant-1",
        grantorAddress: owner.address,
        granteeId: grantee.key.address,
        scopes,
        status: "confirmed",
        addedAt: "2026-01-21T10:00:00.000Z",
        expiresAt: null,
        expired: false,
        revokedAt: remote.grantRevoked ? "2026-01-22T10:00:00.000Z" : null,
        paymentStatus: "paid",
        grantVersion: "1",
      };
    },
    getServer: async () => {
      if (remote.hang) return never();
      if (remote.registrationDown) throw new Error("gateway down");
      return remote.registered
        ? { id: "server", ownerAddress: owner.address, revokedAt: null }
        : null;
    },
    getDataPoint: async () => null,
    listDataPointsByOwner: async () => ({
      dataPoints: [...remote.files.keys()].map(row),
      cursor: null,
    }),
    listGrantsByUser: async () => [],
    registerDataPoint: async () => {
      remote.writes.push("registerDataPoint");
      throw new Error("no registration expected");
    },
  } as unknown as GatewayClient;
}

const contexts: ServerContext[] = [];
const directories: string[] = [];

beforeEach(() => {
  remote = {
    files: new Map(),
    blobReads: [],
    statusReads: 0,
    receipt: null,
    streamRows: false,
    statusFailure: null,
    registered: true,
    registrationDown: false,
    blobFailures: new Map(),
    lookupFailures: new Set(),
    deleted: new Set(),
    versions: new Map(),
    hang: false,
    stalledBlobs: new Set(),
    grantHold: null,
    grantReads: 0,
    grantRevoked: false,
    onBlobRead: () => {},
    grantLookupDown: false,
    readCheck: () => "ok",
    readChecks: 0,
    listings: 0,
    registrationSignals: [],
    writes: [],
  };
  hashes.clear();
  vi.stubEnv("PS_ACCESS_TOKEN", TOKEN);
  for (const name of ["VANA_OWNER_PRIVATE_KEY", "VANA_DRK", "OWNER_ADDRESS"])
    vi.stubEnv(name, "");
  vi.stubGlobal("fetch", remoteFetch);
});
afterEach(async () => {
  for (const context of contexts.splice(0)) await context.cleanup();
  for (const directory of directories.splice(0))
    await rm(directory, { recursive: true, force: true });
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const signsAsServer: NonNullable<
  CreateServerOptions["cutoverReadAuthorizer"]
> = ({ aud, uri }) =>
  buildWeb3SignedHeader({
    signMessage: (message) => server.signMessage({ message }),
    aud,
    method: "GET",
    uri,
    nonce: randomUUID(),
  });

async function boot(
  options: CreateServerOptions = {},
  scopes: string[] = [OLD, UNDER_DRK],
  syncEnabled = true,
) {
  const root = await mkdtemp(join(tmpdir(), "hosted-mode-"));
  directories.push(root);
  const context = await createServer(config(syncEnabled), {
    rootPath: root,
    profile: "enclave",
    ownerSignature: SIGNATURE,
    accountModeStore: createMemoryModeRecordStore(),
    gatewayClient: gatewayClient(scopes),
    serverAccount: createPublicOnlyAccount({
      address: server.address,
      publicKey: server.publicKey,
    }),
    storageReadAuthorizer: async () => "Web3Signed storage",
    cutoverReadAuthorizer: signsAsServer,
    ...options,
  });
  contexts.push(context);
  const post = (path: string, body: unknown, signal?: AbortSignal) =>
    context.app.request(path, {
      method: "POST",
      signal,
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });
  const rpc = async (
    method: string,
    params: unknown,
    granted = scopes,
    signal?: AbortSignal,
  ) => {
    const response = await post(
      "/enclave/v1/mcp",
      {
        owner: owner.address,
        connection: connection(granted),
        request: { jsonrpc: "2.0", id: 1, method, params },
      },
      signal,
    );
    return { status: response.status, text: await response.text() };
  };
  return {
    context,
    /** What the host does before it routes a read here. */
    load: async (...wanted: string[]) =>
      (
        await post("/enclave/v1/fleet/readiness", {
          hydrate: true,
          scopes: wanted.map((scope) => ({ scope })),
        })
      ).json(),
    granteeRequest: async (path: string) =>
      context.app.request(path, {
        headers: {
          Authorization: await buildWeb3SignedHeader({
            signMessage: (message) => grantee.account.signMessage(message),
            aud: context.config.server.origin,
            method: "GET",
            uri: path.split("?")[0]!,
            grantId: "grant-1",
          }),
        },
      }),
    ownerRequest: async (path: string, method = "GET", body?: string) =>
      context.app.request(path, {
        method,
        body,
        headers: {
          Authorization: await buildWeb3SignedHeader({
            signMessage: (message) => owner.signMessage({ message }),
            aud: context.config.server.origin,
            method,
            uri: path.split("?")[0]!,
            body: body ? new TextEncoder().encode(body) : undefined,
          }),
        },
      }),
    rpc,
    tool: async (
      name: string,
      args: Record<string, unknown>,
      granted = scopes,
    ) => {
      const answer = await rpc(
        "tools/call",
        { name, arguments: args },
        granted,
      );
      const result = (
        JSON.parse(/\{.*\}/s.exec(answer.text)![0]) as {
          result?: { isError?: boolean; content: Array<{ text: string }> };
        }
      ).result;
      return {
        ...answer,
        isError: result?.isError === true,
        body: JSON.parse(result?.content[0]?.text ?? "{}") as Record<
          string,
          any
        >,
      };
    },
  };
}
const UNREACHABLE = "Vana can't reach your data right now. Try again shortly.";
const read = (scope: string) => `/v1/data/${scope}`;
const INITIALIZE = {
  protocolVersion: "2025-06-18",
  capabilities: {},
  clientInfo: { name: "test", version: "1" },
};
const errorCode = async (response: Response) =>
  ((await response.json()) as { error: { errorCode: string } }).error.errorCode;

describe("an account that has not switched", () => {
  beforeEach(async () => {
    await putFile(OLD, "old-secret");
    await putFile(UNDER_DRK, "drk-secret", true);
    await putFile(UNGRANTED, "ungranted-secret");
  });

  /** The key delivery a host makes after the owner moved to a DRK. */
  async function drkDelivery(): Promise<CreateServerOptions> {
    const wrap = await wrapCapsule({
      owner: owner.address,
      drkId: drkId(hexToBytes(DRK)),
      drk: hexToBytes(DRK),
      signature65: hexToBytes(SIGNATURE),
    });
    return {
      ownerSignature: undefined,
      ownerDrk: {
        drk: DRK,
        ownerAddress: owner.address,
        capsule: { nonce: wrap.nonce, ct: wrap.ct },
        streamRoot: "legacy-v1",
        active: true,
      },
    };
  }

  it("reads an old file with the master signature alone", async () => {
    const hosted = await boot();
    await expect(hosted.load(OLD)).resolves.toBeDefined();
    const response = await hosted.ownerRequest(read(OLD));
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      data: { text: "old-secret" },
    });
  });

  it("reads old-signature and DRK files through GET and through MCP", async () => {
    const hosted = await boot(await drkDelivery());
    for (const [scope, text] of [
      [OLD, "old-secret"],
      [UNDER_DRK, "drk-secret"],
    ] as const) {
      const viaMcp = await hosted.tool("read_scope", { scope });
      expect(viaMcp.status).toBe(200);
      expect(viaMcp.text).toContain(text);
      const viaGet = await hosted.ownerRequest(read(scope));
      expect(viaGet.status).toBe(200);
      await expect(viaGet.json()).resolves.toMatchObject({ data: { text } });
    }
  });

  it("loads only the scopes the connection was granted", async () => {
    const hosted = await boot({}, [OLD]);
    const answer = await hosted.tool("read_scope", { scope: OLD });
    expect(answer.text).toContain("old-secret");
    expect(new Set(remote.blobReads)).toEqual(new Set([OLD]));
    const refused = await hosted.tool("read_scope", { scope: UNGRANTED });
    expect(refused.text).not.toContain("ungranted-secret");
    expect(new Set(remote.blobReads)).toEqual(new Set([OLD]));
  });

  it("learns the mode at start, with no request, and loads the scopes it was placed for", async () => {
    await boot({ hydrateScopes: [OLD] });
    await vi.waitFor(() => expect(remote.blobReads).toEqual([OLD]));
    expect(remote.statusReads).toBeGreaterThan(0);
  });

  it("checks again for every read, and serves nothing while the Gateway cannot answer", async () => {
    const hosted = await boot();
    await hosted.load(OLD);
    const before = remote.statusReads;
    expect((await hosted.ownerRequest(read(OLD))).status).toBe(200);
    // Once to load, and once more before the answer from old files leaves.
    expect(remote.statusReads).toBe(before + 2);
    for (const status of [500, 403, 404]) {
      remote.statusFailure = status;
      const refused = await hosted.ownerRequest(read(OLD));
      expect(refused.status).toBe(503);
      expect(await errorCode(refused)).toBe("ACCOUNT_MODE_UNKNOWN");
      const tool = await hosted.tool("read_scope", { scope: OLD });
      expect(tool.text).toContain('"isError":true');
      expect(tool.body.message).toBe(
        "Vana is still checking your account. Try again shortly.",
      );
      expect(tool.text).not.toContain("old-secret");
    }
    remote.statusFailure = null;
    expect((await hosted.ownerRequest(read(OLD))).status).toBe(200);
  });

  it("stops serving old files on the first read after a switch, for good", async () => {
    const hosted = await boot();
    await hosted.load(OLD);
    expect((await hosted.ownerRequest(read(OLD))).status).toBe(200);
    remote.receipt = await receiptSignedBy(owner);
    const switched = await hosted.ownerRequest(read(OLD));
    expect(switched.status).toBe(503);
    expect(await errorCode(switched)).toBe("STREAM_READ_UNAVAILABLE");
    const tool = await hosted.tool("read_scope", { scope: OLD });
    expect(tool.isError).toBe(true);
    expect(tool.text).not.toContain("old-secret");
    await expect(hosted.load(OLD)).resolves.toMatchObject([{ state: "error" }]);
    // The receipt is permanent: no more checks, and an outage changes nothing.
    const reads = remote.statusReads;
    remote.receipt = null;
    remote.statusFailure = 500;
    expect(await errorCode(await hosted.ownerRequest(read(OLD)))).toBe(
      "STREAM_READ_UNAVAILABLE",
    );
    expect(remote.statusReads).toBe(reads);
  });

  it("does not answer 'no data' when it could not look", async () => {
    const hosted = await boot();
    remote.registrationDown = true;
    const answer = await hosted.tool("read_scope", { scope: OLD });
    expect(answer).toMatchObject({
      status: 200,
      isError: true,
      body: { error: "scope_unavailable", message: UNREACHABLE },
    });
  });

  it("accepts no write, which it could never upload", async () => {
    const hosted = await boot();
    await hosted.load(OLD);
    const body = JSON.stringify({ text: "new" });
    const write = await hosted.ownerRequest(read(OLD), "POST", body);
    expect(write.status).toBe(409);
    expect(await errorCode(write)).toBe("READ_ONLY_SERVER");
    const remove = await hosted.ownerRequest(read(OLD), "DELETE");
    expect(await errorCode(remove)).toBe("READ_ONLY_SERVER");
    await expect(
      (await hosted.ownerRequest(read(OLD))).json(),
    ).resolves.toMatchObject({ data: { text: "old-secret" } });
  });
});

describe("what a hosted server loads", () => {
  beforeEach(async () => {
    await putFile(OLD, "old-secret");
    await putFile(UNDER_DRK, "spotify-secret");
    await putFile(UNGRANTED, "ungranted-secret");
  });

  it("never downloads a file nobody asked for, at start or on the timer", async () => {
    const hosted = await boot({ hydrateScopes: [OLD] }, [OLD]);
    await vi.waitFor(() =>
      expect(hosted.context.syncManager!.getStatus().lastSync).not.toBeNull(),
    );
    await hosted.context.syncManager!.trigger();
    await hosted.tool("read_scope", { scope: OLD });
    expect(new Set(remote.blobReads)).toEqual(new Set([OLD]));
  });

  it("loads what a wildcard grant covers, and nothing else", async () => {
    await putFile("chatgpt.memories", "memory-secret");
    const hosted = await boot({}, ["chatgpt.*"]);
    const found = await hosted.tool("search_personal_context", {
      query: "secret",
      scopes: ["chatgpt.*"],
    });
    expect(found.body.searchedScopes.sort()).toEqual([OLD, "chatgpt.memories"]);
    expect(new Set(remote.blobReads)).toEqual(
      new Set([OLD, "chatgpt.memories"]),
    );
  });

  it("downloads no more of a wildcard than a search may use, and lists the account once", async () => {
    await putFile("chatgpt.memories", "memory-secret");
    const hosted = await boot({}, ["chatgpt.*", "spotify.*"]);
    remote.listings = 0;
    const found = await hosted.tool("search_personal_context", {
      query: "secret",
      scopes: ["chatgpt.*", "spotify.*"],
      maxScopes: 1,
    });
    expect(found.body.searchedScopes).toEqual([OLD]);
    expect(remote.blobReads).toEqual([OLD]);
    expect(remote.listings).toBe(1);
    // What was left out is said, so the answer does not pass for complete.
    expect(found.body.skippedScopes).toContain("chatgpt.memories");
    expect(found.body.errors).toEqual([]);
    expect(found.body.notice).toBeUndefined();

    const two = await hosted.tool("search_personal_context", {
      query: "secret",
      scopes: ["spotify.*", "chatgpt.*"],
      maxScopes: 2,
    });
    expect(two.body.searchedScopes.sort()).toEqual([OLD, UNDER_DRK]);
    expect(new Set(remote.blobReads)).toEqual(new Set([OLD, UNDER_DRK]));
  });

  const OTHER = "chatgpt.memories";
  it.each([
    ["a deleted scope", OLD, () => void remote.deleted.add(OLD)],
    ["a failed scope", OTHER, () => void remote.blobFailures.set(OTHER, 503)],
    ["an unknown scope", "github.profile", () => {}],
    ["an empty pattern", "github.*", () => {}],
    [
      "a deleted pattern",
      "chatgpt.*",
      () => void remote.deleted.add(OLD).add(OTHER),
    ],
  ])("searches the next scope in place of %s", async (_what, first, change) => {
    const granted = ["chatgpt.*", "github.*", "spotify.*"];
    await putFile(OTHER, "other-secret");
    const hosted = await boot({}, granted);
    await hosted.load(OLD);
    change();
    for (const next of [UNDER_DRK, "spotify.*"]) {
      const { body, text } = await hosted.tool("search_personal_context", {
        query: "secret",
        scopes: [first, next],
        maxScopes: 1,
      });
      expect(body.searchedScopes, next).toEqual([UNDER_DRK]);
      expect(text).toContain("spotify-secret");
      expect(text).not.toContain("old-secret");
      // A pattern over nothing has nothing to report.
      if (!first.endsWith(".*"))
        expect(body.errors).toEqual([
          expect.objectContaining({ scope: first }),
        ]);
    }
  });

  it("lists the scopes a wildcard grant covers with their own state", async () => {
    await putFile("chatgpt.memories", "memory-secret");
    remote.blobFailures.set("chatgpt.memories", 503);
    const hosted = await boot({}, ["chatgpt.*", "github.*"]);
    const listed = await hosted.tool("list_granted_scopes", {});
    expect(listed.body.scopes).toEqual([
      expect.objectContaining({
        scope: OLD,
        dataStatus: "ready",
        recommendedAccess: "read",
      }),
      expect.objectContaining({
        scope: "chatgpt.memories",
        dataStatus: "unavailable",
      }),
      expect.objectContaining({
        scope: "github.*",
        dataStatus: "needs_refresh",
      }),
    ]);
  });

  it("serves no file for a time before it was collected", async () => {
    const hosted = await boot({}, [OLD]);
    for (const [at, status] of [
      ["2025-01-31T00:00:00Z", 404],
      ["2026-01-21T10:00:00Z", 200],
      ["2026-06-01T00:00:00Z", 200],
    ] as const) {
      const response = await hosted.ownerRequest(`${read(OLD)}?at=${at}`);
      expect(response.status, at).toBe(status);
    }
  });

  it("picks up a newer version and a deletion on the next read", async () => {
    const hosted = await boot({}, [OLD]);
    expect((await hosted.tool("read_scope", { scope: OLD })).text).toContain(
      "old-secret",
    );
    remote.versions.set(OLD, 2);
    await putFile(OLD, "newer-secret", false, "2026-01-23T10:00:00Z");
    expect((await hosted.tool("read_scope", { scope: OLD })).text).toContain(
      "newer-secret",
    );
    remote.deleted.add(OLD);
    const gone = await hosted.tool("read_scope", { scope: OLD });
    expect(gone.isError).toBe(true);
    expect(gone.body.message).toBe("This source was disconnected.");
    expect((await hosted.ownerRequest(read(OLD))).status).toBe(410);
  });
});

describe("a tool call with an argument its tool does not read", () => {
  beforeEach(async () => {
    await putFile(OLD, "old-secret");
    await putFile(UNDER_DRK, "spotify-secret");
  });

  it("still loads what a search reads, so a source deleted since is not served", async () => {
    const hosted = await boot();
    const search = () =>
      hosted.tool("search_personal_context", { query: "secret", scope: OLD });
    const cold = await search();
    expect(cold.body.searchedScopes.sort()).toEqual([OLD, UNDER_DRK]);
    expect(cold.body.errors).toEqual([]);
    expect(cold.text).toContain("spotify-secret");
    remote.deleted.add(UNDER_DRK);
    const warm = await search();
    expect(warm.text).not.toContain("spotify-secret");
    expect(warm.body.searchedScopes).toEqual([OLD]);
    expect(warm.body.errors).toEqual([
      expect.objectContaining({ scope: UNDER_DRK, error: "scope_unavailable" }),
    ]);
  });

  it("loads only the scope a tool reads", async () => {
    const hosted = await boot();
    await hosted.tool("read_scope", { scope: OLD, scopes: [UNDER_DRK] });
    expect(new Set(remote.blobReads)).toEqual(new Set([OLD]));
  });
});

describe("a load that fails", () => {
  beforeEach(async () => {
    await putFile(OLD, "old-secret");
    await putFile(UNDER_DRK, "spotify-secret");
  });

  it.each([
    [
      "the blob is missing",
      () => remote.blobFailures.set(OLD, 404),
      "Part of this source is missing from Vana's storage.",
    ],
    ["storage is down", () => remote.blobFailures.set(OLD, 503), UNREACHABLE],
    ["the registry is down", () => remote.lookupFailures.add(OLD), UNREACHABLE],
  ])(
    "is never 'no data' while %s, also when asked again at once",
    async (_why, breakIt, message) => {
      breakIt();
      const hosted = await boot();
      for (let attempt = 0; attempt < 2; attempt++) {
        expect((await hosted.rpc("initialize", INITIALIZE)).text).toContain(
          "serverInfo",
        );
        const failed = await hosted.tool("read_scope", { scope: OLD });
        expect(failed).toMatchObject({
          status: 200,
          isError: true,
          body: { error: "scope_unavailable", message },
        });
        const other = await hosted.tool("read_scope", { scope: UNDER_DRK });
        expect(other.text).toContain("spotify-secret");
        const listed = await hosted.tool("list_granted_scopes", {});
        expect(listed.body.scopes).toEqual([
          expect.objectContaining({
            scope: OLD,
            dataStatus: "unavailable",
            reason: message,
          }),
          expect.objectContaining({ scope: UNDER_DRK, dataStatus: "ready" }),
        ]);
        const found = await hosted.tool("search_personal_context", {
          query: "secret",
        });
        expect(found.body.searchedScopes).toEqual([UNDER_DRK]);
        expect(found.body.notice).toBe(
          "ChatGPT couldn't be loaded, so these results don't include it.",
        );
        const viaGet = await hosted.ownerRequest(read(OLD));
        expect(viaGet.status).toBe(503);
        expect(await errorCode(viaGet)).toBe("DATA_LOAD_UNAVAILABLE");
      }
    },
  );

  it("is an error, not an empty result, when a search reached nothing", async () => {
    remote.blobFailures.set(OLD, 503);
    const hosted = await boot({}, [OLD]);
    const found = await hosted.tool("search_personal_context", {
      query: "secret",
    });
    expect(found.isError).toBe(true);
    expect(found.body.message).toBe(UNREACHABLE);
  });

  it("is named when it hides behind a wildcard grant", async () => {
    remote.blobFailures.set(OLD, 503);
    await putFile("chatgpt.memories", "memory-secret");
    const hosted = await boot({}, ["chatgpt.*"]);
    const found = await hosted.tool("search_personal_context", {
      query: "secret",
      scopes: ["chatgpt.*"],
    });
    expect(found.body.searchedScopes).toEqual(["chatgpt.memories"]);
    // Another ChatGPT scope was searched, so ChatGPT is not said to be left out.
    expect(found.body.notice).toBe(
      "Only a part of ChatGPT could be searched. Try again shortly.",
    );
  });

  it("is told apart from a scope that has no file", async () => {
    const hosted = await boot({}, ["github.profile"]);
    const absent = await hosted.tool("read_scope", { scope: "github.profile" });
    expect(absent.text).toContain("No data found");
    expect((await hosted.ownerRequest(read("github.profile"))).status).toBe(
      404,
    );
  });
});

describe("the owner's HTTP reads of a hosted server", () => {
  beforeEach(() => putFile(OLD, "old-secret"));

  it("loads the scope it is asked for", async () => {
    const hosted = await boot();
    const response = await hosted.ownerRequest(read(OLD));
    expect(response.status).toBe(200);
    expect(await response.text()).toContain("old-secret");
  });

  it("does not list a server that loads on request as if it were complete", async () => {
    const hosted = await boot();
    for (let i = 0; i < 2; i++) {
      const listed = await hosted.ownerRequest("/v1/data");
      expect(listed.status).toBe(503);
      expect(await errorCode(listed)).toBe("DATA_LIST_UNAVAILABLE");
      await hosted.ownerRequest(read(OLD));
    }
  });

  it("checks the mode only for a caller it has authenticated", async () => {
    const hosted = await boot();
    await hosted.load(OLD);
    const before = remote.statusReads;
    const paths = ["/v1/data", read(OLD), "/v1/access-logs", "/v1/sync/status"];
    for (const path of paths) {
      const anonymous = await hosted.context.app.request(path);
      expect(anonymous.status).toBe(401);
      const other = await hosted.context.app.request(path, {
        headers: {
          Authorization: await buildWeb3SignedHeader({
            signMessage: (message) => stranger.signMessage({ message }),
            aud: hosted.context.config.server.origin,
            method: "GET",
            uri: path,
          }),
        },
      });
      // A registered builder may ask for the list: it holds no grant here.
      if (path === "/v1/data")
        expect((await other.json()).scopes ?? []).toEqual([]);
      else expect([401, 403]).toContain(other.status);
    }
    expect(
      (
        await hosted.context.app.request("/enclave/v1/mcp", {
          method: "POST",
          body: "{}",
        })
      ).status,
    ).toBe(401);
    expect(remote.statusReads).toBe(before);
  });
});

/** The host's own start path, with only the Docker commands faked. */
describe("a host that starts the server in a container", () => {
  beforeEach(async () => {
    await putFile(OLD, "old-secret");
    await putFile(UNDER_DRK, "spotify-secret");
  });

  async function acquire() {
    const hosted = await boot({ hydrateScopes: [OLD, UNDER_DRK] });
    const listening = serve({
      fetch: hosted.context.app.fetch,
      hostname: "127.0.0.1",
      port: 0,
    });
    if (!listening.listening)
      await new Promise((resolve) => listening.once("listening", resolve));
    const hostPort = (listening.address() as AddressInfo).port;
    const commands: string[] = [];
    const runtime = createDockerRuntime({
      docker: {
        run: async (command, args) => {
          commands.push([command, ...args].join(" "));
          return command === "create" ? "container-id" : "";
        },
        inspect: async () => ({ running: true, hostPort }),
      },
      runtimeHost: "127.0.0.1",
      syncTimeoutMs: 8_000,
    });
    const registry = createSandboxRegistry({ runtime });
    try {
      await registry.acquire("owner", () => ({
        userPsId: `0x${"12".repeat(32)}`,
        epoch: 1,
        image: "example/personal-server@sha256:digest",
        env: {
          VANA_MASTER_KEY_SIGNATURE: SIGNATURE,
          PS_ACCESS_TOKEN: TOKEN,
          PS_SERVER_ADDRESS: server.address,
          PS_SERVER_PUBLIC_KEY: server.publicKey,
          PS_HYDRATE_SCOPES: `${OLD},${UNDER_DRK}`,
          SYNC_ENABLED: "true",
        },
      }));
      return {
        hosted,
        removed: commands.some((command) => /^rm .*container-id/.test(command)),
      };
    } finally {
      await new Promise((resolve) => listening.close(resolve));
    }
  }

  it("gets it once every scope is loaded", async () => {
    const { hosted, removed } = await acquire();
    expect(removed).toBe(false);
    expect(new Set(remote.blobReads)).toEqual(new Set([OLD, UNDER_DRK]));
    expect(hosted.context.syncManager!.getStatus().hydratedScopes).toEqual(
      expect.arrayContaining([OLD, UNDER_DRK]),
    );
  });

  it.each([
    [
      "the account has switched",
      async () => {
        remote.receipt = await receiptSignedBy(owner);
      },
      "Always-on needs an update before it can read this source.",
    ],
    [
      "the mode is not known",
      () => {
        remote.statusFailure = 500;
      },
      "Vana is still checking your account. Try again shortly.",
    ],
    [
      "the Gateway is down",
      () => {
        remote.statusFailure = 500;
        remote.registrationDown = true;
      },
      UNREACHABLE,
    ],
    [
      "one scope cannot be loaded",
      () => remote.blobFailures.set(OLD, 503),
      UNREACHABLE,
    ],
  ])(
    "gets it, and the read refuses, when %s",
    async (_why, arrange, message) => {
      await arrange();
      const { hosted, removed } = await acquire();
      expect(removed).toBe(false);
      const answer = await hosted.tool("read_scope", { scope: OLD });
      expect(answer).toMatchObject({ isError: true, body: { message } });
    },
  );

  it("reads old files in the same container after a short outage", async () => {
    remote.statusFailure = 500;
    remote.registrationDown = true;
    const { hosted } = await acquire();
    remote.statusFailure = null;
    remote.registrationDown = false;
    const answer = await hosted.tool("read_scope", { scope: OLD });
    expect(answer.text).toContain("old-secret");
  });
});

describe("what a call costs the Gateway", () => {
  beforeEach(() => putFile(OLD, "old-secret"));

  it("reads the mode twice per read of old files, and not for a handshake or a status poll", async () => {
    const hosted = await boot({}, [OLD]);
    await vi.waitFor(() =>
      expect(hosted.context.syncManager!.getStatus().lastSync).not.toBeNull(),
    );
    const cost = async (call: () => Promise<unknown>) => {
      const before = remote.statusReads;
      await call();
      return remote.statusReads - before;
    };
    // Once to load, and once more before the answer leaves.
    expect(await cost(() => hosted.tool("read_scope", { scope: OLD }))).toBe(2);
    expect(await cost(() => hosted.ownerRequest(read(OLD)))).toBe(2);
    expect(await cost(() => hosted.rpc("initialize", INITIALIZE))).toBe(0);
    expect(await cost(() => hosted.rpc("tools/list", {}))).toBe(0);
    expect(await cost(() => hosted.ownerRequest("/v1/sync/status"))).toBe(0);
  });

  it("does not ask again for an answer that no file went into", async () => {
    remote.blobFailures.set(OLD, 503);
    const hosted = await boot({}, [OLD]);
    const before = remote.statusReads;
    const failed = await hosted.tool("read_scope", { scope: OLD });
    expect(failed.body.error).toBe("scope_unavailable");
    expect(remote.statusReads - before).toBe(1);
  });

  it("answers within the limit when the Gateway hangs, however many ask", async () => {
    const hosted = await boot({}, [OLD]);
    await hosted.load(OLD);
    remote.hang = true;
    const started = performance.now();
    const answers = await Promise.all(
      Array.from({ length: 4 }, () =>
        hosted.tool("read_scope", { scope: OLD }),
      ),
    );
    expect(performance.now() - started).toBeLessThan(7_000);
    for (const answer of answers) {
      expect(answer.isError).toBe(true);
      expect(answer.text).not.toContain("old-secret");
    }
  });
});

it("says plainly that it cannot save memories", async () => {
  const scopes = ["memory.claude", "write:memory.claude"];
  const hosted = await boot({}, scopes);
  const saved = await hosted.tool("remember", { text: "likes tea" });
  expect(saved.isError).toBe(true);
  expect(saved.body.message).toBe(
    "Claude can't save memories through always-on yet.",
  );
});

describe("an account whose mode is not established", () => {
  beforeEach(() => putFile(OLD, "old-secret"));

  async function expectUnknown(options?: CreateServerOptions) {
    const hosted = await boot(options);
    await hosted.load(OLD);
    const response = await hosted.ownerRequest(read(OLD));
    expect(response.status).toBe(503);
    expect(await errorCode(response)).toBe("ACCOUNT_MODE_UNKNOWN");
    expect(remote.blobReads).toEqual([]);
  }

  it("refuses when stream rows exist without a receipt", async () => {
    remote.streamRows = true;
    await expectUnknown();
  });
  it("refuses on a receipt somebody else signed", async () => {
    remote.receipt = await receiptSignedBy(stranger);
    await expectUnknown();
  });
  it("refuses when the read cannot be signed", async () => {
    await expectUnknown({
      cutoverReadAuthorizer: async () => {
        throw new Error("refused");
      },
    });
  });
  it.each([
    ["no signer", { cutoverReadAuthorizer: undefined }, true],
    ["sync off", {}, false],
  ])(
    "refuses every write as read-only, and reads retryably, with %s",
    async (_why, options, syncEnabled) => {
      const hosted = await boot(options, undefined, syncEnabled);
      for (const path of [read(OLD), "/v1/data/additions"]) {
        const refused = await hosted.ownerRequest(path, "POST", "{}");
        expect(refused.status).toBe(409);
        expect(await errorCode(refused)).toBe("READ_ONLY_SERVER");
      }
      expect((await hosted.ownerRequest(read(OLD))).status).toBe(503);
      const viaMcp = await hosted.tool("read_scope", { scope: OLD });
      expect(viaMcp.isError).toBe(true);
      expect(remote.blobReads).toEqual([]);
    },
  );
  it("refuses when the host wired no signer, as before", async () => {
    await expectUnknown({ cutoverReadAuthorizer: undefined });
    expect(remote.statusReads).toBe(0);
  });
});

it("serves streams only once switched, also after a restart of a cold server", async () => {
  await putFile(OLD, "old-secret");
  remote.receipt = await receiptSignedBy(owner);
  const hosted = await boot();
  await hosted.load(OLD);
  expect(await errorCode(await hosted.ownerRequest(read(OLD)))).toBe(
    "STREAM_READ_UNAVAILABLE",
  );
  expect(remote.blobReads).toEqual([]);
});

it("leaves a standard server on its own host's answers", async () => {
  const hosted = await boot({
    profile: "standard",
    serverAccount: undefined,
  });
  const body = JSON.stringify({ text: "x" });
  expect(await errorCode(await hosted.ownerRequest(read(OLD)))).toBe(
    "ACCOUNT_MODE_UNKNOWN",
  );
  await hosted.context.accountModeAuthority.submitEvidence({
    owner: owner.address,
    state: "off",
  });
  expect(
    (await hosted.ownerRequest(read(OLD), "POST", body)).status,
  ).toBeLessThan(300);
  expect(remote.statusReads).toBe(0);
});

const REVOKED_HERE = /chatgpt|spotify|conversations|ChatGPT|Spotify/;
const TEMPORARILY_UNAVAILABLE = {
  error: "temporarily_unavailable",
  retryable: true,
  message: UNREACHABLE,
};
const EVERY_READ: Array<[string, Record<string, unknown>]> = [
  ["read_scope", { scope: OLD }],
  ["list_scope_blocks", { scope: OLD }],
  ["get_scope_file", { scope: OLD }],
  ["search_personal_context", { query: "secret" }],
  ["list_granted_scopes", {}],
];

describe("a switch that another request learns of", () => {
  beforeEach(() => putFile(OLD, "old-secret"));

  async function switchDuring<T>(
    hosted: Awaited<ReturnType<typeof boot>>,
    holdFrom: number,
    call: () => Promise<T>,
  ): Promise<T> {
    let release = () => {};
    const hold = {
      from: holdFrom,
      until: new Promise<void>((resolve) => (release = resolve)),
    };
    remote.grantHold = hold;
    const paused = call();
    let done = false;
    void paused.then(() => (done = true));
    await vi.waitFor(() => expect(done || hold.from <= 0).toBe(true));
    remote.receipt = await receiptSignedBy(owner);
    expect(await errorCode(await hosted.ownerRequest(read(OLD)))).toBe(
      "STREAM_READ_UNAVAILABLE",
    );
    release();
    return paused;
  }

  it.each([
    ...EVERY_READ,
    ["get_scope_file", { scope: OLD, includeContent: true }],
  ] as typeof EVERY_READ)(
    "discards what %s was about to answer",
    async (name, args) => {
      if (name === "get_scope_file") await putPdf(OLD);
      const hosted = await boot({}, [OLD]);
      await hosted.load(OLD);
      const before = await hosted.tool(name, args);
      expect(before.isError).toBe(false);
      expect(before.text).toMatch(/old-secret|2026-01-21/);
      const answer = await switchDuring(hosted, 1, () =>
        hosted.tool(name, args),
      );
      expect(answer.isError).toBe(true);
      expect(answer.text).not.toContain("old-secret");
      expect(answer.text).not.toContain("2026-01-21");
      expect(answer.text).not.toContain(PDF_BASE64);
    },
  );

  it("discards a read paused in the read's own grant check", async () => {
    const hosted = await boot({}, [OLD]);
    const answer = await switchDuring(hosted, 2, () =>
      hosted.tool("read_scope", { scope: OLD }),
    );
    expect(answer.isError).toBe(true);
    expect(answer.text).not.toContain("old-secret");
  });

  it("discards a raw file resource", async () => {
    await putPdf(OLD);
    const hosted = await boot({}, [OLD]);
    const uri = `vana://scope/${OLD}/raw`;
    const before = await hosted.rpc("resources/read", { uri });
    expect(before.text).toContain(PDF_BASE64);
    const answer = await switchDuring(hosted, 1, () =>
      hosted.rpc("resources/read", { uri }),
    );
    expect(answer.text).toContain("error");
    expect(answer.text).not.toContain("old-secret");
    expect(answer.text).not.toContain('"blob"');
    expect(answer.text).not.toContain(PDF_BASE64);
  });
});

describe("a switch that nothing in the server learns of", () => {
  beforeEach(() => putFile(OLD, "old-secret"));

  /** The owner switches while the old file downloads, and no one else asks. */
  async function switchWhileDownloading<T>(call: () => Promise<T>) {
    let finish = () => {};
    const held = new Promise<void>((resolve) => (finish = resolve));
    let downloading = false;
    remote.onBlobRead = () => {
      downloading = true;
      return held;
    };
    const answer = call();
    await vi.waitFor(() => expect(downloading).toBe(true));
    remote.receipt = await receiptSignedBy(owner);
    finish();
    return answer;
  }

  it.each([
    ...EVERY_READ.filter(
      ([name]) => name !== "list_granted_scopes" && name !== "get_scope_file",
    ),
    ["get_scope_file", { scope: OLD, includeContent: true }],
  ] as typeof EVERY_READ)(
    "does not let %s answer from the old file",
    async (name, args) => {
      if (name === "get_scope_file") await putPdf(OLD);
      const hosted = await boot({}, [OLD]);
      const answer = await switchWhileDownloading(() =>
        hosted.tool(name, args),
      );
      expect(answer.isError).toBe(true);
      expect(answer.text).not.toContain("old-secret");
      expect(answer.text).not.toContain("2026-01-21");
      expect(answer.text).not.toContain(PDF_BASE64);
    },
  );

  it("does not let an HTTP read answer from the old file", async () => {
    const hosted = await boot({}, [OLD]);
    const response = await switchWhileDownloading(() =>
      hosted.granteeRequest(read(OLD)),
    );
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain("old-secret");
  });

  it("refuses every one of several reads in flight", async () => {
    const hosted = await boot({}, [OLD]);
    const answers = await switchWhileDownloading(() =>
      Promise.all(
        Array.from({ length: 5 }, () =>
          hosted.tool("read_scope", { scope: OLD }),
        ),
      ),
    );
    for (const answer of answers) {
      expect(answer.isError).toBe(true);
      expect(answer.text).not.toContain("old-secret");
    }
  });

  it("refuses, to be tried again, when the Gateway cannot say", async () => {
    const hosted = await boot({}, [OLD]);
    remote.onBlobRead = () => void (remote.statusFailure = 503);
    const answer = await hosted.tool("read_scope", { scope: OLD });
    expect(answer.isError).toBe(true);
    expect(answer.body.message).toBe(UNREACHABLE);
    expect(answer.text).not.toContain("old-secret");
  });

  it("refuses an HTTP read, to be tried again, when the Gateway hangs", async () => {
    const hosted = await boot({}, [OLD]);
    remote.onBlobRead = () => void (remote.hang = true);
    const response = await hosted.granteeRequest(read(OLD));
    expect(response.status).toBe(503);
    expect(await errorCode(response)).toBe("ACCOUNT_MODE_UNKNOWN");
  });
});

describe("a local copy that is not the registry's current version", () => {
  const newest = (text: string, version: number, at: string) => {
    remote.versions.set(OLD, version);
    return putFile(OLD, text, false, at);
  };

  async function expectNothingOf(
    hosted: Awaited<ReturnType<typeof boot>>,
    secret: string,
  ) {
    for (const [name, args] of EVERY_READ) {
      const answer = await hosted.tool(name, args);
      expect(answer.text, name).not.toContain(secret);
      expect(answer.text, name).not.toContain("2026-01-21");
    }
    for (const path of [
      read(OLD),
      `${read(OLD)}/versions`,
      `${read(OLD)}?at=2026-01-21T10:00:00Z`,
    ]) {
      const text = await (await hosted.ownerRequest(path)).text();
      expect(text, path).not.toContain(secret);
      expect(text, path).not.toContain("2026-01-21");
    }
  }

  beforeEach(() => putFile(OLD, "old-secret"));

  it.each([
    ["an exact grant", [OLD]],
    ["a wildcard grant", ["chatgpt.*"]],
  ])(
    "is not served once the registry has no such scope, under %s",
    async (_name, scopes) => {
      const hosted = await boot({}, scopes);
      expect((await hosted.tool("read_scope", { scope: OLD })).text).toContain(
        "old-secret",
      );
      remote.files.delete(OLD);
      await expectNothingOf(hosted, "old-secret");
      expect((await hosted.ownerRequest(read(OLD))).status).toBe(404);
    },
  );

  it("is not served, nor is the older file, when the registry goes back a version", async () => {
    await newest("newer-secret", 2, "2026-01-23T10:00:00Z");
    const hosted = await boot({}, [OLD]);
    expect((await hosted.tool("read_scope", { scope: OLD })).text).toContain(
      "newer-secret",
    );
    await newest("old-secret", 1, "2026-01-21T10:00:00Z");
    await expectNothingOf(hosted, "newer-secret");
    await expectNothingOf(hosted, "old-secret");
    const failed = await hosted.tool("read_scope", { scope: OLD });
    expect(failed).toMatchObject({
      isError: true,
      body: { message: UNREACHABLE },
    });
    expect((await hosted.ownerRequest(read(OLD))).status).toBe(503);
  });

  it("is not served after a deletion nobody saw and a new file collected earlier", async () => {
    const hosted = await boot({}, [OLD]);
    await hosted.tool("read_scope", { scope: OLD });
    await newest("third-secret", 3, "2026-01-10T10:00:00Z");
    await expectNothingOf(hosted, "old-secret");
    expect((await hosted.tool("read_scope", { scope: OLD })).text).toContain(
      "third-secret",
    );
    expect(await (await hosted.ownerRequest(read(OLD))).text()).toContain(
      "third-secret",
    );
  });

  it("is replaced by a new version with the same collection time", async () => {
    const hosted = await boot({}, [OLD]);
    await hosted.tool("read_scope", { scope: OLD });
    await newest("second-secret", 2, "2026-01-21T10:00:00Z");
    const answer = await hosted.tool("read_scope", { scope: OLD });
    expect(answer.text).toContain("second-secret");
    expect(answer.text).not.toContain("old-secret");
  });
});

describe("the grant check of a hosted server", () => {
  beforeEach(async () => {
    await putFile(OLD, "old-secret");
    await putFile(UNDER_DRK, "spotify-secret");
  });
  const CALLS: typeof EVERY_READ = [
    ["search_personal_context", { query: "secret" }],
    ["list_granted_scopes", {}],
    ["list_granted_sources", {}],
  ];

  it("comes before any word about a scope, also when every load fails", async () => {
    remote.blobFailures.set(OLD, 503).set(UNDER_DRK, 503);
    remote.grantRevoked = true;
    const hosted = await boot();
    for (const [name, args] of CALLS) {
      const answer = await hosted.tool(name, args);
      expect(answer.text, name).not.toMatch(REVOKED_HERE);
    }
  });

  it.each([
    ["loads work", () => {}, true],
    [
      "every load fails",
      () => void remote.blobFailures.set(OLD, 503).set(UNDER_DRK, 503),
      true,
    ],
    ["sync is off", () => {}, false],
  ])(
    "is a retryable error, not an empty answer, when it cannot run and %s",
    async (_why, arrange, syncEnabled) => {
      arrange();
      const hosted = await boot({}, undefined, syncEnabled);
      remote.grantLookupDown = true;
      for (const [name, args] of [...CALLS, ...EVERY_READ]) {
        const answer = await hosted.tool(name, args);
        expect(answer.isError, name).toBe(true);
        expect(answer.body, name).toEqual(TEMPORARILY_UNAVAILABLE);
      }
      const raw = await hosted.rpc("resources/read", {
        uri: `vana://scope/${OLD}/raw`,
      });
      expect(raw.text).toContain(UNREACHABLE);
      expect(raw.text).not.toMatch(REVOKED_HERE);
    },
  );
});

describe("an answer whose grant changes while it is made", () => {
  beforeEach(async () => {
    await putFile(OLD, "old-secret");
    await putFile(UNDER_DRK, "spotify-secret");
  });
  afterEach(() => void vi.restoreAllMocks());

  type FileRead = "readScopeBlocks" | "readScopeBlockManifest";
  /** Run `change` once, when the file was read and the answer is not yet out. */
  function onceRead(method: FileRead, change: () => void): void {
    const original = fileStore[method] as (...args: any[]) => Promise<any>;
    let done = false;
    vi.spyOn(fileStore, method).mockImplementation(async (...args: any[]) => {
      const read = await original(...args);
      if (!done) change();
      done = true;
      return read;
    });
  }
  const revoke = () => void (remote.grantRevoked = true);

  it.each([
    ["read_scope", { scope: OLD }, "readScopeBlocks"],
    ["search_personal_context", { query: "secret" }, "readScopeBlocks"],
    ["list_scope_blocks", { scope: OLD }, "readScopeBlockManifest"],
  ] as const)("is not released by %s", async (name, args, method) => {
    const hosted = await boot({}, [OLD]);
    onceRead(method, revoke);
    const answer = await hosted.tool(name, args);
    expect(remote.grantRevoked).toBe(true);
    expect(answer.isError).toBe(true);
    expect(answer.body).toMatchObject({
      error: "access_not_confirmed",
      retryable: true,
    });
    expect(answer.text).not.toMatch(REVOKED_HERE);
  });

  it.each(["", "/versions", "/lineage"])(
    "does not name the scope when its load fails: GET /v1/data/:scope%s",
    async (suffix) => {
      const hosted = await boot({}, [OLD]);
      remote.blobFailures.set(OLD, 404);
      remote.onBlobRead = revoke;
      const answer = await hosted.granteeRequest(read(OLD) + suffix);
      expect(remote.grantRevoked).toBe(true);
      expect(answer.status).toBe(403);
      expect(await answer.text()).not.toMatch(REVOKED_HERE);
    },
  );

  it("is refused over HTTP, to be tried again, when the grant lookup fails or hangs", async () => {
    const hosted = await boot({}, [OLD]);
    remote.onBlobRead = () => void (remote.grantLookupDown = true);
    const failed = await hosted.granteeRequest(read(OLD));
    expect(failed.status).toBe(503);
    const refusal = await failed.text();
    expect(refusal).toContain('"retryable":true');
    expect(refusal).not.toMatch(REVOKED_HERE);
    remote.grantLookupDown = false;

    // The middleware and the route each look once before the file leaves.
    remote.grantHold = { from: 3, until: new Promise(() => {}) };
    const startedAt = performance.now();
    const hung = await hosted.granteeRequest(read(OLD));
    expect(performance.now() - startedAt).toBeLessThan(4_000);
    expect(hung.status).toBe(503);
    expect(await hung.text()).toContain('"retryable":true');
  });

  it("does not list over HTTP what the grant no longer names", async () => {
    const granted = [OLD, UNDER_DRK];
    const hosted = await boot({}, granted);
    remote.onBlobRead = () => void (granted.length = 1);
    const answer = await hosted.granteeRequest("/v1/data?grantId=grant-1");
    expect(granted).toEqual([OLD]);
    expect(answer.status).toBe(503);
    const text = await answer.text();
    expect(text).toContain('"retryable":true');
    expect(text).not.toContain(UNDER_DRK);
  });

  it("is made again for the grant as it is now, and reported once", async () => {
    const granted = [OLD, UNDER_DRK];
    const report = vi.fn(async (_: { scope: string }) => {});
    const hosted = await boot({ readFulfillmentReporter: { report } }, granted);
    onceRead("readScopeBlocks", () => void (granted.length = 1));
    const answer = await hosted.tool(
      "search_personal_context",
      { query: "secret" },
      [OLD, UNDER_DRK],
    );
    expect(answer.isError).toBe(false);
    expect(answer.body.searchedScopes).toEqual([OLD]);
    expect(answer.text).not.toContain("spotify-secret");
    expect(report.mock.calls.map(([{ scope }]) => scope)).toEqual([OLD]);
  });

  it("gives a limited search's places to the scopes granted now", async () => {
    await putFile(OLD, "old-secret");
    await putFile(UNDER_DRK, "spotify-secret");
    const granted = [OLD, UNDER_DRK];
    const hosted = await boot({}, granted);
    // Narrowed after the stored grant chose OLD, before the answer is made.
    remote.onBlobRead = () => {
      remote.onBlobRead = () => {};
      granted.splice(0, 1);
    };
    const answer = await hosted.tool(
      "search_personal_context",
      { query: "secret", maxScopes: 1 },
      [OLD, UNDER_DRK],
    );
    expect(granted).toEqual([UNDER_DRK]);
    expect(answer.isError).toBe(false);
    expect(answer.body.searchedScopes).toEqual([UNDER_DRK]);
    expect(answer.text).toContain("spotify-secret");
    expect(answer.text).not.toContain("old-secret");
  });
});

describe("an old file whose reader loses access while it is read", () => {
  afterEach(() => void vi.restoreAllMocks());
  type Hosted = Awaited<ReturnType<typeof boot>>;
  const CHANGES: Array<
    [string, (granted: string[], hosted: Hosted) => Promise<void> | void]
  > = [
    ["the grant is revoked", () => void (remote.grantRevoked = true)],
    [
      "the grant is narrowed",
      (granted) => void granted.splice(0, granted.length, UNDER_DRK),
    ],
    ["the grant cannot be checked", () => void (remote.grantLookupDown = true)],
    [
      "another request learns of a switch",
      async (_granted, hosted) => {
        remote.receipt = await receiptSignedBy(owner);
        const other = await hosted.ownerRequest(read(OLD));
        expect(await errorCode(other)).toBe("STREAM_READ_UNAVAILABLE");
      },
    ],
  ];
  const file = { scope: OLD, includeContent: true };
  const uri = `vana://scope/${OLD}/raw`;
  const READS: Array<
    [string, "text" | "pdf", (hosted: Hosted) => Promise<string>]
  > = [
    [
      "read_scope",
      "text",
      async (hosted) => (await hosted.tool("read_scope", { scope: OLD })).text,
    ],
    [
      "list_scope_blocks",
      "text",
      async (hosted) =>
        (await hosted.tool("list_scope_blocks", { scope: OLD })).text,
    ],
    [
      "get_scope_file",
      "pdf",
      async (hosted) => (await hosted.tool("get_scope_file", file)).text,
    ],
    [
      "a raw resource",
      "pdf",
      async (hosted) => (await hosted.rpc("resources/read", { uri })).text,
    ],
    [
      "GET /v1/data/:scope",
      "text",
      async (hosted) => (await hosted.granteeRequest(read(OLD))).text(),
    ],
  ];
  const CONTENTS = new RegExp(`old-secret|2026-01-21|blockId|${PDF_BASE64}`);

  it.each(
    READS.flatMap(([name, kind, run]) =>
      CHANGES.map(([what, change]) => [name, what, kind, run, change] as const),
    ),
  )("is not returned by %s when %s", async (_n, _w, kind, run, change) => {
    await (kind === "pdf" ? putPdf(OLD) : putFile(OLD, "old-secret"));
    const granted = [OLD, UNDER_DRK];
    const hosted = await boot({}, granted);

    let reads = 0;
    let changeAt = Infinity;
    for (const method of [
      "readScopeBlocks",
      "readScopeBlockManifest",
      "readDataFile",
    ] as const) {
      const original = fileStore[method] as (...args: any[]) => Promise<any>;
      vi.spyOn(fileStore, method).mockImplementation(async (...args: any[]) => {
        const contents = await original(...args);
        reads += 1;
        if (reads === changeAt) await change(granted, hosted);
        return contents;
      });
    }
    await hosted.load(OLD);
    reads = 0;
    expect(await run(hosted)).toMatch(CONTENTS);
    // The last read of the answer: every check before it has passed by then.
    changeAt = reads;
    expect(changeAt).toBeGreaterThan(0);
    reads = 0;
    const answer = await run(hosted);
    expect(reads).toBeGreaterThanOrEqual(changeAt);
    expect(answer).toMatch(/error/i);
    expect(answer).not.toMatch(CONTENTS);
  });
});

describe("a read whose own grant check gets no answer", () => {
  type Hosted = Awaited<ReturnType<typeof boot>>;
  const search = (args: Record<string, unknown>) => (hosted: Hosted) =>
    hosted.tool("search_personal_context", { query: "secret", ...args });
  const TOOLS: Array<[string, (hosted: Hosted) => ReturnType<Hosted["tool"]>]> =
    [
      ["read_scope", (hosted) => hosted.tool("read_scope", { scope: OLD })],
      [
        "list_scope_blocks",
        (hosted) => hosted.tool("list_scope_blocks", { scope: OLD }),
      ],
      [
        "get_scope_file",
        (hosted) => hosted.tool("get_scope_file", { scope: OLD }),
      ],
      ["a search of everything", search({})],
      ["a search of one scope", search({ scopes: [OLD] })],
      [
        "a search of a pattern",
        (hosted) =>
          hosted.tool(
            "search_personal_context",
            { query: "secret", scopes: ["chatgpt.*"] },
            ["chatgpt.*"],
          ),
      ],
    ];
  const outcomes = ["down", "hang"] as const;

  beforeEach(async () => {
    await putFile(OLD, "old-secret");
    await putFile(UNDER_DRK, "spotify-secret");
  });

  it.each(
    TOOLS.flatMap(([name, run]) =>
      outcomes.map((outcome) => [name, outcome, run] as const),
    ),
  )(
    "is a retryable error, not an empty answer: %s, %s",
    async (_name, outcome, run) => {
      const hosted = await boot({}, [OLD, UNDER_DRK, "chatgpt.*"]);
      remote.readCheck = () => outcome;
      const answer = await run(hosted);
      expect(remote.readChecks).toBeGreaterThan(0);
      expect(answer.isError).toBe(true);
      expect(answer.body.retryable).toBe(true);
    },
    20_000,
  );

  it("is an error to try again for a raw resource", async () => {
    await putPdf(OLD);
    const hosted = await boot();
    remote.readCheck = () => "down";
    const { text } = await hosted.rpc("resources/read", {
      uri: `vana://scope/${OLD}/raw`,
    });
    expect(text).toMatch(/"error".*[Tt]ry again/);
  });

  it.each(outcomes)(
    "leaves the rest of a search, which says what is missing: %s",
    async (outcome) => {
      const hosted = await boot();
      remote.readCheck = (nth) => (nth === 2 ? outcome : "ok");
      const { isError, body } = await search({})(hosted);
      expect(isError).toBe(false);
      expect(body.searchedScopes).toEqual([OLD]);
      expect(body.results).toHaveLength(1);
      expect(body.notice).toContain("Spotify");
      expect(body.errors).toMatchObject([
        { scope: UNDER_DRK, error: "scope_unavailable" },
      ]);
    },
    20_000,
  );

  it("leaves the pages that were searched, and says that the scope is cut", async () => {
    await putFile(OLD, "", false, undefined, {
      messages: Array.from({ length: 40 }, (_, i) => ({
        text: `${i} `.repeat(200),
      })),
    });
    const hosted = await boot({}, [OLD]);
    remote.readCheck = (nth) => (nth === 2 ? "down" : "ok");
    const { isError, body } = await search({ maxBytes: 4_000 })(hosted);
    expect(remote.readChecks).toBeGreaterThan(1);
    expect(isError).toBe(false);
    expect(body.searchedScopes).toEqual([OLD]);
    expect(body.truncatedScopes).toEqual([OLD]);
    expect(body.notice).toBe(
      "Only a part of ChatGPT could be searched. Try again shortly.",
    );
  });

  const PATHS = [read(OLD), "/v1/data?grantId=grant-1", "/v1/data"];
  it.each(
    PATHS.flatMap((path) =>
      outcomes.flatMap((outcome) =>
        [1, 2].map((nth) => [path, nth, outcome] as const),
      ),
    ),
  )(
    "is a retryable 503 in bounded time: GET %s, check %i, %s",
    async (path, failing, outcome) => {
      const hosted = await boot();
      remote.readCheck = (nth) => (nth === failing ? outcome : "ok");
      const startedAt = performance.now();
      const answer = await hosted.granteeRequest(path);
      expect(performance.now() - startedAt).toBeLessThan(4_000);
      expect(answer.status).toBe(503);
      expect(await answer.json()).toMatchObject({
        error: {
          errorCode: "ACCESS_NOT_CONFIRMED",
          details: { retryable: true },
        },
      });
    },
    20_000,
  );
});

it("holds a pin on a pattern against every scope under it", async () => {
  const other = "chatgpt.memories";
  await putFile(OLD, "old-secret");
  await putFile(other, "other-secret");
  remote.versions.set(OLD, 5).set(other, 2);
  const hosted = await boot();
  const readiness = async (minimumVersion: number) =>
    (
      await (
        await hosted.context.app.request("/enclave/v1/fleet/readiness", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${TOKEN}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            hydrate: true,
            scopes: [{ scope: "chatgpt.*", minimumVersion }],
          }),
        })
      ).json()
    )[0];
  expect(await readiness(2)).toMatchObject({ state: "ready", dataVersion: 2 });
  expect((await readiness(5)).state).not.toBe("ready");
});

it("answers other reads while one blob download never ends", async () => {
  await putFile(OLD, "old-secret");
  await putFile(UNDER_DRK, "spotify-secret");
  remote.stalledBlobs.add(OLD);
  const hosted = await boot();
  const stalled = hosted.tool("read_scope", { scope: OLD });
  await vi.waitFor(() => expect(remote.blobReads).toContain(OLD));
  const started = performance.now();
  const other = await hosted.tool("read_scope", { scope: UNDER_DRK });
  expect(other.text).toContain("spotify-secret");
  const viaGet = await hosted.ownerRequest(read(UNDER_DRK));
  expect(viaGet.status).toBe(200);
  expect(performance.now() - started).toBeLessThan(3_000);
  await hosted.context.syncManager!.stop();
  expect(await stalled).toMatchObject({
    isError: true,
    body: { message: UNREACHABLE },
  });
});

describe("work that nobody waits for any more", () => {
  beforeEach(() => putFile(OLD, "old-secret"));

  it("ends with the call that asked for it, down to the registration lookup", async () => {
    const hosted = await boot({ gatewayClient: undefined }, [OLD]);
    await vi.waitFor(() =>
      expect(hosted.context.syncManager!.getStatus().lastSync).not.toBeNull(),
    );
    remote.hang = true;
    remote.registrationSignals = [];
    const caller = new AbortController();
    const call = hosted.rpc(
      "tools/call",
      { name: "read_scope", arguments: { scope: OLD } },
      [OLD],
      caller.signal,
    );
    await vi.waitFor(() => expect(remote.registrationSignals).toHaveLength(1));
    // A request that nobody holds is collected, and its signal goes silent.
    setFlagsFromString("--expose_gc");
    const collect = runInNewContext("gc") as () => void;
    for (let i = 0; i < 5; i += 1) {
      collect();
      await delay(10);
    }
    caller.abort();
    await vi.waitFor(() =>
      expect(remote.registrationSignals[0]?.aborted).toBe(true),
    );
    await call.catch(() => undefined);
    expect(remote.blobReads).toEqual([]);
  });

  it("is not held against the next call", async () => {
    remote.stalledBlobs.add(OLD);
    const hosted = await boot({}, [OLD]);
    const caller = new AbortController();
    const call = hosted.rpc(
      "tools/call",
      { name: "read_scope", arguments: { scope: OLD } },
      [OLD],
      caller.signal,
    );
    await vi.waitFor(() => expect(remote.blobReads).toEqual([OLD]));
    caller.abort();
    remote.stalledBlobs.clear();
    const next = await hosted.tool("read_scope", { scope: OLD });
    expect(next.text).toContain("old-secret");
    await call.catch(() => undefined);
  });
});

describe("a hosted server publishes nothing", () => {
  beforeEach(() => putFile(OLD, "old-secret"));

  const published = (what: string) => async () => {
    remote.writes.push(what);
    throw new Error(`${what} is not expected`);
  };
  async function bootWithWriters() {
    const signer = {
      signAddData: published("signAddData"),
      signGrantRegistration: published("signGrantRegistration"),
    };
    return boot(
      {
        additionsInventorySigner: {
          address: server.address,
          signRequest: async () => "Web3Signed inventory",
        } as unknown as CreateServerOptions["additionsInventorySigner"],
        additionsWriter: {
          storageAdapter: {
            urlForKey: (key: string) =>
              `${STORAGE}/v1/chains/${chainId}/blobs/${ownerPath}/${key}`,
            download: async (url: string) =>
              new Uint8Array(await (await fetch(url)).arrayBuffer()),
            exists: async () => false,
            upload: published("upload"),
            delete: published("delete"),
          },
          signer,
          gateway: { registerDataPoint: published("registerDataPoint") },
        } as unknown as CreateServerOptions["additionsWriter"],
      },
      [OLD],
    );
  }

  it("when the owner reads what was added", async () => {
    const hosted = await bootWithWriters();
    const response = await hosted.ownerRequest("/v1/data/additions");
    expect(response.status).toBe(200);
    const summary = await response.json();
    expect(remote.writes).toEqual([]);
    expect(summary).toMatchObject({ coverage: "complete" });
  });

  it("whichever route is asked", async () => {
    const hosted = await bootWithWriters();
    // The data routes are one handler, so the app does not list their paths.
    const asked = new Set<string>();
    for (const path of ["", "/additions", `/${OLD}`, `/${OLD}/versions`])
      for (const verb of ["GET", "POST", "PUT", "DELETE"])
        asked.add(`${verb} /v1/data${path}`);
    for (const { method, path } of hosted.context.app.routes)
      for (const verb of method === "ALL" ? ["GET", "POST"] : [method])
        asked.add(`${verb} ${path.replace(/:\w+(\{[^}]*\})?\??/g, OLD)}`);
    expect(asked.size).toBeGreaterThan(50);
    for (const one of asked) {
      const [verb, path] = one.split(" ") as [string, string];
      const url = path.replaceAll("*", "x");
      const isRead = verb === "GET" || verb === "HEAD";
      const response = await Promise.race([
        url.startsWith("/enclave/")
          ? hosted.context.app.request(url, {
              method: verb,
              headers: { Authorization: `Bearer ${TOKEN}` },
              body: isRead ? undefined : "{}",
            })
          : hosted.ownerRequest(url, verb, isRead ? undefined : "{}"),
        new Promise<null>((resolve) => setTimeout(resolve, 5_000, null)),
      ]);
      await response?.body?.cancel();
      if (!isRead && url.startsWith("/v1/") && !url.startsWith("/v1/account-"))
        expect(response?.status, one).toBe(409);
    }
    expect(remote.writes).toEqual([]);
  }, 60_000);
});
