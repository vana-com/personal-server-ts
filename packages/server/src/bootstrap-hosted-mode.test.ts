/**
 * An always-on (enclave-profile) server learns the account mode from the
 * Gateway's switch receipt. Booted whole, over a fake Gateway and storage:
 * real receipts, real request proofs, real encryption, public routes.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { hexToBytes, type Hex } from "viem";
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
import { generateMcpGrantee } from "@opendatalabs/personal-server-ts-core/mcp";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import {
  STREAM_CUTOVER_POLICY_HASH,
  createMemoryModeRecordStore,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { computeDataPointId } from "@opendatalabs/personal-server-ts-core/sync";
import { wrapCapsule } from "@opendatalabs/vana-sdk/node";
import {
  createServer,
  type CreateServerOptions,
  type ServerContext,
} from "./bootstrap.js";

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
const config = () =>
  ServerConfigSchema.parse({
    tunnel: { enabled: false },
    sync: { enabled: true },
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
};

async function putFile(scope: string, text: string, drkActive = false) {
  const keyring = createOwnerKeyring({
    legacySignature: SIGNATURE,
    drk: hexToBytes(DRK),
  });
  const key = openpgpWriteKey(keyring, scope, drkActive);
  const bytes = await encryptWithPassword(
    new TextEncoder().encode(
      JSON.stringify({
        version: "1.0",
        scope,
        collectedAt: "2026-01-21T10:00:00Z",
        data: { text },
      }),
    ),
    key.password,
  );
  remote.files.set(scope, key.store(bytes));
}

const remoteFetch = (async (
  input: string | URL | Request,
  init?: RequestInit,
) => {
  const url = new URL(String(input instanceof Request ? input.url : input));
  if (url.origin === STORAGE) {
    const [scope] = url.pathname
      .split(`/blobs/${ownerPath}/`)[1]!
      .split("/")
      .map(decodeURIComponent);
    remote.blobReads.push(scope!);
    const bytes = remote.files.get(scope!);
    return bytes
      ? new Response(new Uint8Array(bytes))
      : new Response(null, { status: 404 });
  }
  if (url.pathname === "/v1/data/stream-cutover/status") {
    remote.statusReads += 1;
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
  // No owner listing: only reads that name a scope can load one.
  for (const scope of remote.files.keys())
    if (url.pathname === `/v1/data/${computeDataPointId(owner.address, scope)}`)
      return Response.json({
        data: {
          id: computeDataPointId(owner.address, scope),
          ownerAddress: owner.address,
          scope,
          dataHash: `0x${"11".repeat(32)}`,
          metadataHash: `0x${"22".repeat(32)}`,
          expectedVersion: "1",
          addedAt: "2026-01-21T10:00:00.000Z",
          deletedAt: null,
        },
      });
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
    getBuilder: async () => ({
      id: grantee.key.address,
      ownerAddress: owner.address,
      granteeAddress: grantee.key.address,
      publicKey: grantee.key.publicKey,
      appUrl: "https://assistant.test",
      addedAt: "2026-01-21T10:00:00.000Z",
    }),
    getGrant: async () => ({
      id: "grant-1",
      grantorAddress: owner.address,
      granteeId: grantee.key.address,
      scopes,
      status: "confirmed",
      addedAt: "2026-01-21T10:00:00.000Z",
      expiresAt: null,
      expired: false,
      revokedAt: null,
      paymentStatus: "paid",
      grantVersion: "1",
    }),
    getServer: async () => {
      if (remote.registrationDown) throw new Error("gateway down");
      return remote.registered
        ? { id: "server", ownerAddress: owner.address, revokedAt: null }
        : null;
    },
    getDataPoint: async () => null,
    listDataPointsByOwner: async () => {
      throw new Error("no listing");
    },
    listGrantsByUser: async () => [],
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
  };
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
) {
  const root = await mkdtemp(join(tmpdir(), "hosted-mode-"));
  directories.push(root);
  const context = await createServer(config(), {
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
  const post = (path: string, body: unknown) =>
    context.app.request(path, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });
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
    ownerRequest: async (path: string, method = "GET", body?: string) =>
      context.app.request(path, {
        method,
        body,
        headers: {
          Authorization: await buildWeb3SignedHeader({
            signMessage: (message) => owner.signMessage({ message }),
            aud: context.config.server.origin,
            method,
            uri: path,
            body: body ? new TextEncoder().encode(body) : undefined,
          }),
        },
      }),
    tool: async (
      name: string,
      args: Record<string, unknown>,
      granted = scopes,
    ) => {
      const response = await post("/enclave/v1/mcp", {
        owner: owner.address,
        connection: connection(granted),
        request: {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        },
      });
      return { status: response.status, text: await response.text() };
    },
  };
}
const read = (scope: string) => `/v1/data/${scope}`;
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
    expect(remote.statusReads).toBe(before + 1);
    for (const status of [500, 403, 404]) {
      remote.statusFailure = status;
      const refused = await hosted.ownerRequest(read(OLD));
      expect(refused.status).toBe(503);
      expect(await errorCode(refused)).toBe("ACCOUNT_MODE_UNKNOWN");
      const tool = await hosted.tool("read_scope", { scope: OLD });
      expect(tool.text).toContain('"isError":true');
      expect(tool.text).toContain("Try again");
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
    expect(tool.text).toContain('"isError":true');
    expect(tool.text).not.toContain("old-secret");
    await expect(hosted.load(OLD)).resolves.not.toMatchObject([
      { ready: true },
    ]);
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
    expect(answer.status).toBe(503);
    expect(answer.text).toContain("DATA_LOAD_UNAVAILABLE");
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
