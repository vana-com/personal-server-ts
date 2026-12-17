import { createServer, type Server } from "node:http";
import { once } from "node:events";
import { afterEach, beforeEach, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import {
  MASTER_KEY_MESSAGE,
  parseWeb3SignedHeader,
  verifyWeb3Signed,
} from "@opendatalabs/vana-sdk/node";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { createCutoverReader } from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { createFakeDstackClient } from "../dstack/fake.js";
import { deriveEnclaveIdentity } from "../identity/wallet.js";
import { userPsId } from "../identity/paths.js";
import { createAgentServer, type AgentJobsControl } from "./http.js";
import type { SandboxLookup } from "../sandbox/registry.js";
import { createEnclaveAdditionsPorts } from "../../../server/src/enclave-main.js";

const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const ownerAddress = owner.address.toLowerCase();
const chainId = 14800;
const dataRegistry = "0x1111111111111111111111111111111111111111" as const;
const uri = `/v1/data/stream-cutover/status?ownerAddress=${ownerAddress}`;
const client = createFakeDstackClient({
  appId: "0000000000000000000000000000000000000003",
});
let servers: Server[];
let agent: string;
let gateway: string;
let lookup: SandboxLookup;
let lookups: number;
let onLookup: ((count: number) => void) | undefined;
let signers: string[];

async function listen(server: Server) {
  servers.push(server);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("No listener");
  return `http://127.0.0.1:${address.port}`;
}
const call = (body: unknown, token = "sandbox") =>
  fetch(`${agent}/agent/v1/cutover/reads/sign`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  });
const active = (): SandboxLookup => ({
  kind: "active",
  key: "placement",
  generation: 3,
  identity: { userPsId: userPsId(chainId, owner.address), epoch: 2 },
});
const identity = () =>
  deriveEnclaveIdentity(client, userPsId(chainId, owner.address), 2);

beforeEach(async () => {
  servers = [];
  signers = [];
  lookups = 0;
  onLookup = undefined;
  lookup = active();
  // A Gateway that answers only a claim signed for this exact request.
  gateway = await listen(
    createServer(async (req, res) => {
      try {
        const proof = await verifyWeb3Signed({
          headerValue: req.headers.authorization,
          expectedOrigin: gateway,
          expectedMethod: req.method ?? "",
          expectedPath: req.url ?? "",
          bodyBytes: new Uint8Array(),
        });
        signers.push(proof.signer);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            data: {
              chainId: String(chainId),
              registryAddress: dataRegistry,
              ownerAddress,
              receipt: null,
              streamRows: false,
            },
          }),
        );
      } catch (error) {
        res.writeHead(401);
        res.end(String(error));
      }
    }),
  );
  const jobs: AgentJobsControl = {
    nodeId: "local",
    chainId,
    storageApiUrl: "https://storage.test",
    additions: { gatewayUrl: gateway, dataRegistry },
    activeCount: () => 1,
    draining: () => false,
    drain: async () => {},
    sandboxDebug: false,
    listSandboxes: async () => [],
    sandboxLogs: async () => undefined,
    lookupSandboxJob: () => ({ kind: "unauthorized" }),
    lookupSandbox: (token) => {
      onLookup?.(++lookups);
      return token === "sandbox" ? lookup : { kind: "unauthorized" };
    },
    postAccessRecords: async () => {},
    prewarm: () => {},
  };
  agent = await listen(
    createAgentServer({ client, secret: "host-secret", jobs }),
  );
});
afterEach(async () => {
  await Promise.all(
    servers.map(
      (server) =>
        new Promise<void>((resolve, reject) => {
          server.close((error) => (error ? reject(error) : resolve()));
          server.closeAllConnections();
        }),
    ),
  );
});

async function sandboxReader() {
  const config = ServerConfigSchema.parse({});
  config.gateway.chainId = chainId;
  config.gateway.url = gateway;
  const { address, publicKey } = await identity();
  const ports = await createEnclaveAdditionsPorts(config, {
    ownerSignature: await owner.signMessage({ message: MASTER_KEY_MESSAGE }),
    accessToken: "sandbox",
    serverAddress: address,
    serverPublicKey: publicKey,
    agentUrl: agent,
  });
  return {
    authorize: ports.cutoverReadAuthorizer!,
    read: createCutoverReader({
      gatewayUrl: gateway,
      ownerAddress: owner.address,
      chainId,
      registryAddress: dataRegistry,
      authorize: ports.cutoverReadAuthorizer!,
    }),
  };
}

it("lets the sandbox read its owner's switch status with the enclave key", async () => {
  const { read } = await sandboxReader();
  await expect(read()).resolves.toBe("unswitched");
  expect(signers).toEqual([(await identity()).address]);
});

it("signs a one-minute claim with a fresh nonce for that one request", async () => {
  const first = await (await call({ owner: owner.address, chainId })).json();
  const second = await (await call({ owner: owner.address, chainId })).json();
  expect(first.authorization).not.toBe(second.authorization);
  const { payload } = parseWeb3SignedHeader(first.authorization);
  expect(payload).toMatchObject({ aud: gateway, method: "GET", uri });
  expect(payload.exp - payload.iat).toBe(60);
  expect(payload.grantId).toBeUndefined();
});

it.each([
  ["another owner", { owner: "0x2222222222222222222222222222222222222222" }],
  ["another chain", { chainId: 1480 }],
  ["a chain as a string", { chainId: "14800" }],
  ["no owner", { owner: undefined }],
  ["a method", { method: "POST" }],
  ["a path", { uri: "/v1/data/stream-cutover" }],
  ["an audience", { aud: "https://evil.test" }],
  ["a grant", { grantId: "0x1234" }],
])("refuses %s", async (_name, extra) => {
  const response = await call({ owner: owner.address, chainId, ...extra });
  expect(response.status).toBe(403);
  expect(await response.json()).toMatchObject({ code: "SIGNING_REFUSED" });
});

it("refuses a bad token, an array, and a placement that is stale or changes while signing", async () => {
  const body = { owner: owner.address, chainId };
  expect((await call(body, "wrong")).status).toBe(403);
  expect((await call([])).status).toBe(403);
  lookup = { kind: "stale" };
  expect((await call(body)).status).toBe(403);
  lookup = active();
  lookups = 0;
  onLookup = (count) => {
    if (count === 2 && lookup.kind === "active")
      lookup = { ...lookup, generation: 4 };
  };
  expect((await call(body)).status).toBe(403);
});

it("asks the agent for nothing but the owner's own read", async () => {
  const { authorize } = await sandboxReader();
  await expect(
    authorize({
      aud: gateway,
      uri: "/v1/data/stream-cutover",
      signal: AbortSignal.timeout(1_000),
    }),
  ).rejects.toThrow();
  expect(lookups).toBe(0);
});

it("keeps its refusal messages", async () => {
  const message = async (body: unknown) =>
    (await (await call(body)).json()).error;
  for (const body of [[], null, "text"])
    expect(await message(body)).toBe("Switch status reads unavailable");
  expect(await message({})).toBe("Read refused");
  lookups = 0;
  onLookup = (count) => {
    if (count === 2) lookup = { kind: "stale" };
  };
  expect(await message({ owner: owner.address, chainId })).toBe(
    "Placement changed",
  );
});
