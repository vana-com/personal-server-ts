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
import { AdditionsBudget } from "@opendatalabs/personal-server-ts-core/additions";
import { createFakeDstackClient } from "../dstack/fake.js";
import { deriveEnclaveIdentity } from "../identity/wallet.js";
import { userPsId } from "../identity/paths.js";
import { createAgentServer, type AgentJobsControl } from "./http.js";
import type { SandboxLookup } from "../sandbox/registry.js";
import { createEnclaveAdditionsPorts } from "../../../server/src/enclave-main.js";

const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const ownerPath = owner.address.toLowerCase();
const chainId = 14800;
const client = createFakeDstackClient({
  appId: "0000000000000000000000000000000000000003",
});
const blob = new Uint8Array([4, 5, 6]);
let servers: Server[];
let agent: string;
let storage: string;
let lookup: SandboxLookup;
let lookups: number;
let onLookup: ((count: number) => void) | undefined;
let reads: {
  method: string;
  path: string;
  signer?: string;
  lifetime?: number;
}[];
let enforce: boolean;
let enclaveAddress: string;

async function listen(server: Server) {
  servers.push(server);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("No listener");
  return `http://127.0.0.1:${address.port}`;
}
async function call(body: Record<string, unknown>, token = "sandbox") {
  return fetch(`${agent}/agent/v1/storage/reads/sign`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      owner: owner.address,
      chainId,
      method: "GET",
      uri: `/v1/chains/${chainId}/blobs/${ownerPath}/scope.name/1`,
      ...body,
    }),
  });
}
const active = (): SandboxLookup => ({
  kind: "active",
  key: "placement",
  generation: 3,
  identity: { userPsId: userPsId(chainId, owner.address), epoch: 2 },
});

beforeEach(async () => {
  servers = [];
  reads = [];
  enforce = true;
  lookups = 0;
  onLookup = undefined;
  lookup = active();
  enclaveAddress = (
    await deriveEnclaveIdentity(client, userPsId(chainId, owner.address), 2)
  ).address;
  // Storage with read auth: every read is recorded with the claim's signer
  // and lifetime when it verified for this origin, method and path; with
  // `enforce` an unverified read gets 401.
  storage = await listen(
    createServer(async (req, res) => {
      const read: (typeof reads)[number] = {
        method: req.method ?? "",
        path: req.url ?? "",
      };
      reads.push(read);
      try {
        const proof = await verifyWeb3Signed({
          headerValue: req.headers.authorization,
          expectedOrigin: storage,
          expectedMethod: req.method ?? "",
          expectedPath: req.url ?? "",
          bodyBytes: new Uint8Array(),
        });
        read.signer = proof.signer;
        read.lifetime = proof.payload.exp - proof.payload.iat;
      } catch (error) {
        if (enforce) {
          res.writeHead(401);
          res.end(String(error));
          return;
        }
      }
      res.writeHead(200, { "Content-Length": String(blob.byteLength) });
      res.end(req.method === "HEAD" ? undefined : blob);
    }),
  );
  const jobs: AgentJobsControl = {
    nodeId: "local",
    chainId,
    storageApiUrl: storage,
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

async function sandboxPorts() {
  const identity = await deriveEnclaveIdentity(
    client,
    userPsId(chainId, owner.address),
    2,
  );
  const config = ServerConfigSchema.parse({});
  config.gateway.chainId = chainId;
  config.storage.config.vana = { apiUrl: storage };
  return createEnclaveAdditionsPorts(config, {
    ownerSignature: await owner.signMessage({ message: MASTER_KEY_MESSAGE }),
    accessToken: "sandbox",
    serverAddress: identity.address,
    serverPublicKey: identity.publicKey,
    agentUrl: agent,
  });
}

it("reads the owner's blobs with GET, bounded GET and HEAD claims the agent signs", async () => {
  const ports = await sandboxPorts();
  const adapter = ports.additionsWriter!.storageAdapter;
  const url = adapter.urlForKey("vana.system.additions/7");

  expect(await adapter.download(url)).toEqual(blob);
  expect(
    await adapter.downloadBounded!(url, new AdditionsBudget(1024)),
  ).toEqual(blob);
  expect(await adapter.exists(url)).toBe(true);

  const path = `/v1/chains/${chainId}/blobs/${ownerPath}/vana.system.additions/7`;
  const claim = { signer: enclaveAddress, lifetime: 60 };
  expect(reads).toEqual([
    { method: "GET", path, ...claim },
    { method: "GET", path, ...claim },
    { method: "HEAD", path, ...claim },
  ]);
  // The sync manager's adapter gets the same authorizer through createServer.
  const authorization = await ports.storageReadAuthorizer!({
    method: "HEAD",
    url,
  });
  expect(parseWeb3SignedHeader(authorization).payload).toMatchObject({
    aud: storage,
    method: "HEAD",
    uri: path,
  });
});

it("signs a short-lived claim with a fresh nonce for the configured storage origin", async () => {
  const first = await call({});
  const second = await call({});
  expect(first.status).toBe(200);
  const firstClaim: string = (await first.json()).authorization;
  const secondClaim: string = (await second.json()).authorization;
  expect(firstClaim).not.toBe(secondClaim);
  const a = parseWeb3SignedHeader(firstClaim).payload;
  expect(a).toMatchObject({
    aud: storage,
    method: "GET",
    uri: `/v1/chains/${chainId}/blobs/${ownerPath}/scope.name/1`,
  });
  expect(a.exp - a.iat).toBe(60);
  expect(a.grantId).toBeUndefined();
  expect(
    (await call({ uri: `/v1/chains/${chainId}/blobs/${ownerPath}/a%25b/x` }))
      .status,
  ).toBe(200);
});

it("signs a key of two or more segments, as storage serves a scope holding a slash", async () => {
  for (const key of ["s/1", "a/b/1", `${"s/".repeat(15)}1`])
    expect(
      (await call({ uri: `/v1/chains/${chainId}/blobs/${ownerPath}/${key}` }))
        .status,
      key,
    ).toBe(200);
});

it.each([
  ["another owner", { owner: "0x2222222222222222222222222222222222222222" }],
  ["another chain", { chainId: 1480 }],
  ["a chain as a string", { chainId: "14800" }],
  ["PUT", { method: "PUT" }],
  ["DELETE", { method: "DELETE" }],
  ["POST", { method: "POST" }],
  ["a lowercase method", { method: "get" }],
  ["a caller-chosen audience", { aud: "https://evil.test" }],
  ["a grant", { grantId: "0x1234" }],
  ["a body hash", { bodyHash: `sha256:${"aa".repeat(32)}` }],
  [
    "another owner's blob",
    {
      uri: `/v1/chains/${chainId}/blobs/0x2222222222222222222222222222222222222222/s/1`,
    },
  ],
  [
    "a checksummed owner segment",
    { uri: `/v1/chains/${chainId}/blobs/${owner.address}/s/1` },
  ],
  ["another chain's blob", { uri: `/v1/chains/1480/blobs/${ownerPath}/s/1` }],
  ["a legacy blob path", { uri: `/v1/blobs/${ownerPath}/s/1` }],
  [
    "a job result",
    {
      uri: `/v1/job-results/${chainId}/${ownerPath}/00000000-0000-4000-8000-000000000000`,
    },
  ],
  ["the owner's usage", { uri: `/v1/usage/${ownerPath}` }],
  ["a scope listing", { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/s` }],
  [
    "a scope listing with a slash",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/s/` },
  ],
  [
    "more than sixteen segments",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/${"s/".repeat(16)}1` },
  ],
  [
    "a URI over the length cap",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/${"s".repeat(2048)}/1` },
  ],
  [
    "a literal non-ASCII segment",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/caf\u00e9/1` },
  ],
  [
    "a dot-dot segment",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/../1` },
  ],
  ["a dot segment", { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/s/.` }],
  [
    "an encoded dot-dot",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/%2e%2e/1` },
  ],
  [
    "an encoded slash",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/a%2Fb/1` },
  ],
  [
    "an encoded backslash",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/a%5Cb/1` },
  ],
  [
    "a lowercase encoded slash",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/a%2fb/1` },
  ],
  [
    "a needless escape",
    { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/%41/1` },
  ],
  ["a bad escape", { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/%zz/1` }],
  ["a query", { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/s/1?list=1` }],
  ["a fragment", { uri: `/v1/chains/${chainId}/blobs/${ownerPath}/s/1#x` }],
  [
    "an absolute URL",
    { uri: `https://evil.test/v1/chains/${chainId}/blobs/${ownerPath}/s/1` },
  ],
  ["a doubled slash", { uri: `/v1/chains/${chainId}/blobs/${ownerPath}//s/1` }],
  ["no uri", { uri: undefined }],
])("refuses %s", async (_name, extra) => {
  const response = await call(extra);
  expect(response.status).toBe(403);
  expect(await response.json()).toMatchObject({ code: "SIGNING_REFUSED" });
});

it("refuses an unknown token, a stale placement and a placement that changes while signing", async () => {
  expect((await call({}, "wrong")).status).toBe(403);
  lookup = { kind: "stale" };
  expect((await call({})).status).toBe(403);
  lookup = active();
  onLookup = (count) => {
    if (count === 2 && lookup.kind === "active")
      lookup = { ...lookup, generation: 4 };
  };
  expect((await call({})).status).toBe(403);
  lookup = active();
  lookups = 0;
  onLookup = (count) => {
    if (count === 2 && lookup.kind === "active")
      lookup = { ...lookup, identity: { ...lookup.identity, epoch: 3 } };
  };
  expect((await call({})).status).toBe(403);
});

it("refuses an array body and a node without jobs, and caps the body size", async () => {
  const post = (body: string, target = agent) =>
    fetch(`${target}/agent/v1/storage/reads/sign`, {
      method: "POST",
      headers: { Authorization: "Bearer sandbox" },
      body,
    });
  const array = await post("[]");
  expect(array.status).toBe(403);
  const oversized = await post(JSON.stringify({ uri: "x".repeat(65 * 1024) }));
  expect(oversized.status).toBe(413);
  const withoutJobs = await listen(
    createAgentServer({ client, secret: "host-secret" }),
  );
  expect((await post("{}", withoutJobs)).status).toBe(403);
});

it("requires the sandbox token and a JSON object body", async () => {
  const unauthenticated = await fetch(`${agent}/agent/v1/storage/reads/sign`, {
    method: "POST",
    body: "{}",
  });
  expect(unauthenticated.status).toBe(401);
  const malformed = await fetch(`${agent}/agent/v1/storage/reads/sign`, {
    method: "POST",
    headers: { Authorization: "Bearer sandbox" },
    body: "not json",
  });
  expect(malformed.status).toBe(400);
});

it("reads unsigned, as before read auth, when the agent cannot sign", async () => {
  enforce = false;
  const ports = await sandboxPorts();
  const adapter = ports.additionsWriter!.storageAdapter;
  lookup = { kind: "stale" };
  const url = adapter.urlForKey("vana.system.additions/7");

  expect(await adapter.exists(url)).toBe(true);
  expect(
    await adapter.downloadBounded!(url, new AdditionsBudget(1024)),
  ).toEqual(blob);
  expect(await adapter.download(url)).toEqual(blob);
  expect(reads.map(({ method, signer }) => [method, signer])).toEqual([
    ["HEAD", undefined],
    ["GET", undefined],
    ["GET", undefined],
  ]);

  // Storage that enforces answers the unsigned read itself.
  enforce = true;
  await expect(adapter.exists(url)).rejects.toMatchObject({ status: 401 });
});

it("reads unsigned when the agent is unreachable or lacks the route (an older agent)", async () => {
  enforce = false;
  const identity = await deriveEnclaveIdentity(
    client,
    userPsId(chainId, owner.address),
    2,
  );
  const closed = await listen(createServer((_req, res) => res.end()));
  await new Promise<void>((resolve) => servers.pop()!.close(() => resolve()));
  const olderAgent = await listen(
    createServer((_req, res) => {
      res.writeHead(401);
      res.end();
    }),
  );
  for (const agentUrl of [closed, olderAgent]) {
    const config = ServerConfigSchema.parse({});
    config.gateway.chainId = chainId;
    config.storage.config.vana = { apiUrl: storage };
    const { additionsWriter } = await createEnclaveAdditionsPorts(config, {
      ownerSignature: await owner.signMessage({ message: MASTER_KEY_MESSAGE }),
      accessToken: "sandbox",
      serverAddress: identity.address,
      serverPublicKey: identity.publicKey,
      agentUrl,
    });
    const adapter = additionsWriter!.storageAdapter;
    expect(
      await adapter.exists(adapter.urlForKey("vana.system.additions/7")),
    ).toBe(true);
  }
  expect(reads.map(({ method, signer }) => [method, signer])).toEqual([
    ["HEAD", undefined],
    ["HEAD", undefined],
  ]);
});

it("reads unsigned after 5 s when the agent accepts the request and never answers", async () => {
  enforce = false;
  const identity = await deriveEnclaveIdentity(
    client,
    userPsId(chainId, owner.address),
    2,
  );
  const hungAgent = await listen(createServer(() => {}));
  const config = ServerConfigSchema.parse({});
  config.gateway.chainId = chainId;
  config.storage.config.vana = { apiUrl: storage };
  const { additionsWriter } = await createEnclaveAdditionsPorts(config, {
    ownerSignature: await owner.signMessage({ message: MASTER_KEY_MESSAGE }),
    accessToken: "sandbox",
    serverAddress: identity.address,
    serverPublicKey: identity.publicKey,
    agentUrl: hungAgent,
  });
  const adapter = additionsWriter!.storageAdapter;

  const started = performance.now();
  expect(
    await adapter.exists(adapter.urlForKey("vana.system.additions/7")),
  ).toBe(true);
  const waited = performance.now() - started;

  expect(waited).toBeGreaterThanOrEqual(4_900);
  expect(waited).toBeLessThan(8_000);
  expect(reads.map(({ method, signer }) => [method, signer])).toEqual([
    ["HEAD", undefined],
  ]);
}, 15_000);

it("keeps its refusal messages", async () => {
  const message = async (body: unknown) => {
    const response = await fetch(`${agent}/agent/v1/storage/reads/sign`, {
      method: "POST",
      headers: { Authorization: "Bearer sandbox" },
      body: JSON.stringify(body),
    });
    return (await response.json()).error;
  };
  for (const body of [[], null, "text"])
    expect(await message(body)).toBe("Storage reads unavailable");
  expect(await message({})).toBe("Read refused");
  lookups = 0;
  onLookup = (count) => {
    if (count === 2) lookup = { kind: "stale" };
  };
  expect((await (await call({})).json()).error).toBe("Placement changed");
});
