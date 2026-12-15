import {
  DRK_SEALED_ENVELOPE_VERSION,
  MASTER_KEY_MESSAGE as SDK_MASTER_KEY_MESSAGE,
  NodeECIESProvider,
  buildDrkDelivery,
  encryptDrkDelivery,
  drkId,
  generateDrk,
  serializeECIES,
  verifyWeb3Signed,
} from "@opendatalabs/vana-sdk/node";
import {
  MASTER_SIGNATURE_DELIVERY_VERSION,
  type MasterSignatureDelivery,
} from "@opendatalabs/vana-sdk/protocol/identity";
import { createHash } from "node:crypto";
import { vi } from "vitest";
import type { Address, Hex } from "viem";
import { keccak256, toBytes } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { createFakeDstackClient } from "../dstack/fake.js";
import type { DstackClient } from "../dstack/client.js";
import type { FleetConfigValidity } from "../fleet/security-config.js";
import { userPsId, type UserPsId } from "../identity/paths.js";
import { deriveEnclaveIdentity } from "../identity/wallet.js";
import { seal, unseal } from "../sealing/envelope.js";
import { buildEvidence } from "./evidence.js";
import { createAgentServer, type AgentJobsControl } from "./http.js";
import { drainWithTimeout } from "./lifecycle.js";
import type { PrewarmRequestBody, SealRequestBody } from "./types.js";

const SECRET = "agent-test-secret";
const OWNER_KEY = keccak256(toBytes("enclave-agent-test:http-owner"));
const OTHER_KEY = keccak256(toBytes("enclave-agent-test:http-other"));
const OWNER = privateKeyToAccount(OWNER_KEY);
const OTHER = privateKeyToAccount(OTHER_KEY);
const CHAIN_ID = 14_800;
const EPOCH = 2;
const FAKE_APP_ID = "0000000000000000000000000000000000000003";
const JOB_NODE_ID = "node-jobs";
const HEALTH_PATH = "/agent/v1/health";
const IDENTITY_PATH = "/agent/v1/identity";
const SEAL_PATH = "/agent/v1/secrets/seal";
const DRAIN_PATH = "/agent/v1/drain";
const RESULT_SIGNING_PATH = "/agent/v1/job-results/sign";
const SANDBOXES_PATH = "/agent/v1/sandboxes";
const PREWARM_PATH = "/agent/v1/sandboxes/prewarm";
const STORAGE_ORIGIN = "https://storage.example";
const SANDBOX_TOKEN = "sandbox-access-token";
const JOB_ID = "123e4567-e89b-42d3-a456-426614174000";
const INVALID_ADDRESS = "invalid-address";
const INVALID_HEX = "invalid-hex";
const VALID_HEX = "0x00";
const INFO_FAILURE = "info failed";
const HASH_PATTERN = /^[0-9a-f]{64}$/;
const CONFIG_ISSUED_AT = "2026-09-10T00:00:00.000Z";
const CONFIG_EXPIRES_AT = "2026-09-10T12:00:00.000Z";
const INSTANCE_ID_PATTERN = /^[0-9a-f]{40}$/;
const JSON_HEADERS = {
  authorization: `Bearer ${SECRET}`,
  "content-type": "application/json",
};

let server: ReturnType<typeof createAgentServer> | undefined;
let origin = "";
let activeServerAddress: Address;
let prewarmBody: PrewarmRequestBody;

async function startServer(
  client: DstackClient = createFakeDstackClient({ appId: FAKE_APP_ID }),
  jobs?: AgentJobsControl,
  config?: FleetConfigValidity,
): Promise<void> {
  server = createAgentServer({
    client,
    secret: SECRET,
    ...(jobs ? { jobs } : {}),
    ...(config ? { config } : {}),
  });
  await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("test server did not bind a TCP port");
  }
  origin = `http://127.0.0.1:${address.port}`;
}

async function stopServer(): Promise<void> {
  if (server) {
    await new Promise<void>((resolve, reject) =>
      server!.close((error) => (error ? reject(error) : resolve())),
    );
  }
  server = undefined;
}

beforeAll(async () => {
  const client = createFakeDstackClient({ appId: FAKE_APP_ID });
  const id = userPsId(CHAIN_ID, OWNER.address);
  const identity = await deriveEnclaveIdentity(client, id, EPOCH);
  activeServerAddress = identity.address;
  prewarmBody = {
    userPsId: id,
    epoch: EPOCH,
    enclaveAddress: identity.address,
    enclavePublicKey: identity.publicKey,
    sealedEnvelope: await seal(client, id, EPOCH, new Uint8Array(65).fill(7)),
    scope: "chatgpt.conversations",
  };
});

beforeEach(async () => {
  await startServer();
});

afterEach(async () => {
  await stopServer();
});

async function sealRequest(
  signer = OWNER,
  deliveryOwner = OWNER.address,
): Promise<{ request: SealRequestBody; signature: Hex }> {
  const client = createFakeDstackClient({ appId: FAKE_APP_ID });
  const id = userPsId(CHAIN_ID, OWNER.address);
  const identity = await deriveEnclaveIdentity(client, id, EPOCH);
  const signature = await signer.signMessage({
    message: SDK_MASTER_KEY_MESSAGE,
  });
  const delivery: MasterSignatureDelivery = {
    v: MASTER_SIGNATURE_DELIVERY_VERSION,
    userPsId: id,
    epoch: EPOCH,
    enclaveAddress: identity.address,
    ownerAddress: deliveryOwner,
    masterSignature: signature,
    issuedAt: Math.floor(Date.now() / 1000),
  };
  const encrypted = await new NodeECIESProvider().encrypt(
    toBytes(identity.publicKey),
    new TextEncoder().encode(JSON.stringify(delivery)),
  );

  return {
    signature,
    request: {
      ownerAddress: OWNER.address,
      chainId: CHAIN_ID,
      epoch: EPOCH,
      enclaveAddress: identity.address,
      ciphertext: `0x${serializeECIES(encrypted)}`,
    },
  };
}

async function drkSealRequest(drk = generateDrk()): Promise<SealRequestBody> {
  const client = createFakeDstackClient({ appId: FAKE_APP_ID });
  const evidence = await buildEvidence(client, {
    ownerAddress: OWNER.address,
    chainId: CHAIN_ID,
    epoch: EPOCH,
  });
  const ciphertext = await encryptDrkDelivery(
    buildDrkDelivery(evidence, { drk, streamRoot: "drk" }),
    evidence.publicKey,
    new NodeECIESProvider(),
  );

  return {
    ownerAddress: OWNER.address,
    chainId: CHAIN_ID,
    epoch: EPOCH,
    enclaveAddress: evidence.address,
    ciphertext,
    envelopeVersion: DRK_SEALED_ENVELOPE_VERSION,
  };
}

async function post(path: string, body: unknown, headers = JSON_HEADERS) {
  return fetch(`${origin}${path}`, {
    method: "POST",
    headers,
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

async function expectError(
  response: Response,
  status: number,
  code: string,
): Promise<void> {
  const body = (await response.json()) as { code: string; error: string };

  expect(response.status).toBe(status);
  expect(body.code).toBe(code);
  expect(body.error.length).toBeGreaterThan(0);
}

function jobsControl(
  lookup: AgentJobsControl["lookupSandboxJob"] = (_token, jobId) =>
    jobId === JOB_ID
      ? {
          kind: "active",
          job: {
            jobId: JOB_ID,
            chainId: CHAIN_ID,
            owner: OWNER.address,
            userPsId: userPsId(CHAIN_ID, OWNER.address),
            epoch: EPOCH,
            serverAddress: activeServerAddress,
          },
        }
      : { kind: "inactive" },
  sandboxDebug = false,
): AgentJobsControl {
  return {
    nodeId: JOB_NODE_ID,
    storageApiUrl: STORAGE_ORIGIN,
    activeCount: vi.fn().mockReturnValue(1),
    draining: vi.fn().mockReturnValue(false),
    drain: vi.fn().mockResolvedValue(undefined),
    sandboxDebug,
    listSandboxes: vi.fn().mockResolvedValue([
      {
        key: "user:2",
        containerId: "container-1",
        running: true,
        exitCode: 0,
        oomKilled: false,
        finishedAt: "0001-01-01T00:00:00Z",
      },
    ]),
    sandboxLogs: vi.fn().mockResolvedValue("line one\nline two\n"),
    lookupSandboxJob(token, jobId) {
      return token === SANDBOX_TOKEN
        ? lookup(token, jobId)
        : { kind: "unauthorized" };
    },
    lookupSandbox: (token) =>
      token === SANDBOX_TOKEN
        ? {
            kind: "active",
            key: `${userPsId(CHAIN_ID, OWNER.address)}:${EPOCH}`,
            identity: {
              userPsId: userPsId(CHAIN_ID, OWNER.address),
              epoch: EPOCH,
            },
          }
        : { kind: "unauthorized" },
    postAccessRecords: vi.fn().mockResolvedValue(undefined),
    prewarm: vi.fn(),
  };
}

describe("agent drain result", () => {
  it("reports completion without logging a timeout for completed work", async () => {
    const warnings: unknown[] = [];
    const complete = await drainWithTimeout(() => Promise.resolve(), 50, {
      warn: (...entry) => {
        warnings.push(entry);
      },
    });
    expect(complete).toBe(true);
    expect(warnings).toEqual([]);
  });

  it("returns pending after the deadline and reports the timeout once", async () => {
    const warnings: unknown[] = [];
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const complete = await drainWithTimeout(() => pending, 0, {
      warn: (...entry) => {
        warnings.push(entry);
      },
    });
    expect(complete).toBe(false);
    finish();
    await pending;
    expect(warnings).toEqual([
      [{ timeoutMs: 0 }, "Timed out while draining agent jobs"],
    ]);
  });
});

describe("agent HTTP server", () => {
  it("requires operator bearer auth for sandbox prewarm", async () => {
    const response = await fetch(`${origin}${PREWARM_PATH}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(prewarmBody),
    });

    await expectError(response, 401, "UNAUTHORIZED");
  });

  it.each(["GET", "PUT"])(
    "returns the sibling 404 semantics for %s sandbox prewarm",
    async (method) => {
      const response = await fetch(`${origin}${PREWARM_PATH}`, {
        method,
        headers: JSON_HEADERS,
      });

      await expectError(response, 404, "NOT_FOUND");
    },
  );

  it.each([
    {
      label: "missing identity",
      body: (_valid: PrewarmRequestBody) => ({
        scope: "chatgpt.conversations",
      }),
      assertInvalidField: (body: Record<string, unknown>) => {
        expect(body).not.toHaveProperty("userPsId");
      },
    },
    {
      label: "bad scope",
      body: (valid: PrewarmRequestBody) => ({
        ...valid,
        scope: "chatgpt.*",
      }),
      assertInvalidField: (body: Record<string, unknown>) => {
        expect(body).toMatchObject({
          userPsId: prewarmBody.userPsId,
          sealedEnvelope: prewarmBody.sealedEnvelope,
          scope: "chatgpt.*",
        });
      },
    },
    {
      label: "stream-sync physical scope (ruling Q7)",
      body: (valid: PrewarmRequestBody) => ({
        ...valid,
        scope: "pdpp.chatgpt~0123456789abcdef.conversations",
      }),
      assertInvalidField: (body: Record<string, unknown>) => {
        expect(body).toMatchObject({
          userPsId: prewarmBody.userPsId,
          sealedEnvelope: prewarmBody.sealedEnvelope,
          scope: "pdpp.chatgpt~0123456789abcdef.conversations",
        });
      },
    },
    {
      label: "bad envelope",
      body: (valid: PrewarmRequestBody) => ({
        ...valid,
        sealedEnvelope: { v: 1 },
      }),
      assertInvalidField: (body: Record<string, unknown>) => {
        expect(body).toMatchObject({
          userPsId: prewarmBody.userPsId,
          sealedEnvelope: { v: 1 },
          scope: prewarmBody.scope,
        });
      },
    },
  ])(
    "rejects sandbox prewarm with $label",
    async ({ body: buildBody, assertInvalidField }) => {
      const jobs = jobsControl();
      const body = buildBody(prewarmBody);
      assertInvalidField(body);
      await stopServer();
      await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

      const response = await post(PREWARM_PATH, body);

      await expectError(response, 400, "BAD_REQUEST");
      expect(jobs.prewarm).not.toHaveBeenCalled();
    },
  );

  it("accepts sandbox prewarm before background work settles", async () => {
    let settle!: () => void;
    const pending = new Promise<void>((resolve) => {
      settle = resolve;
    });
    const jobs = jobsControl();
    vi.mocked(jobs.prewarm).mockImplementation(() => pending);
    await stopServer();
    await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

    const response = await Promise.race([
      post(PREWARM_PATH, prewarmBody),
      new Promise<"pending">((resolve) => setTimeout(resolve, 100, "pending")),
    ]);

    expect(response).not.toBe("pending");
    if (response === "pending") {
      throw new Error("prewarm response waited for background work");
    }
    expect(response.status).toBe(202);
    expect(await response.json()).toEqual({ accepted: true });
    expect(jobs.prewarm).toHaveBeenCalledWith(prewarmBody);
    settle();
    await pending;
  });

  it("passes the v2 sealed envelope marker through sandbox prewarm", async () => {
    const jobs = jobsControl();
    await stopServer();
    await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

    const accepted = await post(PREWARM_PATH, {
      ...prewarmBody,
      sealedEnvelopeVersion: 2,
    });
    const rejected = await post(PREWARM_PATH, {
      ...prewarmBody,
      sealedEnvelopeVersion: 3,
    });

    expect(accepted.status).toBe(202);
    expect(jobs.prewarm).toHaveBeenCalledWith({
      ...prewarmBody,
      sealedEnvelopeVersion: 2,
    });
    await expectError(rejected, 400, "BAD_REQUEST");
  });

  it("accepts duplicate sandbox prewarm requests", async () => {
    const jobs = jobsControl();
    await stopServer();
    await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

    const responses = await Promise.all([
      post(PREWARM_PATH, prewarmBody),
      post(PREWARM_PATH, prewarmBody),
    ]);

    expect(responses.map(({ status }) => status)).toEqual([202, 202]);
    expect(jobs.prewarm).toHaveBeenCalledTimes(2);
  });

  it("hides sandbox debug routes when SANDBOX_DEBUG is disabled", async () => {
    await stopServer();
    await startServer(
      createFakeDstackClient({ appId: FAKE_APP_ID }),
      jobsControl(),
    );

    const response = await fetch(`${origin}${SANDBOXES_PATH}`, {
      headers: JSON_HEADERS,
    });

    await expectError(response, 404, "NOT_FOUND");
  });

  it("lists sandboxes when SANDBOX_DEBUG is enabled", async () => {
    const jobs = jobsControl(undefined, true);
    await stopServer();
    await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

    const response = await fetch(`${origin}${SANDBOXES_PATH}`, {
      headers: JSON_HEADERS,
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(await jobs.listSandboxes());
  });

  it("clamps sandbox log tails to 500 lines", async () => {
    const jobs = jobsControl(undefined, true);
    await stopServer();
    await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

    const response = await fetch(
      `${origin}${SANDBOXES_PATH}/container-1/logs?tail=999`,
      { headers: JSON_HEADERS },
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/plain");
    expect(await response.text()).toBe("line one\nline two\n");
    expect(jobs.sandboxLogs).toHaveBeenCalledWith("container-1", 500);
  });

  it.each([
    ["missing", undefined],
    ["wrong length", "Bearer no"],
    ["same length", `Bearer ${"x".repeat(SECRET.length)}`],
  ])("returns 401 for %s bearer auth", async (_label, authorization) => {
    const headers = authorization ? { authorization } : undefined;
    const response = await fetch(`${origin}${HEALTH_PATH}`, { headers });

    await expectError(response, 401, "UNAUTHORIZED");
  });

  it("returns health information", async () => {
    const response = await fetch(`${origin}${HEALTH_PATH}`, {
      headers: JSON_HEADERS,
    });
    const body = (await response.json()) as {
      appId: string;
      composeHash: string;
      instanceId: string;
      osImageHash: string;
      osVersion: string;
      nodeId: string | null;
      activeSandboxes: number;
      draining: boolean;
    };

    expect(response.status).toBe(200);
    expect(body).toMatchObject({
      appId: FAKE_APP_ID,
      osVersion: "fake",
      nodeId: null,
      activeSandboxes: 0,
      draining: false,
    });
    expect(body.composeHash).toMatch(HASH_PATTERN);
    expect(body.instanceId).toMatch(INSTANCE_ID_PATTERN);
    expect(body.osImageHash).toMatch(HASH_PATTERN);
  });

  it("reports a null signed-bundle window when the agent runs unsigned", async () => {
    const response = await fetch(`${origin}${HEALTH_PATH}`, {
      headers: JSON_HEADERS,
    });
    const text = await response.text();

    expect(Object.keys(JSON.parse(text) as object).sort()).toEqual([
      "activeSandboxes",
      "appId",
      "composeHash",
      "configExpiresAt",
      "configIssuedAt",
      "draining",
      "instanceId",
      "nodeId",
      "osImageHash",
      "osVersion",
    ]);
    expect(text).toContain('"configIssuedAt":null');
    expect(text).toContain('"configExpiresAt":null');
  });

  it.each([
    ["a finite window", CONFIG_EXPIRES_AT],
    ["a deployment-lifetime bundle", null],
  ])("reports %s from the verified bundle", async (_label, expiresAt) => {
    await stopServer();
    await startServer(undefined, undefined, {
      role: "worker",
      nodeId: JOB_NODE_ID,
      appId: FAKE_APP_ID,
      instanceId: "0".repeat(40),
      issuedAt: CONFIG_ISSUED_AT,
      expiresAt,
    });
    const text = await (
      await fetch(`${origin}${HEALTH_PATH}`, { headers: JSON_HEADERS })
    ).text();

    expect(text).toContain(`"configIssuedAt":"${CONFIG_ISSUED_AT}"`);
    // A non-expiring bundle must stay literal null rather than a dropped key.
    expect(text).toContain(
      expiresAt === null
        ? '"configExpiresAt":null'
        : `"configExpiresAt":"${expiresAt}"`,
    );
  });

  it("reports jobs state and drains through the operator route", async () => {
    const jobs = {
      nodeId: JOB_NODE_ID,
      storageApiUrl: STORAGE_ORIGIN,
      activeCount: vi.fn().mockReturnValue(3),
      draining: vi.fn().mockReturnValue(true),
      drain: vi.fn().mockResolvedValue(undefined),
      sandboxDebug: false,
      listSandboxes: vi.fn().mockResolvedValue([]),
      sandboxLogs: vi.fn().mockResolvedValue(undefined),
      lookupSandboxJob: vi.fn().mockReturnValue({ kind: "unauthorized" }),
      lookupSandbox: vi.fn().mockReturnValue({ kind: "unauthorized" }),
      postAccessRecords: vi.fn().mockResolvedValue(undefined),
      prewarm: vi.fn(),
    } satisfies AgentJobsControl;
    await stopServer();
    await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

    const health = await fetch(`${origin}${HEALTH_PATH}`, {
      headers: JSON_HEADERS,
    });
    expect(await health.json()).toMatchObject({
      nodeId: JOB_NODE_ID,
      activeSandboxes: 3,
      draining: true,
    });

    const drain = await post(DRAIN_PATH, {});
    expect(drain.status).toBe(200);
    expect(await drain.json()).toEqual({ draining: true });
    expect(jobs.drain).toHaveBeenCalledOnce();
  });

  it("signs only the active sandbox job result with its bound owner", async () => {
    await stopServer();
    await startServer(
      createFakeDstackClient({ appId: FAKE_APP_ID }),
      jobsControl(),
    );
    const bytes = new TextEncoder().encode("sealed-result");
    const digest = createHash("sha256").update(bytes).digest("hex");
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    try {
      const response = await post(
        RESULT_SIGNING_PATH,
        {
          jobId: JOB_ID,
          chainId: CHAIN_ID,
          owner: OWNER.address,
          byteLength: bytes.byteLength,
          bodyHash: `sha256:${digest}`,
        },
        {
          authorization: `Bearer ${SANDBOX_TOKEN}`,
          "content-type": "application/json",
        },
      );
      const body = (await response.json()) as { authorization: string };
      const uri = `/v1/job-results/${CHAIN_ID}/${OWNER.address.toLowerCase()}/${JOB_ID}`;
      const verified = await verifyWeb3Signed({
        headerValue: body.authorization,
        expectedOrigin: STORAGE_ORIGIN,
        expectedMethod: "PUT",
        expectedPath: uri,
        bodyBytes: bytes,
      });

      expect(response.status).toBe(200);
      expect(verified.signer.toLowerCase()).toBe(
        (
          await deriveEnclaveIdentity(
            createFakeDstackClient({ appId: FAKE_APP_ID }),
            userPsId(CHAIN_ID, OWNER.address),
            EPOCH,
          )
        ).address.toLowerCase(),
      );
      expect(errorSpy).toHaveBeenCalledWith(
        {
          jobId: JOB_ID,
          key: `jobresults/${CHAIN_ID}/${JOB_ID}`,
          size: bytes.byteLength,
        },
        "Signed job result upload",
      );
      expect(JSON.stringify(errorSpy.mock.calls)).not.toContain(
        body.authorization,
      );
    } finally {
      errorSpy.mockRestore();
    }
  });

  it("normalizes an uppercase result-signing job id", async () => {
    const jobs = jobsControl();
    const lookup = vi.spyOn(jobs, "lookupSandboxJob");
    await stopServer();
    await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

    const response = await post(
      RESULT_SIGNING_PATH,
      {
        jobId: JOB_ID.toUpperCase(),
        chainId: CHAIN_ID,
        owner: OWNER.address,
        byteLength: 1,
        bodyHash: `sha256:${"00".repeat(32)}`,
      },
      {
        authorization: `Bearer ${SANDBOX_TOKEN}`,
        "content-type": "application/json",
      },
    );

    expect(response.status).toBe(200);
    expect(lookup).toHaveBeenCalledWith(SANDBOX_TOKEN, JOB_ID);
  });

  it("rejects a traversal result-signing job id", async () => {
    const jobs = jobsControl();
    const lookup = vi.spyOn(jobs, "lookupSandboxJob");
    await stopServer();
    await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

    const response = await post(
      RESULT_SIGNING_PATH,
      {
        jobId: "../../chains/14800/owner/scope",
        chainId: CHAIN_ID,
        owner: OWNER.address,
        byteLength: 1,
        bodyHash: `sha256:${"00".repeat(32)}`,
      },
      {
        authorization: `Bearer ${SANDBOX_TOKEN}`,
        "content-type": "application/json",
      },
    );

    await expectError(response, 400, "BAD_REQUEST");
    expect(lookup).not.toHaveBeenCalled();
  });

  it("rejects a signing request authenticated with the operator secret", async () => {
    await stopServer();
    await startServer(
      createFakeDstackClient({ appId: FAKE_APP_ID }),
      jobsControl(),
    );

    const response = await post(RESULT_SIGNING_PATH, {
      jobId: JOB_ID,
      chainId: CHAIN_ID,
      owner: OWNER.address,
      byteLength: 1,
      bodyHash: `sha256:${"00".repeat(32)}`,
    });

    await expectError(response, 401, "UNAUTHORIZED");
  });

  it.each([
    ["inactive job", jobsControl(() => ({ kind: "inactive" }))],
    [
      "owner mismatch",
      jobsControl(() => ({
        kind: "active",
        job: {
          jobId: JOB_ID,
          chainId: CHAIN_ID,
          owner: OTHER.address,
          userPsId: userPsId(CHAIN_ID, OTHER.address) as UserPsId,
          epoch: EPOCH,
          serverAddress: OTHER.address,
        },
      })),
    ],
  ])("refuses signing for %s", async (_label, jobs) => {
    await stopServer();
    await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), jobs);

    const response = await post(
      RESULT_SIGNING_PATH,
      {
        jobId: JOB_ID,
        chainId: CHAIN_ID,
        owner: OWNER.address,
        byteLength: 1,
        bodyHash: `sha256:${"00".repeat(32)}`,
      },
      {
        authorization: `Bearer ${SANDBOX_TOKEN}`,
        "content-type": "application/json",
      },
    );

    await expectError(response, 403, "SIGNING_REFUSED");
  });

  it("refuses a chain id that differs from the active job", async () => {
    await stopServer();
    await startServer(
      createFakeDstackClient({ appId: FAKE_APP_ID }),
      jobsControl(),
    );

    const response = await post(
      RESULT_SIGNING_PATH,
      {
        jobId: JOB_ID,
        chainId: CHAIN_ID + 1,
        owner: OWNER.address,
        byteLength: 1,
        bodyHash: `sha256:${"00".repeat(32)}`,
      },
      {
        authorization: `Bearer ${SANDBOX_TOKEN}`,
        "content-type": "application/json",
      },
    );

    await expectError(response, 403, "SIGNING_REFUSED");
  });

  it.each([
    ["zero byte length", { byteLength: 0 }],
    ["non-canonical body hash", { bodyHash: `0x${"00".repeat(32)}` }],
  ])("rejects signing input with %s", async (_label, override) => {
    await stopServer();
    await startServer(
      createFakeDstackClient({ appId: FAKE_APP_ID }),
      jobsControl(),
    );

    const response = await post(
      RESULT_SIGNING_PATH,
      {
        jobId: JOB_ID,
        chainId: CHAIN_ID,
        owner: OWNER.address,
        byteLength: 1,
        bodyHash: `sha256:${"00".repeat(32)}`,
        ...override,
      },
      {
        authorization: `Bearer ${SANDBOX_TOKEN}`,
        "content-type": "application/json",
      },
    );

    await expectError(response, 400, "BAD_REQUEST");
  });

  it("returns INTERNAL and logs an unexpected health failure", async () => {
    const client = createFakeDstackClient({ appId: FAKE_APP_ID });
    client.info = async () => {
      throw new Error(INFO_FAILURE);
    };
    await stopServer();
    await startServer(client);
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    try {
      const response = await fetch(`${origin}${HEALTH_PATH}`, {
        headers: JSON_HEADERS,
      });

      expect(response.status).toBe(500);
      expect(await response.json()).toEqual({
        code: "INTERNAL",
        error: "internal server error",
      });
      expect(errorSpy).toHaveBeenCalledWith({
        path: HEALTH_PATH,
        error: `Error: ${INFO_FAILURE}`,
      });
    } finally {
      errorSpy.mockRestore();
    }
  });

  it("returns identity evidence", async () => {
    const response = await post(IDENTITY_PATH, {
      ownerAddress: OWNER.address,
      chainId: CHAIN_ID,
      epoch: EPOCH,
    });
    const body = (await response.json()) as {
      ownerAddress: Address;
      v: number;
    };

    expect(response.status).toBe(200);
    expect(body).toMatchObject({ ownerAddress: OWNER.address, v: 1 });
  });

  it("seals a valid delivery", async () => {
    const { request, signature } = await sealRequest();
    const response = await post(SEAL_PATH, request);
    const body = (await response.json()) as {
      envelope: Parameters<typeof unseal>[3];
      secretHash: Hex;
    };
    const recovered = await unseal(
      createFakeDstackClient({ appId: FAKE_APP_ID }),
      userPsId(CHAIN_ID, OWNER.address),
      EPOCH,
      body.envelope,
    );

    expect(response.status).toBe(200);
    expect(`0x${Buffer.from(recovered).toString("hex")}`).toBe(signature);
    expect(body.secretHash).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("classifies stale delivery as a stable bad-request diagnostic", async () => {
    const { StaleDelivery } = await import("./errors.js");
    const error = new StaleDelivery();
    expect({
      status: error.status,
      code: error.code,
      message: error.message,
    }).toEqual({
      status: 400,
      code: "STALE_DELIVERY",
      message: "Delivery timestamp is stale",
    });
  });

  it("distinguishes invalid delivery from a stale timestamp", async () => {
    const { DeliveryInvalid } = await import("./errors.js");
    const error = new DeliveryInvalid();
    expect({
      status: error.status,
      code: error.code,
      message: error.message,
    }).toEqual({
      status: 400,
      code: "DELIVERY_INVALID",
      message: "Delivery is invalid",
    });
  });

  it("maps a retired epoch to 409", async () => {
    const { request } = await sealRequest();
    const response = await post(SEAL_PATH, {
      ...request,
      minEpoch: EPOCH + 1,
    });

    await expectError(response, 409, "EPOCH_RETIRED");
  });

  it("maps an owner mismatch to 422", async () => {
    const { request } = await sealRequest(OTHER);
    const response = await post(SEAL_PATH, request);

    await expectError(response, 422, "OWNER_MISMATCH");
  });

  it("maps a delivery ownerAddress mismatch to 422", async () => {
    const { request } = await sealRequest(OWNER, OTHER.address);
    const response = await post(SEAL_PATH, request);

    await expectError(response, 422, "OWNER_MISMATCH");
  });

  it("seals a v2 DRK delivery bound to its owner", async () => {
    const request = await drkSealRequest();
    const response = await post(SEAL_PATH, {
      ...request,
      boundSigner: OWNER.address.toLowerCase(),
    });
    const body = (await response.json()) as {
      envelope: Parameters<typeof unseal>[3];
      secretHash: Hex;
    };
    const secret = await unseal(
      createFakeDstackClient({ appId: FAKE_APP_ID }),
      userPsId(CHAIN_ID, OWNER.address),
      EPOCH,
      body.envelope,
      DRK_SEALED_ENVELOPE_VERSION,
    );

    expect(response.status).toBe(200);
    expect(JSON.parse(new TextDecoder().decode(secret))).toMatchObject({
      ownerAddress: OWNER.address,
      streamRoot: "drk",
    });
  });

  it("maps a v2 delivery without a bound signer to 422", async () => {
    const response = await post(SEAL_PATH, await drkSealRequest());

    await expectError(response, 422, "OWNER_MISMATCH");
  });

  it("maps a bound signer that is not the delivery owner to 422", async () => {
    const response = await post(SEAL_PATH, {
      ...(await drkSealRequest()),
      boundSigner: OTHER.address.toLowerCase(),
    });

    await expectError(response, 422, "OWNER_MISMATCH");
  });

  it("maps a v2 delivery declared as envelopeVersion 1 to 400", async () => {
    const response = await post(SEAL_PATH, {
      ...(await drkSealRequest()),
      envelopeVersion: 1,
    });

    await expectError(response, 400, "ENVELOPE_VERSION_MISMATCH");
  });

  it("rejects an unknown envelopeVersion or a malformed boundSigner", async () => {
    const request = await drkSealRequest();

    await expectError(
      await post(SEAL_PATH, { ...request, envelopeVersion: 3 }),
      400,
      "BAD_REQUEST",
    );
    await expectError(
      await post(SEAL_PATH, { ...request, boundSigner: INVALID_ADDRESS }),
      400,
      "BAD_REQUEST",
    );
  });

  it("rejects a drkId that is not 32 lowercase hex characters", async () => {
    const request = {
      ...(await drkSealRequest()),
      boundSigner: OWNER.address.toLowerCase(),
    };

    for (const malformed of [
      "A".repeat(32),
      "0".repeat(31),
      "0".repeat(33),
      `0x${"0".repeat(30)}`,
      "g".repeat(32),
      32,
      null,
    ]) {
      await expectError(
        await post(SEAL_PATH, { ...request, drkId: malformed }),
        400,
        "BAD_REQUEST",
      );
    }
  });

  it("passes a valid drkId through to the v2 seal check", async () => {
    const drk = generateDrk();
    const request = {
      ...(await drkSealRequest(drk)),
      boundSigner: OWNER.address.toLowerCase(),
    };

    expect(
      (await post(SEAL_PATH, { ...request, drkId: drkId(drk) })).status,
    ).toBe(200);
    await expectError(
      await post(SEAL_PATH, { ...request, drkId: drkId(generateDrk()) }),
      400,
      "DELIVERY_INVALID",
    );
  });

  it("rejects bodies over 64 KiB", async () => {
    const response = await post(
      IDENTITY_PATH,
      JSON.stringify({ padding: "x".repeat(64 * 1024) }),
    );

    await expectError(response, 413, "BODY_TOO_LARGE");
  });

  it("rejects bad JSON", async () => {
    const response = await post(IDENTITY_PATH, "{");

    await expectError(response, 400, "BAD_REQUEST");
  });

  it.each([
    [
      "bad ownerAddress",
      IDENTITY_PATH,
      { ownerAddress: INVALID_ADDRESS, chainId: CHAIN_ID, epoch: EPOCH },
    ],
    [
      "zero epoch",
      IDENTITY_PATH,
      { ownerAddress: OWNER.address, chainId: CHAIN_ID, epoch: 0 },
    ],
    [
      "fractional chainId",
      IDENTITY_PATH,
      { ownerAddress: OWNER.address, chainId: 1.5, epoch: EPOCH },
    ],
    [
      "non-hex ciphertext",
      SEAL_PATH,
      {
        ownerAddress: OWNER.address,
        chainId: CHAIN_ID,
        epoch: EPOCH,
        enclaveAddress: OTHER.address,
        ciphertext: INVALID_HEX,
      },
    ],
    [
      "zero minEpoch",
      SEAL_PATH,
      {
        ownerAddress: OWNER.address,
        chainId: CHAIN_ID,
        epoch: EPOCH,
        enclaveAddress: OTHER.address,
        ciphertext: VALID_HEX,
        minEpoch: 0,
      },
    ],
    ["JSON array", IDENTITY_PATH, []],
  ])("returns BAD_REQUEST for %s", async (_label, path, body) => {
    const response = await post(path, body);

    await expectError(response, 400, "BAD_REQUEST");
  });

  it("returns NOT_FOUND for the wrong method on a known route", async () => {
    const response = await fetch(`${origin}${IDENTITY_PATH}`, {
      headers: JSON_HEADERS,
    });

    await expectError(response, 404, "NOT_FOUND");
  });

  it("returns 404 for unknown paths", async () => {
    const response = await fetch(`${origin}/agent/v1/missing`, {
      headers: JSON_HEADERS,
    });

    await expectError(response, 404, "NOT_FOUND");
  });
});

it("refuses a result upload authorization when placement expires during key derivation", async () => {
  await stopServer();
  const normal = jobsControl();
  let lookups = 0;
  const control = jobsControl((token, jobId) =>
    ++lookups === 1
      ? normal.lookupSandboxJob(token, jobId)
      : { kind: "inactive" },
  );
  await startServer(createFakeDstackClient({ appId: FAKE_APP_ID }), control);
  const response = await post(
    RESULT_SIGNING_PATH,
    {
      jobId: JOB_ID,
      chainId: CHAIN_ID,
      owner: OWNER.address,
      byteLength: 1,
      bodyHash: `sha256:${"0".repeat(64)}`,
    },
    {
      authorization: `Bearer ${SANDBOX_TOKEN}`,
      "content-type": "application/json",
    },
  );
  expect(response.status).toBe(403);
  expect(await response.json()).toMatchObject({ code: "SIGNING_REFUSED" });
});
