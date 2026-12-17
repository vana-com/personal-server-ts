import { createServer, type Server } from "node:http";
import {
  DRK_DELIVERY_VERSION,
  NodeECIESProvider,
  drkId,
  type DrkDelivery,
} from "@opendatalabs/vana-sdk/node";
import { sealJobRequest } from "@opendatalabs/vana-sdk/crypto/envelope/job";
import { vi } from "vitest";
import { recoverTypedDataAddress, type Address, type Hex } from "viem";
import { createFakeDstackClient } from "../dstack/fake.js";
import type { DstackClient } from "../dstack/client.js";
import { userPsId, WALLET_PURPOSE } from "../identity/paths.js";
import { deriveEnclaveIdentity } from "../identity/wallet.js";
import {
  createDockerRuntime,
  type DockerClient,
} from "../sandbox/docker-runtime.js";
import { createSandboxRegistry } from "../sandbox/registry.js";
import {
  assertSandboxEnv,
  type SandboxHandle,
  type SandboxRuntime,
  type SandboxSpec,
} from "../sandbox/runtime.js";
import { SandboxSyncBlockedError } from "../sandbox/probes.js";
import { seal } from "../sealing/envelope.js";
import { encodeDrkSecret } from "../sealing/owner-secret.js";
import { LeaseLostError, type GatewayClient } from "./gateway-client.js";
import {
  prewarmSandbox,
  runJob,
  type PrewarmDeps,
  type RunJobDeps,
} from "./run.js";
import type {
  ClaimResponse,
  JobExecuteError,
  JobExecuteResponse,
  JobRequestEnvelope,
} from "./types.js";
import {
  dataPointId,
  RECORD_DATA_ACCESS_TYPES,
  type JobAccessRecord,
} from "./access-receipt.js";

const APP_ID = "11".repeat(20);
const OWNER = `0x${"33".repeat(20)}` as Address;
const BUILDER = `0x${"44".repeat(20)}` as Address;
const GRANT_ID = `0x${"55".repeat(32)}` as Hex;
const EPOCH = 2;
const NOW_MS = Date.parse("2026-09-03T12:00:00.000Z");
const DEADLINE = "2026-09-03T12:05:00.000Z";
const JOB_ID = "job-1";
const CHAIN_ID = 14_800;
// The real derivation, not an arbitrary constant: the Gateway derives the same
// value from (chainId, owner), and the agent refuses a claim where they differ.
const USER_PS_ID = userPsId(CHAIN_ID, OWNER);
const AGENT_URL = "http://agent:8787";
const TAMPER_BIT = 1;
const RESULT = {
  resultObjectKey: `jobresults/${CHAIN_ID}/${JOB_ID}`,
  resultHash: `0x${"66".repeat(32)}`,
  resultSize: 10,
} satisfies JobExecuteResponse;

interface Fixture {
  client: DstackClient;
  deps: RunJobDeps;
  gateway: GatewayClient;
  identity: ClaimResponse["identity"];
  job: ClaimResponse["job"];
  request: JobRequestEnvelope;
  runtime: MemoryRuntime;
  keyFill: ReturnType<typeof vi.fn>;
  errorLog: ReturnType<typeof vi.fn>;
}

class MemoryRuntime implements SandboxRuntime {
  specs: SandboxSpec[] = [];
  hydratedScopes?: string[];
  startGate?: Promise<void>;

  constructor(private readonly origin: string) {}

  async reconcile(): Promise<void> {}

  async start(spec: SandboxSpec): Promise<SandboxHandle> {
    this.specs.push(spec);
    if (this.hydratedScopes) {
      spec.onStatus?.({
        containerId: "sandbox-1",
        createdAt: new Date(NOW_MS).toISOString(),
        lastSyncStatus: { hydratedScopes: this.hydratedScopes },
      });
    }
    await this.startGate;

    return { id: "sandbox-1", origin: this.origin };
  }

  async stop(): Promise<void> {}

  async inspect(): Promise<{ running: boolean }> {
    return { running: true };
  }
}

let sandboxServer: Server;
let sandboxOrigin: string;
let sandboxResponse: JobExecuteResponse | JobExecuteError = RESULT;
let sandboxStatus = 200;

beforeEach(async () => {
  sandboxResponse = RESULT;
  sandboxStatus = 200;
  sandboxServer = createServer(async (request, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) {
      chunks.push(Buffer.from(chunk));
    }

    expect(request.url).toBe("/enclave/v1/jobs/execute");
    expect(request.headers.authorization).toMatch(/^Bearer [0-9a-f]{64}$/);
    expect(JSON.parse(Buffer.concat(chunks).toString("utf8"))).toMatchObject({
      request: { jobId: JOB_ID },
    });
    response.statusCode = sandboxStatus;
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify(sandboxResponse));
  });
  await new Promise<void>((resolve) =>
    sandboxServer.listen(0, "127.0.0.1", resolve),
  );
  const address = sandboxServer.address();
  if (!address || typeof address === "string") {
    throw new Error("Sandbox test server did not bind");
  }
  sandboxOrigin = `http://127.0.0.1:${address.port}`;
});

afterEach(async () => {
  vi.useRealTimers();
  await new Promise<void>((resolve, reject) => {
    sandboxServer.close((error) => (error ? reject(error) : resolve()));
  });
});

async function createFixture(): Promise<Fixture> {
  const baseClient = createFakeDstackClient({ appId: APP_ID });
  const identityInfo = await deriveEnclaveIdentity(
    baseClient,
    USER_PS_ID,
    EPOCH,
  );
  const sealedEnvelope = await seal(
    baseClient,
    USER_PS_ID,
    EPOCH,
    new Uint8Array(65).fill(7),
  );
  const request: JobRequestEnvelope = {
    request: {
      v: 1,
      jobId: JOB_ID,
      owner: OWNER,
      builder: BUILDER,
      builderPublicKey: identityInfo.publicKey,
      grantId: GRANT_ID,
      scope: "profile.email",
      operation: "raw_read",
      pinnedVersion: null,
      deadline: DEADLINE,
    },
    auth: "Web3Signed test.signature",
  };
  const requestCiphertext = await sealJobRequest(
    request,
    identityInfo.publicKey,
    new NodeECIESProvider(),
  );
  const job: ClaimResponse["job"] = {
    jobId: JOB_ID,
    chainId: CHAIN_ID,
    owner: OWNER,
    builder: BUILDER,
    grantId: GRANT_ID,
    scope: request.request.scope,
    operation: "raw_read",
    pinnedVersion: null,
    requestCiphertext,
    attempt: 1,
    deadlineAt: DEADLINE,
    claimExpiresAt: DEADLINE,
    fencingToken: 1,
  };
  const identity: ClaimResponse["identity"] = {
    userPsId: USER_PS_ID,
    epoch: EPOCH,
    enclaveAddress: identityInfo.address,
    enclavePublicKey: identityInfo.publicKey,
    sealedEnvelope,
  };
  const gateway = gatewayFake();
  const runtime = new MemoryRuntime(sandboxOrigin);
  const registry = createSandboxRegistry({
    runtime,
    idleTtlMs: 60_000,
  });
  const keyFill = vi.fn();
  const errorLog = vi.fn();
  const client: DstackClient = {
    ...baseClient,
    async deriveKey(path, purpose) {
      const derived = await baseClient.deriveKey(path, purpose);
      if (purpose === WALLET_PURPOSE) {
        const originalFill = derived.key.fill.bind(derived.key);
        derived.key.fill = ((value: number) => {
          keyFill(value);

          return originalFill(value);
        }) as Uint8Array["fill"];
      }

      return derived;
    },
  };
  const deps: RunJobDeps = {
    client,
    gateway,
    registry,
    image: "personal-server:test",
    gatewayUrl: "https://gateway.example",
    agentUrl: AGENT_URL,
    chainId: CHAIN_ID,
    contracts: {
      dataRegistry: "0x1111111111111111111111111111111111111111",
      dataPortabilityServer: "0x2222222222222222222222222222222222222222",
      dataPortabilityGrantees: "0x3333333333333333333333333333333333333333",
      dataPortabilityPermissions: "0x4444444444444444444444444444444444444444",
    },
    gatewayBypassSecret: "preview-secret",
    jobResultMaxBytes: 64 * 1024 * 1024,
    leaseSeconds: 30,
    sync: "disabled",
    logger: { error: errorLog, info: vi.fn(), warn: vi.fn() },
    now: () => NOW_MS,
  };

  return {
    client,
    deps,
    gateway,
    identity,
    job,
    request,
    runtime,
    keyFill,
    errorLog,
  };
}

async function waitForExecute(
  fetchMock: typeof fetch | undefined,
): Promise<void> {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    if (vi.mocked(fetchMock!).mock.calls.length > 0) {
      return;
    }

    await vi.advanceTimersByTimeAsync(0);
  }

  throw new Error("Sandbox execution did not start");
}

function gatewayFake(): GatewayClient {
  return {
    claim: vi.fn(),
    heartbeat: vi.fn().mockResolvedValue(fencedResponse()),
    complete: vi.fn().mockResolvedValue(fencedResponse()),
    fail: vi.fn().mockResolvedValue(fencedResponse()),
    nodeHeartbeat: vi.fn(),
  };
}

function fencedResponse(claimExpiresAt = DEADLINE) {
  return {
    success: true as const,
    jobId: JOB_ID,
    state: "running" as const,
    claimExpiresAt,
  };
}

function jobError(code: string, retryable: boolean): JobExecuteError {
  return {
    error: {
      code: code as JobExecuteError["error"]["code"],
      message: "fixed error",
      retryable,
    },
  };
}

describe("runJob", () => {
  // The receipt is what lets the Gateway charge the read. The agent signs it
  // from the claim alone: the sandbox holds no key and is never consulted.
  it("attaches an enclave-signed receipt for a pinned read", async () => {
    const fixture = await createFixture();
    fixture.job.pinnedVersion = "4";

    await runJob(fixture.job, fixture.identity, fixture.deps);

    const [, body] = vi.mocked(fixture.gateway.complete).mock.calls[0]!;
    const accessRecord = (body as { accessRecord?: JobAccessRecord })
      .accessRecord;
    expect(accessRecord).toMatchObject({
      dataPointId: dataPointId(OWNER, "profile.email"),
      version: "4",
      accessor: BUILDER,
    });

    const signer = await recoverTypedDataAddress({
      domain: {
        name: "Vana Data Portability",
        version: "1",
        chainId: CHAIN_ID,
        verifyingContract: "0x1111111111111111111111111111111111111111",
      },
      types: RECORD_DATA_ACCESS_TYPES as never,
      primaryType: "RecordDataAccess",
      message: {
        ownerAddress: OWNER,
        scope: "profile.email",
        version: 4n,
        accessor: BUILDER,
        recordId: accessRecord!.recordId,
      },
      signature: accessRecord!.signature,
    });
    expect(signer).toBe(fixture.identity.enclaveAddress);
  });

  // A receipt that cannot be signed must not fail the job: the result is
  // already durable and the builder is entitled to it. The Gateway refuses that
  // completion and releases the reservation when the lease lapses.
  it("still completes when the receipt cannot be signed", async () => {
    const fixture = await createFixture();
    fixture.job.pinnedVersion = "4";
    // An unusable data-registry address makes the EIP-712 domain unbuildable,
    // so signing throws exactly where a KMS or config fault would.
    fixture.deps.contracts.dataRegistry = "not-an-address";

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.complete).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      ...RESULT,
    });
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
  });

  // No pinned version means no registered data point, so there is nothing to
  // record and nothing the Gateway could charge.
  it("sends no receipt when the read has no pinned version", async () => {
    const fixture = await createFixture();

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.complete).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      ...RESULT,
    });
  });

  it("runs a claim with a matching chain id", async () => {
    const fixture = await createFixture();

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.complete).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      ...RESULT,
    });
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.runtime.specs[0]).toMatchObject({
      userPsId: USER_PS_ID,
      epoch: EPOCH,
      image: "personal-server:test",
      env: {
        VANA_MASTER_KEY_SIGNATURE: `0x${"07".repeat(65)}`,
        PS_SERVER_ADDRESS: fixture.identity.enclaveAddress,
        PS_SERVER_PUBLIC_KEY: fixture.identity.enclavePublicKey,
        PS_HYDRATE_SCOPES: "profile.email",
        SYNC_ENABLED: "false",
        GATEWAY_URL: "https://gateway.example",
        ENCLAVE_AGENT_URL: AGENT_URL,
        CHAIN_ID: String(CHAIN_ID),
        DATA_REGISTRY_CONTRACT: "0x1111111111111111111111111111111111111111",
        DATA_PORTABILITY_SERVER_CONTRACT:
          "0x2222222222222222222222222222222222222222",
        DATA_PORTABILITY_GRANTEES_CONTRACT:
          "0x3333333333333333333333333333333333333333",
        DATA_PORTABILITY_PERMISSIONS_CONTRACT:
          "0x4444444444444444444444444444444444444444",
        VERCEL_PROTECTION_BYPASS: "preview-secret",
        JOB_RESULT_MAX_BYTES: String(64 * 1024 * 1024),
      },
    });
    expect(fixture.runtime.specs[0]?.env.PS_ACCESS_TOKEN).toMatch(
      /^[0-9a-f]{64}$/,
    );
    expect(Object.keys(fixture.runtime.specs[0]?.env ?? {}).sort()).toEqual(
      [
        "PS_ACCESS_TOKEN",
        "PS_SERVER_ADDRESS",
        "PS_SERVER_PUBLIC_KEY",
        "PS_HYDRATE_SCOPES",
        "SYNC_ENABLED",
        "VANA_MASTER_KEY_SIGNATURE",
        "VERCEL_PROTECTION_BYPASS",
        "JOB_RESULT_MAX_BYTES",
        "GATEWAY_URL",
        "ENCLAVE_AGENT_URL",
        "CHAIN_ID",
        "DATA_REGISTRY_CONTRACT",
        "DATA_PORTABILITY_SERVER_CONTRACT",
        "DATA_PORTABILITY_GRANTEES_CONTRACT",
        "DATA_PORTABILITY_PERMISSIONS_CONTRACT",
      ].sort(),
    );
    expect(fixture.runtime.specs[0]?.env.STORAGE_API_URL).toBeUndefined();
    expect(fixture.keyFill).toHaveBeenCalledWith(0);
    for (const event of ["start", "healthy", "synced"]) {
      expect(fixture.deps.logger.info).toHaveBeenCalledWith(
        {
          jobId: JOB_ID,
          stage: "sandbox-acquire",
          event,
          elapsedMs: 0,
        },
        "Sandbox acquisition progress",
      );
    }
    expect(fixture.deps.logger.info).toHaveBeenCalledWith(
      { jobId: JOB_ID, stage: "execute", event: "start" },
      "Sandbox execution progress",
    );
    expect(fixture.deps.logger.info).toHaveBeenCalledWith(
      {
        jobId: JOB_ID,
        stage: "execute",
        event: "response",
        status: 200,
        kind: "complete",
        elapsedMs: 0,
      },
      "Sandbox execution progress",
    );
  });

  it("logs hydrated scopes with the sandbox-acquire completion", async () => {
    const fixture = await createFixture();
    fixture.runtime.hydratedScopes = [fixture.request.request.scope];

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.deps.logger.info).toHaveBeenCalledWith(
      {
        jobId: JOB_ID,
        stage: "sandbox-acquire",
        event: "synced",
        elapsedMs: 0,
        hydratedScopes: ["profile.email"],
      },
      "Sandbox acquisition progress",
    );
  });

  it("defers a completion failure to lease recovery", async () => {
    const fixture = await createFixture();
    const completionError = new Error("complete unavailable");
    vi.mocked(fixture.gateway.complete).mockRejectedValue(completionError);
    const release = vi.spyOn(fixture.deps.registry, "release");

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.complete).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      ...RESULT,
    });
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(release).toHaveBeenCalledWith(`${USER_PS_ID}:${EPOCH}`);
    expect(fixture.deps.logger.warn).toHaveBeenCalledWith(
      {
        jobId: JOB_ID,
        stage: "complete",
        error: { name: "Error", message: "complete unavailable" },
        causes: [],
      },
      "Enclave job stage failed",
    );
  });

  it("uses the configured chain when the claim omits chainId", async () => {
    const fixture = await createFixture();
    delete fixture.job.chainId;

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.complete).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      ...RESULT,
    });
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.runtime.specs[0]?.env.CHAIN_ID).toBe(String(CHAIN_ID));
  });

  it("fails a Gateway job for a different sandbox chain", async () => {
    const fixture = await createFixture();
    fixture.job.chainId = 14_801;

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.fail).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      reason: "CHAIN_MISMATCH",
    });
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
    expect(fixture.runtime.specs).toHaveLength(0);
    expect(fixture.deps.logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        jobId: JOB_ID,
        error: expect.objectContaining({ name: "SandboxChainMismatchError" }),
      }),
      "Enclave job stage failed",
    );
  });

  it("forwards the configured storage API URL to the sandbox", async () => {
    const fixture = await createFixture();
    fixture.deps.storageApiUrl = "https://storage-dev.vana.org";

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.runtime.specs[0]?.env.STORAGE_API_URL).toBe(
      "https://storage-dev.vana.org",
    );
    expect(() =>
      assertSandboxEnv(fixture.runtime.specs[0]?.env ?? {}),
    ).not.toThrow();
  });

  it("injects the DRK env instead of the master signature for a v2 sealed secret", async () => {
    const fixture = await createFixture();
    const drk = new Uint8Array(32).fill(9);
    const capsule = { nonce: "a1".repeat(12), ct: "b2".repeat(81) };
    const delivery: DrkDelivery = {
      v: DRK_DELIVERY_VERSION,
      userPsId: USER_PS_ID,
      epoch: EPOCH,
      enclaveAddress: fixture.identity.enclaveAddress,
      ownerAddress: OWNER,
      drkId: drkId(drk),
      drk: `0x${"09".repeat(32)}`,
      streamRoot: "legacy-v1",
      issuedAt: 0,
      capsule,
    };
    fixture.identity.sealedEnvelope = await seal(
      createFakeDstackClient({ appId: APP_ID }),
      USER_PS_ID,
      EPOCH,
      encodeDrkSecret(delivery),
      2,
    );
    fixture.identity.sealedEnvelopeVersion = 2;

    await runJob(fixture.job, fixture.identity, fixture.deps);

    const env = fixture.runtime.specs[0]?.env ?? {};
    expect(env).toMatchObject({
      VANA_DRK: `0x${"09".repeat(32)}`,
      OWNER_ADDRESS: OWNER,
      VANA_STREAM_ROOT: "legacy-v1",
      VANA_DRK_ACTIVE: "1",
    });
    expect(JSON.parse(env.VANA_DRK_CAPSULE ?? "null")).toEqual(capsule);
    expect(env).not.toHaveProperty("VANA_MASTER_KEY_SIGNATURE");
    expect(() => assertSandboxEnv(env)).not.toThrow();
    expect(fixture.gateway.complete).toHaveBeenCalled();
  });

  it("forwards the configured result byte budget to the sandbox", async () => {
    const fixture = await createFixture();
    fixture.deps.jobResultMaxBytes = 12_345;

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.runtime.specs[0]?.env.JOB_RESULT_MAX_BYTES).toBe("12345");
  });

  it("passes the stream read settings to the sandbox", async () => {
    const fixture = await createFixture();
    fixture.deps.streamReads = {
      maxSourceBytes: 1_000,
      maxTotalBytes: 3_000,
      waitMs: 5_000,
    };

    await runJob(fixture.job, fixture.identity, fixture.deps);

    const env = fixture.runtime.specs[0]!.env;
    expect(env).toMatchObject({
      HOSTED_STREAM_READS: "true",
      HOSTED_STREAM_MAX_SOURCE_BYTES: "1000",
      HOSTED_STREAM_MAX_TOTAL_BYTES: "3000",
      HOSTED_STREAM_WAIT_MS: "5000",
    });
    expect(() => assertSandboxEnv(env)).not.toThrow();
  });

  it("awaits the configured work delay on the docker runtime path", async () => {
    const fixture = await createFixture();
    const sandboxPort = Number(new URL(sandboxOrigin).port);
    const docker: DockerClient = {
      run: vi.fn(async (command) =>
        command === "create" ? "container-id" : "",
      ),
      inspect: vi.fn().mockResolvedValue({
        running: true,
        hostPort: sandboxPort,
      }),
    };
    const runtime = createDockerRuntime({
      docker,
      runtimeHost: "127.0.0.1",
      health: async () => true,
    });
    fixture.deps.registry = createSandboxRegistry({ runtime });
    fixture.deps.workDelayMs = 120_000;
    let finishDelay: (() => void) | undefined;
    fixture.deps.sleep = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          finishDelay = resolve;
        }),
    );
    fixture.deps.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(RESULT), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );

    const running = runJob(fixture.job, fixture.identity, fixture.deps);
    await vi.waitFor(() =>
      expect(fixture.deps.sleep).toHaveBeenCalledWith(120_000),
    );

    expect(fixture.deps.fetch).not.toHaveBeenCalled();
    finishDelay?.();
    await running;
    expect(fixture.deps.fetch).toHaveBeenCalledOnce();
    expect(docker.run).toHaveBeenCalledWith(
      "create",
      expect.any(Array),
      undefined,
      expect.objectContaining({
        VANA_MASTER_KEY_SIGNATURE: expect.any(String),
        PS_ACCESS_TOKEN: expect.any(String),
        VERCEL_PROTECTION_BYPASS: "preview-secret",
      }),
    );
  });

  it("fails a request whose inner binding does not match the claim", async () => {
    const fixture = await createFixture();
    fixture.job.scope = "profile.other";

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.fail).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      reason: "REQUEST_INVALID",
    });
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });

  it("lets the lease lapse when the derived node identity mismatches", async () => {
    const fixture = await createFixture();
    fixture.identity.enclaveAddress = OWNER;

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
    expect(fixture.deps.logger.warn).toHaveBeenCalledOnce();
  });

  it("logs sandbox acquisition errors with their bounded cause chain", async () => {
    const fixture = await createFixture();
    const dockerError = new Error("docker create exited with code 125");
    const runtimeError = new Error("sandbox runtime failed", {
      cause: dockerError,
    });
    dockerError.cause = runtimeError;
    vi.spyOn(fixture.runtime, "start").mockRejectedValue(runtimeError);

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.deps.logger.warn).toHaveBeenCalledWith(
      {
        jobId: JOB_ID,
        stage: "sandbox-acquire",
        error: { name: "Error", message: "sandbox runtime failed" },
        causes: [
          { name: "Error", message: "docker create exited with code 125" },
        ],
      },
      "Enclave job stage failed",
    );
  });

  it("fails the job and releases the registry when sync is blocked as unregistered", async () => {
    const fixture = await createFixture();
    vi.spyOn(fixture.runtime, "start").mockRejectedValue(
      new SandboxSyncBlockedError(
        "unregistered",
        "registration is unavailable",
      ),
    );

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.fail).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      reason: "SANDBOX_SYNC_BLOCKED",
    });
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
    expect(fixture.deps.registry.activeCount()).toBe(0);
  });

  it("keeps registration check failures retryable", async () => {
    const fixture = await createFixture();
    vi.spyOn(fixture.runtime, "start").mockRejectedValue(
      new SandboxSyncBlockedError(
        "registration_check_failed",
        "registration is unavailable",
      ),
    );

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
    expect(fixture.deps.registry.activeCount()).toBe(0);
    expect(fixture.deps.logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({ jobId: JOB_ID, stage: "sandbox-acquire" }),
      "Enclave job stage failed",
    );
  });

  it("returns a node fault when sandbox creation is permanently unavailable", async () => {
    const fixture = await createFixture();
    vi.spyOn(fixture.runtime, "start").mockRejectedValue(
      new Error(
        "Docker create failed: range of CPUs is from 0.01 to 1.00, as there are only 1 CPUs available",
      ),
    );

    const result = await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(result).toBe("node-fault");
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
    expect(fixture.errorLog).toHaveBeenCalledWith(
      {
        jobId: JOB_ID,
        stage: "sandbox-acquire",
        error: {
          name: "Error",
          message:
            "Docker create failed: range of CPUs is from 0.01 to 1.00, as there are only 1 CPUs available",
        },
        causes: [],
      },
      "Sandbox node fault; draining agent",
    );
  });

  it("fails a request with invalid ciphertext", async () => {
    const fixture = await createFixture();
    const ciphertext = Buffer.from(fixture.job.requestCiphertext, "base64");
    ciphertext[ciphertext.length - 1] ^= TAMPER_BIT;
    fixture.job.requestCiphertext = ciphertext.toString("base64");

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.fail).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      reason: "REQUEST_INVALID",
    });
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });

  it("fails a non-retryable sandbox error with its code", async () => {
    sandboxStatus = 403;
    sandboxResponse = jobError("GRANT_REVOKED", false);
    const fixture = await createFixture();

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.fail).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      reason: "GRANT_REVOKED",
    });
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });

  it("relays an over-budget result failure to the Gateway", async () => {
    sandboxStatus = 413;
    sandboxResponse = jobError("RESULT_TOO_LARGE", false);
    const fixture = await createFixture();

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.fail).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      reason: "RESULT_TOO_LARGE",
    });
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });

  it("lets the lease lapse after a retryable sandbox error", async () => {
    sandboxStatus = 409;
    sandboxResponse = jobError("VERSION_MISMATCH", true);
    const fixture = await createFixture();

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });

  it("warns with exit state when the sandbox dies during execution", async () => {
    const fixture = await createFixture();
    fixture.deps.fetch = vi
      .fn()
      .mockRejectedValue(new TypeError("fetch failed"));
    fixture.runtime.inspect = vi.fn().mockResolvedValue({
      running: false,
      exitCode: 137,
      oomKilled: true,
      finishedAt: "2026-09-04T12:01:00.000Z",
    });

    await runJob(fixture.job, fixture.identity, fixture.deps);

    expect(fixture.runtime.inspect).toHaveBeenCalledOnce();
    expect(fixture.deps.logger.warn).toHaveBeenCalledWith(
      {
        jobId: JOB_ID,
        stage: "execute",
        reason: "sandbox-exited",
        exitCode: 137,
        oomKilled: true,
      },
      "Sandbox execution interrupted",
    );
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });

  it("heartbeats every lease third while execution is pending", async () => {
    vi.useFakeTimers();
    const fixture = await createFixture();
    let resolveFetch: ((response: Response) => void) | undefined;
    fixture.deps.fetch = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          resolveFetch = resolve;
        }),
    ) as typeof fetch;
    const running = runJob(fixture.job, fixture.identity, fixture.deps);
    await waitForExecute(fixture.deps.fetch);

    await vi.advanceTimersByTimeAsync(9_999);
    expect(fixture.gateway.heartbeat).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(fixture.gateway.heartbeat).toHaveBeenCalledWith(JOB_ID, {
      fencingToken: 1,
      leaseSeconds: 30,
    });

    resolveFetch?.(
      new Response(JSON.stringify(jobError("VERSION_MISMATCH", true)), {
        status: 409,
      }),
    );
    await running;
  });

  it("warns when the lease is lost during sandbox acquisition", async () => {
    vi.useFakeTimers();
    const fixture = await createFixture();
    let currentTime = NOW_MS;
    let startSignal: AbortSignal | undefined;
    fixture.job.claimExpiresAt = new Date(NOW_MS + 1_000).toISOString();
    fixture.deps.now = () => currentTime;
    fixture.runtime.start = vi.fn(
      (_spec, signal) =>
        new Promise<SandboxHandle>((_resolve, reject) => {
          startSignal = signal;
          signal?.addEventListener("abort", () => {
            reject(new DOMException("aborted", "AbortError"));
          });
        }),
    );

    const running = runJob(fixture.job, fixture.identity, fixture.deps);
    await vi.waitFor(() =>
      expect(fixture.runtime.start).toHaveBeenCalledOnce(),
    );
    currentTime += 1_000;
    await vi.advanceTimersByTimeAsync(1_000);
    await running;

    expect(startSignal?.aborted).toBe(true);
    expect(fixture.deps.logger.warn).toHaveBeenCalledWith(
      {
        jobId: JOB_ID,
        stage: "sandbox-acquire",
        elapsedMs: 1_000,
      },
      "Job lease lost",
    );
  });

  it("warns when the lease is lost during sandbox execution", async () => {
    vi.useFakeTimers();
    const fixture = await createFixture();
    let currentTime = NOW_MS;
    fixture.deps.now = () => currentTime;
    vi.mocked(fixture.gateway.heartbeat).mockRejectedValue(
      new LeaseLostError(),
    );
    fixture.deps.fetch = vi.fn((_input, init) => {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () =>
          reject(new Error("abort")),
        );
      });
    }) as typeof fetch;
    const running = runJob(fixture.job, fixture.identity, fixture.deps);
    await waitForExecute(fixture.deps.fetch);

    currentTime += 10_000;
    await vi.advanceTimersByTimeAsync(10_000);
    await running;

    expect(fixture.deps.logger.warn).toHaveBeenCalledWith(
      {
        jobId: JOB_ID,
        stage: "execute",
        reason: "lease-lost",
        elapsedMs: 10_000,
      },
      "Sandbox execution interrupted",
    );
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });

  it("aborts after heartbeat failures pass the confirmed lease deadline", async () => {
    vi.useFakeTimers();
    const fixture = await createFixture();
    let currentTime = NOW_MS;
    let resolveFetch: ((response: Response) => void) | undefined;
    const aborted = vi.fn();
    fixture.job.claimExpiresAt = new Date(NOW_MS + 15_000).toISOString();
    fixture.deps.now = () => currentTime;
    vi.mocked(fixture.gateway.heartbeat).mockRejectedValue(
      new Error("gateway unavailable"),
    );
    fixture.deps.fetch = vi.fn((_input, init) => {
      return new Promise<Response>((resolve, reject) => {
        resolveFetch = resolve;
        init?.signal?.addEventListener("abort", () => {
          aborted();
          reject(new Error("abort"));
        });
      });
    }) as typeof fetch;
    const running = runJob(fixture.job, fixture.identity, fixture.deps);
    await waitForExecute(fixture.deps.fetch);

    currentTime += 10_000;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(aborted).not.toHaveBeenCalled();

    currentTime += 10_000;
    await vi.advanceTimersByTimeAsync(10_000);
    resolveFetch?.(
      new Response(JSON.stringify(jobError("VERSION_MISMATCH", true)), {
        status: 409,
      }),
    );
    await running;

    expect(aborted).toHaveBeenCalledOnce();
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });

  it("aborts at the lease deadline while a heartbeat is still pending", async () => {
    vi.useFakeTimers();
    const fixture = await createFixture();
    let currentTime = NOW_MS;
    let rejectHeartbeat: ((error: Error) => void) | undefined;
    let resolveFetch: ((response: Response) => void) | undefined;
    const aborted = vi.fn();
    fixture.job.claimExpiresAt = new Date(NOW_MS + 15_000).toISOString();
    fixture.deps.now = () => currentTime;
    vi.mocked(fixture.gateway.heartbeat).mockImplementation(
      () =>
        new Promise((_resolve, reject) => {
          rejectHeartbeat = reject;
        }),
    );
    fixture.deps.fetch = vi.fn((_input, init) => {
      return new Promise<Response>((resolve, reject) => {
        resolveFetch = resolve;
        init?.signal?.addEventListener("abort", () => {
          aborted();
          reject(new Error("abort"));
        });
      });
    }) as typeof fetch;
    const running = runJob(fixture.job, fixture.identity, fixture.deps);
    await waitForExecute(fixture.deps.fetch);

    currentTime += 15_000;
    await vi.advanceTimersByTimeAsync(15_000);
    const abortsAtDeadline = aborted.mock.calls.length;

    rejectHeartbeat?.(new Error("heartbeat timeout"));
    resolveFetch?.(
      new Response(JSON.stringify(jobError("VERSION_MISMATCH", true)), {
        status: 409,
      }),
    );
    await running;

    expect(abortsAtDeadline).toBe(1);
    expect(fixture.deps.logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        stage: "execute",
        reason: "lease-lost",
        elapsedMs: 15_000,
      }),
      "Sandbox execution interrupted",
    );
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });

  it("uses a later successful heartbeat to extend the lease deadline", async () => {
    vi.useFakeTimers();
    const fixture = await createFixture();
    let currentTime = NOW_MS;
    let resolveFetch: ((response: Response) => void) | undefined;
    const aborted = vi.fn();
    fixture.job.claimExpiresAt = new Date(NOW_MS + 25_000).toISOString();
    fixture.deps.now = () => currentTime;
    vi.mocked(fixture.gateway.heartbeat)
      .mockRejectedValueOnce(new Error("gateway unavailable"))
      .mockResolvedValueOnce(
        fencedResponse(new Date(NOW_MS + 50_000).toISOString()),
      );
    fixture.deps.fetch = vi.fn((_input, init) => {
      return new Promise<Response>((resolve, reject) => {
        resolveFetch = resolve;
        init?.signal?.addEventListener("abort", () => {
          aborted();
          reject(new Error("abort"));
        });
      });
    }) as typeof fetch;
    const running = runJob(fixture.job, fixture.identity, fixture.deps);
    await waitForExecute(fixture.deps.fetch);

    currentTime += 10_000;
    await vi.advanceTimersByTimeAsync(10_000);
    currentTime += 10_000;
    await vi.advanceTimersByTimeAsync(10_000);
    currentTime += 5_000;
    await vi.advanceTimersByTimeAsync(5_000);
    expect(aborted).not.toHaveBeenCalled();

    resolveFetch?.(
      new Response(JSON.stringify(jobError("VERSION_MISMATCH", true)), {
        status: 409,
      }),
    );
    await running;

    expect(fixture.gateway.heartbeat).toHaveBeenCalledTimes(2);
    expect(fixture.gateway.fail).not.toHaveBeenCalled();
    expect(fixture.gateway.complete).not.toHaveBeenCalled();
  });
});

describe("prewarmSandbox", () => {
  function prewarmDeps(deps: RunJobDeps): PrewarmDeps {
    return deps;
  }

  it("acquires and releases the job sandbox with the requested scope", async () => {
    const fixture = await createFixture();
    const acquire = vi.spyOn(fixture.deps.registry, "acquire");
    const release = vi.spyOn(fixture.deps.registry, "release");

    await prewarmSandbox(
      fixture.identity,
      fixture.request.request.scope,
      prewarmDeps(fixture.deps),
    );

    expect(acquire).toHaveBeenCalledOnce();
    expect(acquire.mock.calls[0]?.[2]).toBeUndefined();
    expect(release).toHaveBeenCalledOnce();
    expect(release).toHaveBeenCalledWith(`${USER_PS_ID}:${EPOCH}`);
    expect(fixture.runtime.specs).toHaveLength(1);
    expect(fixture.runtime.specs[0]).toMatchObject({
      userPsId: USER_PS_ID,
      epoch: EPOCH,
      image: "personal-server:test",
      env: {
        PS_HYDRATE_SCOPES: "profile.email",
      },
    });
    for (const milestone of ["healthy", "synced"]) {
      expect(fixture.deps.logger.info).toHaveBeenCalledWith(
        expect.objectContaining({
          stage: "sandbox-acquire",
          event: "prewarm",
          milestone,
          userPsId: USER_PS_ID,
          epoch: EPOCH,
          scope: "profile.email",
          elapsedMs: 0,
        }),
        "Sandbox acquisition progress",
      );
    }
  });

  it("derives sandbox identity instead of trusting caller-supplied keys", async () => {
    const fixture = await createFixture();
    const expectedAddress = fixture.identity.enclaveAddress;
    const expectedPublicKey = fixture.identity.enclavePublicKey;
    fixture.identity.enclaveAddress = `0x${"88".repeat(20)}`;
    fixture.identity.enclavePublicKey = `0x04${"99".repeat(64)}`;

    await prewarmSandbox(
      fixture.identity,
      fixture.request.request.scope,
      prewarmDeps(fixture.deps),
    );

    expect(fixture.runtime.specs[0]?.env).toMatchObject({
      PS_SERVER_ADDRESS: expectedAddress,
      PS_SERVER_PUBLIC_KEY: expectedPublicKey,
    });
  });

  it("joins an in-flight job acquire for the same owner", async () => {
    const fixture = await createFixture();
    let startSandbox!: () => void;
    fixture.runtime.startGate = new Promise<void>((resolve) => {
      startSandbox = resolve;
    });
    const acquire = vi.spyOn(fixture.deps.registry, "acquire");
    const prewarming = prewarmSandbox(
      fixture.identity,
      fixture.request.request.scope,
      prewarmDeps(fixture.deps),
    );
    await vi.waitFor(() => expect(fixture.runtime.specs).toHaveLength(1));

    const running = runJob(fixture.job, fixture.identity, fixture.deps);
    await vi.waitFor(() => expect(acquire).toHaveBeenCalledTimes(2));
    expect(fixture.runtime.specs).toHaveLength(1);

    startSandbox();
    await Promise.all([prewarming, running]);
    expect(fixture.runtime.specs).toHaveLength(1);
  });

  it("swallows and warns when sandbox acquisition fails", async () => {
    const fixture = await createFixture();
    const stop = vi.spyOn(fixture.runtime, "stop");
    const registry = createSandboxRegistry({
      runtime: fixture.runtime,
      max: 1,
      idleTtlMs: 60_000,
    });
    await registry.acquire("running-job", (accessToken) => ({
      userPsId: USER_PS_ID,
      epoch: EPOCH,
      image: "personal-server:test",
      env: { PS_ACCESS_TOKEN: accessToken },
    }));
    fixture.deps.registry = registry;

    await expect(
      prewarmSandbox(
        fixture.identity,
        fixture.request.request.scope,
        prewarmDeps(fixture.deps),
      ),
    ).resolves.toBeUndefined();

    expect(fixture.deps.logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        stage: "prewarm",
        userPsId: USER_PS_ID,
        epoch: EPOCH,
        scope: "profile.email",
        error: expect.objectContaining({ name: "SandboxCapacityError" }),
      }),
      expect.any(String),
    );
    expect(fixture.runtime.specs).toHaveLength(1);
    expect(stop).not.toHaveBeenCalled();
    registry.release("running-job");
  });

  it("releases an acquired sandbox when later prewarm work fails", async () => {
    const fixture = await createFixture();
    const release = vi.spyOn(fixture.deps.registry, "release");
    vi.mocked(fixture.deps.logger.info).mockImplementation((context) => {
      if (context.milestone === "healthy") {
        throw new Error("progress logger unavailable");
      }
    });

    await expect(
      prewarmSandbox(
        fixture.identity,
        fixture.request.request.scope,
        prewarmDeps(fixture.deps),
      ),
    ).resolves.toBeUndefined();

    expect(release).toHaveBeenCalledOnce();
    expect(release).toHaveBeenCalledWith(`${USER_PS_ID}:${EPOCH}`);
  });
});

it("refuses an expired fleet assignment before decrypting a claimed job", async () => {
  const f = await createFixture();
  const derive = vi.spyOn(f.client, "deriveKey");
  await expect(
    runJob(f.job, f.identity, {
      ...f.deps,
      assertAssignment: () => {
        throw new Error("stale placement");
      },
    }),
  ).rejects.toThrow("stale placement");
  expect(derive).not.toHaveBeenCalled();
  expect(f.runtime.specs).toHaveLength(0);
  expect(f.gateway.complete).not.toHaveBeenCalled();
});

it("does not commit a sandbox result returned after fleet lease abort", async () => {
  const f = await createFixture();
  const controller = new AbortController();
  await runJob(f.job, f.identity, {
    ...f.deps,
    assignmentSignal: controller.signal,
    fetch: vi.fn(async () => {
      controller.abort();
      return Response.json(RESULT);
    }),
  });
  expect(f.gateway.complete).not.toHaveBeenCalled();
});
