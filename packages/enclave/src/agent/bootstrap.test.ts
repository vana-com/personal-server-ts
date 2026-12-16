import os from "node:os";
import { agentConfigFromEnv, resolveSandboxAgentUrl } from "./bootstrap.js";

const TAGGED_IMAGE = "personal-server:test";
const DIGEST_IMAGE = `personal-server@sha256:${"a".repeat(64)}`;
const IMAGE_ID = `sha256:${"b".repeat(64)}`;
const MAINNET_CHAIN_ID = 1480;
const MOKSHA_CHAIN_ID = 14800;
const DATA_REGISTRY = "0x1111111111111111111111111111111111111111";
const DATA_PORTABILITY_SERVER = "0x2222222222222222222222222222222222222222";
const DATA_PORTABILITY_GRANTEES = "0x3333333333333333333333333333333333333333";
const DATA_PORTABILITY_PERMISSIONS =
  "0x4444444444444444444444444444444444444444";

describe("agentConfigFromEnv", () => {
  it("rejects unsigned fleet configuration before runtime startup", () => {
    expect(() =>
      agentConfigFromEnv({
        DSTACK_FAKE: "1",
        ENCLAVE_AGENT_SECRET: "unsigned-agent-secret",
        FLEET_ENABLED: "true",
      }),
    ).toThrow(/signed|authenticated/i);
  });

  it("boots the fake with the default app id", async () => {
    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "x",
    });

    expect(config.host).toBe("127.0.0.1");
    expect(config.port).toBe(8787);
    expect(config.secret).toBe("x");
    expect(config.jobs).toBeUndefined();
    await expect(config.client.info()).resolves.toMatchObject({
      appId: expect.stringMatching(/^[0-9a-f]{40}$/),
    });
  });

  it("rejects a missing secret", () => {
    expect(() => agentConfigFromEnv({ DSTACK_FAKE: "1" })).toThrow(
      "ENCLAVE_AGENT_SECRET is required",
    );
  });

  it("rejects an invalid port", () => {
    expect(() =>
      agentConfigFromEnv({
        DSTACK_FAKE: "1",
        ENCLAVE_AGENT_PORT: "invalid",
        ENCLAVE_AGENT_SECRET: "x",
      }),
    ).toThrow("ENCLAVE_AGENT_PORT must be an integer from 1 to 65535");
  });

  it("parses the fake jobs profile and numeric overrides", () => {
    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "https://gateway.example",
      NODE_ID: "node-1",
      NODE_SECRET: "node-secret",
      PS_IMAGE: TAGGED_IMAGE,
      SANDBOX_RUNTIME: "fake",
      SANDBOX_AGENT_URL: "http://127.0.0.1:9876",
      SANDBOX_FAKE_ROOT: "/tmp/sandboxes",
      PS_ENTRY: "/tmp/server.js",
      SANDBOX_MAX: "4",
      SANDBOX_IDLE_TTL_SECONDS: "9",
      SANDBOX_MEMORY: "768m",
      SANDBOX_CPUS: "1.5",
      SANDBOX_PIDS_LIMIT: "128",
      LEASE_SECONDS: "60",
      SANDBOX_SYNC: "disabled",
      WORK_DELAY_MS: "250",
      JOB_RESULT_MAX_BYTES: "123456",
      SANDBOX_DEBUG: "1",
      VERCEL_PROTECTION_BYPASS: "preview-secret",
      STORAGE_API_URL: "https://storage-dev.vana.org",
      CHAIN_ID: String(MAINNET_CHAIN_ID),
      DATA_REGISTRY_CONTRACT: DATA_REGISTRY,
      DATA_PORTABILITY_SERVER_CONTRACT: DATA_PORTABILITY_SERVER,
      DATA_PORTABILITY_GRANTEES_CONTRACT: DATA_PORTABILITY_GRANTEES,
      DATA_PORTABILITY_PERMISSIONS_CONTRACT: DATA_PORTABILITY_PERMISSIONS,
    });

    expect(config.jobs).toEqual({
      gatewayUrl: "https://gateway.example",
      nodeId: "node-1",
      nodeSecret: "node-secret",
      runtime: "fake",
      sandboxAgentUrl: "http://127.0.0.1:9876",
      image: TAGGED_IMAGE,
      sandboxMax: 4,
      idleTtlMs: 9_000,
      sandboxMemory: "768m",
      sandboxDataSize: "256m",
      sandboxCpus: "1.5",
      sandboxPidsLimit: 128,
      leaseSeconds: 60,
      dockerHost: "tcp://sandbox-runtime:2375",
      psEntry: "/tmp/server.js",
      fakeRoot: "/tmp/sandboxes",
      sync: "disabled",
      workDelayMs: 250,
      jobResultMaxBytes: 123_456,
      sandboxDebug: true,
      gatewayBypassSecret: "preview-secret",
      storageApiUrl: "https://storage-dev.vana.org",
      chainId: MAINNET_CHAIN_ID,
      contracts: {
        dataRegistry: DATA_REGISTRY,
        dataPortabilityServer: DATA_PORTABILITY_SERVER,
        dataPortabilityGrantees: DATA_PORTABILITY_GRANTEES,
        dataPortabilityPermissions: DATA_PORTABILITY_PERMISSIONS,
      },
    });
  });

  it("turns stream reads on only when asked, and checks their limits", () => {
    const streamReads = (env: NodeJS.ProcessEnv) =>
      agentConfigFromEnv({
        DSTACK_FAKE: "1",
        ENCLAVE_AGENT_SECRET: "agent-secret",
        GATEWAY_URL: "https://gateway.example",
        NODE_ID: "node-1",
        NODE_SECRET: "node-secret",
        PS_IMAGE: TAGGED_IMAGE,
        SANDBOX_RUNTIME: "fake",
        ...env,
      }).jobs?.streamReads;
    expect(streamReads({})).toBeUndefined();
    // A compose file passes an unset variable as an empty string.
    expect(
      streamReads({ HOSTED_STREAM_READS: "", HOSTED_STREAM_WAIT_MS: "" }),
    ).toBeUndefined();
    expect(streamReads({ HOSTED_STREAM_READS: "true" })).toEqual({
      maxSourceBytes: 25 * 1024 * 1024,
      maxTotalBytes: 50 * 1024 * 1024,
      waitMs: 20_000,
    });
    expect(
      streamReads({
        HOSTED_STREAM_READS: "true",
        HOSTED_STREAM_MAX_SOURCE_BYTES: "1000",
        HOSTED_STREAM_MAX_TOTAL_BYTES: "3000",
        HOSTED_STREAM_WAIT_MS: "5000",
      }),
    ).toEqual({ maxSourceBytes: 1_000, maxTotalBytes: 3_000, waitMs: 5_000 });
    expect(() => streamReads({ HOSTED_STREAM_READS: "yes" })).toThrow(
      "HOSTED_STREAM_READS",
    );
    expect(() => streamReads({ HOSTED_STREAM_WAIT_MS: "30000" })).toThrow(
      "HOSTED_STREAM_WAIT_MS",
    );
  });

  it("defaults Moksha jobs to the development storage API", () => {
    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "https://gateway.example",
      NODE_ID: "node-1",
      NODE_SECRET: "node-secret",
      PS_IMAGE: TAGGED_IMAGE,
      SANDBOX_RUNTIME: "fake",
    });

    expect(config.jobs).toMatchObject({
      chainId: MOKSHA_CHAIN_ID,
      storageApiUrl: "https://storage-dev.vana.org",
    });
  });

  it("defaults mainnet jobs to the production storage API", () => {
    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "https://gateway.example",
      NODE_ID: "node-1",
      NODE_SECRET: "node-secret",
      PS_IMAGE: TAGGED_IMAGE,
      SANDBOX_RUNTIME: "fake",
      CHAIN_ID: String(MAINNET_CHAIN_ID),
    });

    expect(config.jobs).toMatchObject({
      chainId: MAINNET_CHAIN_ID,
      storageApiUrl: "https://storage.vana.org",
    });
  });

  it.each(["http://storage.example", "storage.example"])(
    "rejects invalid STORAGE_API_URL %s",
    (storageApiUrl) => {
      expect(() =>
        agentConfigFromEnv({
          DSTACK_FAKE: "1",
          ENCLAVE_AGENT_SECRET: "agent-secret",
          GATEWAY_URL: "https://gateway.example",
          NODE_ID: "node-1",
          NODE_SECRET: "node-secret",
          PS_IMAGE: TAGGED_IMAGE,
          SANDBOX_RUNTIME: "fake",
          STORAGE_API_URL: storageApiUrl,
        }),
      ).toThrow("STORAGE_API_URL");
    },
  );

  it.each(["fake", "docker"] as const)(
    "warns when an artificial work delay is enabled for the %s runtime",
    (runtime) => {
      const consoleError = vi
        .spyOn(console, "error")
        .mockImplementation(() => undefined);

      agentConfigFromEnv({
        DSTACK_FAKE: "1",
        ENCLAVE_AGENT_SECRET: "agent-secret",
        GATEWAY_URL: "https://gateway.example",
        NODE_ID: "node-1",
        NODE_SECRET: "node-secret",
        PS_IMAGE: runtime === "docker" ? DIGEST_IMAGE : TAGGED_IMAGE,
        SANDBOX_RUNTIME: runtime,
        WORK_DELAY_MS: "120000",
      });

      expect(consoleError).toHaveBeenCalledWith({
        level: "warn",
        workDelayMs: 120_000,
        message:
          "WORK_DELAY_MS=120000ms is set — this node artificially delays every job; do not use in production",
      });
      consoleError.mockRestore();
    },
  );

  it("stays identity-only when the jobs credentials are incomplete", () => {
    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "https://gateway.example",
      NODE_ID: "node-1",
    });

    expect(config.jobs).toBeUndefined();
  });

  it("uses the production jobs defaults", () => {
    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "https://gateway.example",
      NODE_ID: "node-1",
      NODE_SECRET: "node-secret",
      PS_IMAGE: DIGEST_IMAGE,
    });

    expect(config.jobs).toMatchObject({
      runtime: "docker",
      sandboxMax: 20,
      idleTtlMs: 600_000,
      leaseSeconds: 30,
      dockerHost: "tcp://sandbox-runtime:2375",
      sync: "enabled",
      workDelayMs: 0,
      jobResultMaxBytes: 64 * 1024 * 1024,
      sandboxMemory: "512m",
      sandboxCpus: "2",
      sandboxPidsLimit: 256,
      sandboxDebug: false,
    });
  });

  it("resolves the sandbox agent URL through the Docker host route", async () => {
    const routeAddress = vi.fn().mockResolvedValue("172.19.0.3");

    await expect(
      resolveSandboxAgentUrl(
        {
          dockerHost: "tcp://sandbox-runtime:2375",
          agentPort: 8787,
        },
        { routeAddress },
      ),
    ).resolves.toBe("http://172.19.0.3:8787");
    expect(routeAddress).toHaveBeenCalledWith("sandbox-runtime", 2375);
  });

  it("keeps an explicit sandbox agent URL override", async () => {
    const routeAddress = vi.fn();

    await expect(
      resolveSandboxAgentUrl(
        {
          override: "http://127.0.0.1:9876",
          dockerHost: "tcp://sandbox-runtime:2375",
          agentPort: 8787,
        },
        { routeAddress },
      ),
    ).resolves.toBe("http://127.0.0.1:9876");
    expect(routeAddress).not.toHaveBeenCalled();
  });

  it("clamps the default sandbox CPUs to the host", () => {
    const availableParallelism = vi
      .spyOn(os, "availableParallelism")
      .mockReturnValue(1);
    const consoleError = vi
      .spyOn(console, "error")
      .mockImplementation(() => undefined);

    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "https://gateway.example",
      NODE_ID: "node-1",
      NODE_SECRET: "node-secret",
      PS_IMAGE: DIGEST_IMAGE,
    });

    expect(config.jobs?.sandboxCpus).toBe("1");
    expect(consoleError).toHaveBeenCalledWith({
      level: "warn",
      configured: 2,
      host: 1,
      effective: 1,
      message: "SANDBOX_CPUS exceeds host capacity; clamping",
    });
    availableParallelism.mockRestore();
    consoleError.mockRestore();
  });

  it("keeps an explicit sandbox CPU limit within the host", () => {
    const availableParallelism = vi
      .spyOn(os, "availableParallelism")
      .mockReturnValue(2);
    const consoleError = vi
      .spyOn(console, "error")
      .mockImplementation(() => undefined);

    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "https://gateway.example",
      NODE_ID: "node-1",
      NODE_SECRET: "node-secret",
      PS_IMAGE: DIGEST_IMAGE,
      SANDBOX_CPUS: "1.5",
    });

    expect(config.jobs?.sandboxCpus).toBe("1.5");
    expect(consoleError).not.toHaveBeenCalled();
    availableParallelism.mockRestore();
    consoleError.mockRestore();
  });

  it("accepts a Docker image id for the docker runtime", () => {
    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "https://gateway.example",
      NODE_ID: "node-1",
      NODE_SECRET: "node-secret",
      PS_IMAGE: IMAGE_ID,
    });

    expect(config.jobs).toMatchObject({
      runtime: "docker",
      image: IMAGE_ID,
    });
  });

  it("rejects a tagged image for the docker runtime", () => {
    expect(() =>
      agentConfigFromEnv({
        DSTACK_FAKE: "1",
        ENCLAVE_AGENT_SECRET: "agent-secret",
        GATEWAY_URL: "https://gateway.example",
        NODE_ID: "node-1",
        NODE_SECRET: "node-secret",
        PS_IMAGE: TAGGED_IMAGE,
      }),
    ).toThrow(
      "PS_IMAGE must be a sha256 digest (name@sha256:<64 hex>) or a Docker image id (sha256:<64 hex>) for the docker runtime",
    );
  });

  it("rejects a malformed Docker image id", () => {
    expect(() =>
      agentConfigFromEnv({
        DSTACK_FAKE: "1",
        ENCLAVE_AGENT_SECRET: "agent-secret",
        GATEWAY_URL: "https://gateway.example",
        NODE_ID: "node-1",
        NODE_SECRET: "node-secret",
        PS_IMAGE: "sha256:short",
      }),
    ).toThrow(
      "PS_IMAGE must be a sha256 digest (name@sha256:<64 hex>) or a Docker image id (sha256:<64 hex>) for the docker runtime",
    );
  });

  it("rejects an insecure gateway URL for the docker runtime", () => {
    expect(() =>
      agentConfigFromEnv({
        DSTACK_FAKE: "1",
        ENCLAVE_AGENT_SECRET: "agent-secret",
        GATEWAY_URL: "http://gateway.example",
        NODE_ID: "node-1",
        NODE_SECRET: "node-secret",
        PS_IMAGE: DIGEST_IMAGE,
      }),
    ).toThrow("GATEWAY_URL must use https for the docker runtime");
  });

  it("accepts a tagged image and http gateway for the fake runtime", () => {
    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "http://gateway.example",
      NODE_ID: "node-1",
      NODE_SECRET: "node-secret",
      PS_IMAGE: TAGGED_IMAGE,
      SANDBOX_RUNTIME: "fake",
    });

    expect(config.jobs).toMatchObject({
      gatewayUrl: "http://gateway.example",
      image: TAGGED_IMAGE,
      runtime: "fake",
    });
  });

  it("accepts an explicit sandbox data tmpfs size", () => {
    const config = agentConfigFromEnv({
      DSTACK_FAKE: "1",
      ENCLAVE_AGENT_SECRET: "agent-secret",
      GATEWAY_URL: "https://gateway.example",
      NODE_ID: "node-1",
      NODE_SECRET: "node-secret",
      PS_IMAGE: TAGGED_IMAGE,
      SANDBOX_RUNTIME: "fake",
      SANDBOX_MAX: "4",
      SANDBOX_DATA_SIZE: "192m",
    });

    expect(config.jobs).toMatchObject({
      sandboxMax: 4,
      sandboxDataSize: "192m",
    });
  });

  it.each([
    ["SANDBOX_RUNTIME", "invalid", "SANDBOX_RUNTIME"],
    ["SANDBOX_MAX", "0", "SANDBOX_MAX"],
    ["SANDBOX_MEMORY", "unlimited", "SANDBOX_MEMORY"],
    ["SANDBOX_DATA_SIZE", "half", "SANDBOX_DATA_SIZE"],
    ["SANDBOX_CPUS", "0", "SANDBOX_CPUS"],
    ["SANDBOX_PIDS_LIMIT", "0", "SANDBOX_PIDS_LIMIT"],
    ["LEASE_SECONDS", "301", "LEASE_SECONDS"],
    ["SANDBOX_SYNC", "sometimes", "SANDBOX_SYNC"],
    ["CHAIN_ID", "1", "CHAIN_ID"],
  ])("names %s in validation errors", (name, value, expected) => {
    expect(() =>
      agentConfigFromEnv({
        DSTACK_FAKE: "1",
        ENCLAVE_AGENT_SECRET: "agent-secret",
        GATEWAY_URL: "https://gateway.example",
        NODE_ID: "node-1",
        NODE_SECRET: "node-secret",
        PS_IMAGE: TAGGED_IMAGE,
        [name]: value,
      }),
    ).toThrow(expected);
  });
});
