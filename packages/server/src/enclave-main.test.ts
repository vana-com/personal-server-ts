import { privateKeyToAccount } from "viem/accounts";
import { MASTER_KEY_MESSAGE } from "@opendatalabs/vana-sdk/node";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readEnclaveEnv, runEnclaveMain } from "./enclave-main.js";

const serviceMocks = vi.hoisted(() => ({
  createPublicOnlyAccount: vi.fn().mockReturnValue({}),
  createServer: vi.fn(),
  listenHttpServer: vi.fn(),
  loadConfig: vi.fn(),
}));

import type * as CoreKeys from "@opendatalabs/personal-server-ts-core/keys";

vi.mock(
  "@opendatalabs/personal-server-ts-core/keys",
  async (importOriginal) => ({
    ...(await importOriginal<typeof CoreKeys>()),
    createPublicOnlyAccount: serviceMocks.createPublicOnlyAccount,
  }),
);
vi.mock("./bootstrap.js", () => ({ createServer: serviceMocks.createServer }));
vi.mock("./config/index.js", () => ({ loadConfig: serviceMocks.loadConfig }));
vi.mock("./listen.js", () => ({
  listenHttpServer: serviceMocks.listenHttpServer,
}));

const MASTER_SIGNATURE = await privateKeyToAccount(
  `0x${"11".repeat(32)}`,
).signMessage({ message: MASTER_KEY_MESSAGE });
const SERVER_ADDRESS = "0x2222222222222222222222222222222222222222";
const SERVER_PUBLIC_KEY = `0x04${"33".repeat(64)}`;
const AGENT_URL = "http://agent:8787";
const DRK = `0x${"0f".repeat(32)}`;
const DRK_OWNER = privateKeyToAccount(`0x${"55".repeat(32)}`).address;

function prepareEnclaveRun() {
  const config = ServerConfigSchema.parse({});
  const context = {
    app: { fetch: vi.fn() },
    logger: { info: vi.fn() },
    startBackgroundServices: vi.fn(),
    cleanup: vi.fn(),
  };
  serviceMocks.loadConfig.mockResolvedValue(config);
  serviceMocks.createServer.mockResolvedValue(context);
  serviceMocks.listenHttpServer.mockResolvedValue({ close: vi.fn() });
  vi.spyOn(process, "on").mockImplementation(() => process);
  vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", MASTER_SIGNATURE);
  vi.stubEnv("PS_ACCESS_TOKEN", "sandbox-token");
  vi.stubEnv("PS_SERVER_ADDRESS", SERVER_ADDRESS);
  vi.stubEnv("PS_SERVER_PUBLIC_KEY", SERVER_PUBLIC_KEY);
  vi.stubEnv("ENCLAVE_AGENT_URL", AGENT_URL);

  return config;
}

describe("readEnclaveEnv", () => {
  const originalOwnerKey = process.env.VANA_OWNER_PRIVATE_KEY;

  afterEach(() => {
    vi.clearAllMocks();
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();

    if (originalOwnerKey === undefined) {
      delete process.env.VANA_OWNER_PRIVATE_KEY;
      return;
    }

    process.env.VANA_OWNER_PRIVATE_KEY = originalOwnerKey;
  });

  it("consumes the master signature and reads the public identity", () => {
    const env: NodeJS.ProcessEnv = {
      VANA_MASTER_KEY_SIGNATURE: MASTER_SIGNATURE,
      PS_ACCESS_TOKEN: "sandbox-token",
      PS_SERVER_ADDRESS: SERVER_ADDRESS,
      PS_SERVER_PUBLIC_KEY: SERVER_PUBLIC_KEY,
      ENCLAVE_AGENT_URL: AGENT_URL,
    };

    const result = readEnclaveEnv(env);

    expect(result).toEqual({
      ownerSignature: MASTER_SIGNATURE,
      accessToken: "sandbox-token",
      serverAddress: SERVER_ADDRESS,
      serverPublicKey: SERVER_PUBLIC_KEY,
      agentUrl: AGENT_URL,
    });
    expect(env.VANA_MASTER_KEY_SIGNATURE).toBeUndefined();
  });

  it("consumes a DRK delivery: the DRK and capsule leave the environment", () => {
    const capsule = JSON.stringify({
      nonce: "a1".repeat(12),
      ct: "cd".repeat(81),
    });
    const env: NodeJS.ProcessEnv = {
      VANA_DRK: DRK,
      VANA_DRK_CAPSULE: capsule,
      OWNER_ADDRESS: DRK_OWNER,
      VANA_STREAM_ROOT: "legacy-v1",
      VANA_DRK_ACTIVE: "1",
      PS_ACCESS_TOKEN: "sandbox-token",
      PS_SERVER_ADDRESS: SERVER_ADDRESS,
      PS_SERVER_PUBLIC_KEY: SERVER_PUBLIC_KEY,
      ENCLAVE_AGENT_URL: AGENT_URL,
    };

    const result = readEnclaveEnv(env);

    expect(result).toEqual({
      ownerDrk: {
        drk: DRK,
        ownerAddress: DRK_OWNER,
        capsule: JSON.parse(capsule),
        streamRoot: "legacy-v1",
        active: true,
      },
      accessToken: "sandbox-token",
      serverAddress: SERVER_ADDRESS,
      serverPublicKey: SERVER_PUBLIC_KEY,
      agentUrl: AGENT_URL,
    });
    expect(env.VANA_DRK).toBeUndefined();
    expect(env.VANA_DRK_CAPSULE).toBeUndefined();
  });

  it("requires a DRK with its owner or a master signature", () => {
    const base: NodeJS.ProcessEnv = {
      PS_ACCESS_TOKEN: "sandbox-token",
      PS_SERVER_ADDRESS: SERVER_ADDRESS,
      PS_SERVER_PUBLIC_KEY: SERVER_PUBLIC_KEY,
      ENCLAVE_AGENT_URL: AGENT_URL,
    };
    const message =
      "VANA_DRK with OWNER_ADDRESS, or VANA_MASTER_KEY_SIGNATURE, is required in enclave profile";
    expect(() => readEnclaveEnv({ ...base })).toThrow(message);
    expect(() => readEnclaveEnv({ ...base, VANA_DRK: DRK })).toThrow(message);
  });

  it("boots the server on the DRK with the owner from OWNER_ADDRESS", async () => {
    prepareEnclaveRun();
    vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", "");
    vi.stubEnv("VANA_DRK", DRK);
    vi.stubEnv("OWNER_ADDRESS", DRK_OWNER);
    vi.stubEnv("VANA_DRK_ACTIVE", "1");

    await runEnclaveMain();

    const options = serviceMocks.createServer.mock.calls.at(-1)![1];
    expect(options.ownerDrk).toEqual({
      drk: DRK,
      ownerAddress: DRK_OWNER,
      active: true,
    });
    expect(options.ownerSignature).toBeUndefined();
    expect(options.additionsWriter.storageAdapter.urlForKey("k")).toContain(
      `/blobs/${DRK_OWNER.toLowerCase()}/k`,
    );
    expect(process.env.VANA_DRK).toBeUndefined();
  });

  it("refuses an owner private key", () => {
    const env: NodeJS.ProcessEnv = {
      VANA_OWNER_PRIVATE_KEY: `0x${"44".repeat(32)}`,
    };

    expect(() => readEnclaveEnv(env)).toThrow(
      "VANA_OWNER_PRIVATE_KEY is forbidden in enclave profile",
    );
  });

  it.each([
    ["true", true],
    ["false", false],
  ])(
    "sets sync enabled to %s from the sandbox environment",
    async (value, expected) => {
      const config = ServerConfigSchema.parse({});
      const context = {
        app: { fetch: vi.fn() },
        logger: { info: vi.fn() },
        startBackgroundServices: vi.fn(),
        cleanup: vi.fn(),
      };
      serviceMocks.loadConfig.mockResolvedValue(config);
      serviceMocks.createServer.mockResolvedValue(context);
      serviceMocks.listenHttpServer.mockResolvedValue({ close: vi.fn() });
      vi.spyOn(process, "on").mockImplementation(() => process);
      vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", MASTER_SIGNATURE);
      vi.stubEnv("PS_ACCESS_TOKEN", "sandbox-token");
      vi.stubEnv("PS_SERVER_ADDRESS", SERVER_ADDRESS);
      vi.stubEnv("PS_SERVER_PUBLIC_KEY", SERVER_PUBLIC_KEY);
      vi.stubEnv("ENCLAVE_AGENT_URL", AGENT_URL);
      vi.stubEnv("SYNC_ENABLED", value);

      await runEnclaveMain();

      expect(config.sync.enabled).toBe(expected);
    },
  );

  it("passes requested hydration scopes into server creation", async () => {
    const config = prepareEnclaveRun();
    vi.stubEnv("PS_HYDRATE_SCOPES", "chatgpt.conversations");

    await runEnclaveMain();

    expect(serviceMocks.createServer).toHaveBeenCalledWith(
      config,
      expect.objectContaining({
        hydrateScopes: ["chatgpt.conversations"],
      }),
    );
  });

  it("hands server creation the agent's storage read signer", async () => {
    const config = prepareEnclaveRun();
    const requestFetch = vi
      .fn()
      .mockResolvedValue(Response.json({ authorization: "Web3Signed claim" }));
    vi.stubGlobal("fetch", requestFetch);

    await runEnclaveMain();

    const options = serviceMocks.createServer.mock.calls.at(-1)?.[1];
    const url = `https://storage-dev.vana.org/v1/chains/14800/blobs/owner/s/1`;
    await expect(
      options.storageReadAuthorizer({ method: "HEAD", url }),
    ).resolves.toBe("Web3Signed claim");
    const [endpoint, init] = requestFetch.mock.calls[0]!;
    expect(endpoint).toBe(`${AGENT_URL}/agent/v1/storage/reads/sign`);
    expect(init.headers).toMatchObject({
      Authorization: "Bearer sandbox-token",
    });
    expect(JSON.parse(init.body)).toEqual({
      owner: expect.stringMatching(/^0x[0-9a-fA-F]{40}$/),
      chainId: config.gateway.chainId,
      method: "HEAD",
      uri: "/v1/chains/14800/blobs/owner/s/1",
    });
    requestFetch.mockResolvedValueOnce(new Response(null, { status: 403 }));
    await expect(
      options.storageReadAuthorizer({ method: "GET", url }),
    ).rejects.toThrow("Storage read signing refused (403)");
  });

  it("uses the sandbox gateway and adds preview bypass only for its origin", async () => {
    const config = ServerConfigSchema.parse({});
    const context = {
      app: { fetch: vi.fn() },
      logger: { info: vi.fn() },
      startBackgroundServices: vi.fn(),
      cleanup: vi.fn(),
    };
    const requestFetch = vi.fn().mockResolvedValue(new Response());
    serviceMocks.loadConfig.mockResolvedValue(config);
    serviceMocks.createServer.mockResolvedValue(context);
    serviceMocks.listenHttpServer.mockResolvedValue({ close: vi.fn() });
    vi.spyOn(process, "on").mockImplementation(() => process);
    vi.stubGlobal("fetch", requestFetch);
    vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", MASTER_SIGNATURE);
    vi.stubEnv("PS_ACCESS_TOKEN", "sandbox-token");
    vi.stubEnv("PS_SERVER_ADDRESS", SERVER_ADDRESS);
    vi.stubEnv("PS_SERVER_PUBLIC_KEY", SERVER_PUBLIC_KEY);
    vi.stubEnv("ENCLAVE_AGENT_URL", AGENT_URL);
    vi.stubEnv("GATEWAY_URL", "https://preview.example/base");
    vi.stubEnv("VERCEL_PROTECTION_BYPASS", "preview-secret");

    await runEnclaveMain();
    await fetch("https://preview.example/v1/data", {
      headers: { Accept: "application/json" },
    });
    await fetch("https://storage.example/file");

    expect(config.gateway.url).toBe("https://preview.example/base");
    expect(requestFetch).toHaveBeenNthCalledWith(
      1,
      "https://preview.example/v1/data",
      expect.objectContaining({ headers: expect.any(Headers) }),
    );
    const protectedHeaders = new Headers(
      requestFetch.mock.calls[0]?.[1]?.headers,
    );
    expect(protectedHeaders.get("accept")).toBe("application/json");
    expect(protectedHeaders.get("x-vercel-protection-bypass")).toBe(
      "preview-secret",
    );
    expect(requestFetch).toHaveBeenNthCalledWith(
      2,
      "https://storage.example/file",
      undefined,
    );
  });

  it("defaults Moksha to the development storage API", async () => {
    const config = prepareEnclaveRun();
    vi.stubEnv("STORAGE_API_URL", undefined);

    await runEnclaveMain();

    expect(config.storage).toEqual({
      backend: "local",
      config: { vana: { apiUrl: "https://storage-dev.vana.org" } },
    });
    expect(serviceMocks.createServer).toHaveBeenCalledWith(
      config,
      expect.objectContaining({
        jobResultUpload: {
          storageEndpoint: "https://storage-dev.vana.org",
          agentEndpoint: AGENT_URL,
          accessToken: "sandbox-token",
          chainId: 14_800,
        },
      }),
    );
  });

  it("applies mainnet chain and contract environment configuration", async () => {
    const config = prepareEnclaveRun();
    vi.stubEnv("CHAIN_ID", "1480");
    vi.stubEnv(
      "DATA_REGISTRY_CONTRACT",
      "0x1111111111111111111111111111111111111111",
    );
    vi.stubEnv(
      "DATA_PORTABILITY_SERVER_CONTRACT",
      "0x2222222222222222222222222222222222222222",
    );
    vi.stubEnv(
      "DATA_PORTABILITY_GRANTEES_CONTRACT",
      "0x3333333333333333333333333333333333333333",
    );
    vi.stubEnv(
      "DATA_PORTABILITY_PERMISSIONS_CONTRACT",
      "0x4444444444444444444444444444444444444444",
    );

    await runEnclaveMain();

    expect(config.gateway).toMatchObject({
      chainId: 1480,
      contracts: {
        dataRegistry: "0x1111111111111111111111111111111111111111",
        dataPortabilityServer: "0x2222222222222222222222222222222222222222",
        dataPortabilityGrantees: "0x3333333333333333333333333333333333333333",
        dataPortabilityPermissions:
          "0x4444444444444444444444444444444444444444",
      },
    });
    expect(config.storage.config.vana?.apiUrl).toBe("https://storage.vana.org");
  });

  it.each(["1", "moksha"])("rejects invalid CHAIN_ID %s", async (chainId) => {
    prepareEnclaveRun();
    vi.stubEnv("CHAIN_ID", chainId);

    await expect(runEnclaveMain()).rejects.toThrow("CHAIN_ID");
  });

  it("passes STORAGE_API_URL to vana storage without changing the backend", async () => {
    prepareEnclaveRun();
    vi.stubEnv("STORAGE_API_URL", "https://storage-dev.vana.org");

    await runEnclaveMain();

    expect(serviceMocks.createServer).toHaveBeenCalledWith(
      expect.objectContaining({
        storage: {
          backend: "local",
          config: { vana: { apiUrl: "https://storage-dev.vana.org" } },
        },
      }),
      expect.any(Object),
    );
  });

  it.each(["http://storage.example", "storage.example"])(
    "rejects invalid STORAGE_API_URL %s",
    async (storageApiUrl) => {
      prepareEnclaveRun();
      vi.stubEnv("STORAGE_API_URL", storageApiUrl);

      await expect(runEnclaveMain()).rejects.toThrow("STORAGE_API_URL");
    },
  );
});
