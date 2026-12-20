import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// Capture the config handed to the SDK provider factory so we can assert the
// resolved chainId passthrough without hitting the network. Hoisted so the
// vi.mock factory (also hoisted) can reference it. The provider stub only needs
// the SdkStorageProvider surface the adapter delegates to.
const { createVanaStorageProvider } = vi.hoisted(() => ({
  createVanaStorageProvider: vi.fn(() => ({
    upload: vi.fn(),
    download: vi.fn(),
    delete: vi.fn(),
  })),
}));

vi.mock("@opendatalabs/vana-sdk/browser", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  createVanaStorageProvider,
}));

import { ServerConfigSchema } from "../../schemas/server-config.js";
import type { ServerAccount } from "../../keys/server-account.js";
import { ServerSigningUnavailableError } from "../../errors/catalog.js";
import { createVanaSyncStorageAdapter } from "./vana.js";
import type { StorageReadAuthorizer } from "./vana-audience.js";

const OWNER = "0xAbC0000000000000000000000000000000000001" as `0x${string}`;
const OWNER_LOWER = OWNER.toLowerCase();

const account: ServerAccount = {
  address: OWNER,
  publicKey: `0x04${"00".repeat(64)}` as `0x${string}`,
  signMessage: async () => "0xsig" as `0x${string}`,
  signTypedData: async () => "0xsig" as `0x${string}`,
};

function buildAdapter(
  overrides: Record<string, unknown>,
  authorizeRead?: StorageReadAuthorizer,
) {
  const config = ServerConfigSchema.parse({
    storage: { backend: "vana", config: { vana: {} } },
    ...overrides,
  });
  const adapter = createVanaSyncStorageAdapter({
    config,
    serverOwner: OWNER,
    serverAccount: account,
    ...(authorizeRead
      ? { readOnly: { authorizeRead } }
      : { serverAccountKind: "owner-signer" as const }),
  });
  return adapter;
}

/** A host authorizer that names what it was asked to sign. */
const hostReads = vi.fn<StorageReadAuthorizer>(
  async ({ method, url }) =>
    `Web3Signed host-${method}-${new URL(url).pathname}`,
);

describe("createVanaSyncStorageAdapter — chain-scoped storage", () => {
  beforeEach(() => {
    createVanaStorageProvider.mockClear();
    hostReads.mockClear();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("reads with the host's read claim and never constructs a signer", async () => {
    const body = new Uint8Array([1, 2, 3]);
    const fetchMock = vi.fn().mockResolvedValue(new Response(body));
    vi.stubGlobal("fetch", fetchMock);
    const adapter = buildAdapter({ gateway: { chainId: 14800 } }, hostReads);
    const path = `/v1/chains/14800/blobs/${OWNER_LOWER}/scope.name/v1`;
    const url = `https://storage.vana.org${path}`;

    await expect(adapter.download(url)).resolves.toEqual(body);
    expect(hostReads).toHaveBeenCalledWith(
      expect.objectContaining({ method: "GET", url }),
    );
    expect(fetchMock).toHaveBeenCalledWith(url, {
      method: "GET",
      headers: { authorization: `Web3Signed host-GET-${path}` },
      redirect: "error",
    });
    expect(createVanaStorageProvider).not.toHaveBeenCalled();
    await expect(adapter.upload("scope.name/v1", body)).rejects.toBeInstanceOf(
      ServerSigningUnavailableError,
    );
    const cancelled = AbortSignal.abort();
    await expect(adapter.upload("scope.name/v1", body, cancelled)).rejects.toBe(
      cancelled.reason,
    );
    await expect(adapter.delete(url)).rejects.toBeInstanceOf(
      ServerSigningUnavailableError,
    );
  });

  it.each(["%2f", "%5c"])(
    "rejects an encoded %s separator in a read-only blob URL before signing",
    async (separator) => {
      const fetchMock = vi.fn();
      vi.stubGlobal("fetch", fetchMock);
      const adapter = buildAdapter({ gateway: { chainId: 14800 } }, hostReads);
      const url = `https://storage.vana.org/v1/chains/14800/blobs/${OWNER_LOWER}/scope${separator}..${separator}other`;

      await expect(adapter.download(url)).rejects.toThrow(
        "Blob URL does not match the configured storage namespace",
      );
      await expect(adapter.exists(url)).rejects.toThrow(/namespace/);
      expect(hostReads).not.toHaveBeenCalled();
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  describe("what the send governor needs from storage's answers", () => {
    const url = `https://storage.vana.org/v1/chains/14800/blobs/${OWNER_LOWER}/scope.name/v1`;
    const policyHeader = { "ratelimit-policy": '"put";q=240;w=60' };

    it("reports a published RateLimit-Policy from a HEAD probe", async () => {
      vi.stubGlobal(
        "fetch",
        vi.fn(
          async () =>
            new Response(null, { status: 200, headers: policyHeader }),
        ),
      );
      const adapter = buildAdapter({ gateway: { chainId: 14800 } }, hostReads);
      const seen: unknown[] = [];
      adapter.onRateLimitPolicy!((policy) => seen.push(policy));
      await expect(adapter.exists(url)).resolves.toBe(true);
      expect(seen).toEqual([
        { named: { put: { limit: 240, windowMs: 60_000 } } },
      ]);
    });

    it("throws a 429 HEAD with its status and Retry-After", async () => {
      vi.stubGlobal(
        "fetch",
        vi.fn(
          async () =>
            new Response(null, {
              status: 429,
              headers: { "retry-after": "60" },
            }),
        ),
      );
      const adapter = buildAdapter({ gateway: { chainId: 14800 } }, hostReads);
      await expect(adapter.exists(url)).rejects.toMatchObject({
        status: 429,
        retryAfterMs: 60_000,
      });
    });

    it("hands the SDK a fetch that reports the policy and throws a 429 instead of retrying it", async () => {
      const fetchMock = vi.fn(
        async () =>
          new Response('{"error":"RATE_LIMITED","retryAfter":60}', {
            status: 429,
            headers: { ...policyHeader, "retry-after": "60" },
          }),
      );
      vi.stubGlobal("fetch", fetchMock);
      const adapter = buildAdapter({ gateway: { chainId: 14800 } });
      const seen: unknown[] = [];
      adapter.onRateLimitPolicy!((policy) => seen.push(policy));
      const options = (
        createVanaStorageProvider.mock.calls as unknown as [
          { fetchImpl: typeof fetch },
        ][]
      ).at(-1)![0];
      await expect(
        options.fetchImpl(url, { method: "PUT" }),
      ).rejects.toMatchObject({
        status: 429,
        retryAfterMs: 60_000,
      });
      // One request: the SDK's own retry loop never gets a response to retry.
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(seen).toEqual([
        { named: { put: { limit: 240, windowMs: 60_000 } } },
      ]);
    });
  });

  it("scopes blob paths by the gateway chainId (moksha, 14800)", () => {
    const adapter = buildAdapter({ gateway: { chainId: 14800 } });

    expect(createVanaStorageProvider).toHaveBeenCalledWith(
      expect.objectContaining({ chainId: 14800 }),
    );
    expect(adapter.urlForKey("scope.name/2026-01-01T00:00:00.000Z")).toBe(
      `https://storage.vana.org/v1/chains/14800/blobs/${OWNER_LOWER}/scope.name/2026-01-01T00%3A00%3A00.000Z`,
    );
  });

  it("scopes blob paths by the gateway chainId (mainnet, 1480)", () => {
    const adapter = buildAdapter({ gateway: { chainId: 1480 } });

    expect(createVanaStorageProvider).toHaveBeenCalledWith(
      expect.objectContaining({ chainId: 1480 }),
    );
    expect(adapter.urlForKey("scope.name/v1")).toBe(
      `https://storage.vana.org/v1/chains/1480/blobs/${OWNER_LOWER}/scope.name/v1`,
    );
  });

  it("keeps apiUrl (product host) independent of the resolved chainId", () => {
    const adapter = buildAdapter({
      gateway: { chainId: 14800 },
      storage: {
        backend: "vana",
        config: { vana: { apiUrl: "https://storage-dev.vana.org" } },
      },
    });

    // Product host stays whatever apiUrl configured; chainId still scopes path.
    expect(createVanaStorageProvider).toHaveBeenCalledWith(
      expect.objectContaining({
        endpoint: "https://storage-dev.vana.org",
        chainId: 14800,
      }),
    );
    expect(adapter.urlForKey("scope/v1")).toBe(
      `https://storage-dev.vana.org/v1/chains/14800/blobs/${OWNER_LOWER}/scope/v1`,
    );
  });
});
