/**
 * How the Node host tells its storage adapters to sign reads: the enclave
 * profile hands the sync manager's adapter the agent's read authorizer, and a
 * read the sandbox cannot get signed goes unsigned with a warning; elsewhere
 * the server account is a key the host holds.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { createPublicOnlyAccount } from "@opendatalabs/personal-server-ts-core/keys";
import { createMemoryModeRecordStore } from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import type * as AdaptersModule from "@opendatalabs/personal-server-ts-core/storage/adapters";
import type {
  BoundedStorageAdapter,
  CreateSyncStorageAdapterParams,
  StorageReadAuthorizer,
} from "@opendatalabs/personal-server-ts-core/storage/adapters";
import { createServer, type ServerContext } from "./bootstrap.js";

const built = vi.hoisted(
  () =>
    [] as {
      params: CreateSyncStorageAdapterParams;
      adapter: BoundedStorageAdapter;
    }[],
);
vi.mock(
  "@opendatalabs/personal-server-ts-core/storage/adapters",
  async (importOriginal) => {
    const actual = await importOriginal<typeof AdaptersModule>();
    return {
      ...actual,
      createSyncStorageAdapter: (params: CreateSyncStorageAdapterParams) => {
        const adapter = actual.createSyncStorageAdapter(params);
        built.push({ params, adapter });
        return adapter;
      },
    };
  },
);

const contexts: ServerContext[] = [];
const directories: string[] = [];
afterEach(async () => {
  for (const context of contexts.splice(0)) await context.cleanup();
  built.splice(0);
  for (const directory of directories.splice(0))
    await rm(directory, { recursive: true, force: true });
  vi.unstubAllEnvs();
});

const owner = privateKeyToAccount(`0x${"23".repeat(32)}`);
const server = privateKeyToAccount(`0x${"24".repeat(32)}`);

async function boot(options: {
  profile: "standard" | "enclave";
  storageReadAuthorizer?: StorageReadAuthorizer;
  outboundFetch: typeof fetch;
}) {
  const root = await mkdtemp(join(tmpdir(), "storage-reads-"));
  directories.push(root);
  vi.stubEnv("PS_ACCESS_TOKEN", "storage-reads-fixture");
  vi.stubEnv("VANA_OWNER_PRIVATE_KEY", "");
  const context = await createServer(
    ServerConfigSchema.parse({
      tunnel: { enabled: false },
      sync: { enabled: true },
      logging: { level: "fatal", pretty: false },
      gateway: { chainId: 14800 },
      storage: { config: { vana: { apiUrl: "https://storage.test" } } },
    }),
    {
      rootPath: root,
      ownerSignature: await owner.signMessage({
        message: "Disposable storage reads fixture",
      }),
      accountModeStore: createMemoryModeRecordStore(),
      ...options,
      ...(options.profile === "enclave"
        ? {
            serverAccount: createPublicOnlyAccount({
              address: server.address,
              publicKey: server.publicKey,
            }),
          }
        : {}),
    },
  );
  contexts.push(context);
  return context;
}

/** Answers every storage read 200 and records its Authorization. */
function storageFetch() {
  const reads: (string | null)[] = [];
  const fetchFn = vi.fn(
    async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.startsWith("https://storage.test/")) {
        reads.push(new Headers(init?.headers).get("authorization"));
        return new Response(null, { status: 200 });
      }
      return new Response("{}", { status: 404 });
    },
  );
  return { reads, fetch: fetchFn as unknown as typeof fetch };
}

describe("storage read signing at boot", () => {
  it("hands the enclave sync manager's adapter the agent's read authorizer", async () => {
    const authorize = vi.fn<StorageReadAuthorizer>(
      async ({ method }) => `Web3Signed agent-${method}`,
    );
    const storage = storageFetch();
    await boot({
      profile: "enclave",
      storageReadAuthorizer: authorize,
      outboundFetch: storage.fetch,
    });

    expect(built.length).toBeGreaterThan(0);
    for (const { params } of built) {
      expect(params.readOnly?.authorizeRead).toBe(authorize);
      expect(params.serverAccountKind).toBeUndefined();
    }
    const { adapter } = built[0]!;
    await expect(
      adapter.exists(adapter.urlForKey("scope.name/1")),
    ).resolves.toBe(true);
    expect(storage.reads).toEqual(["Web3Signed agent-HEAD"]);
  });

  it("reads unsigned with one warning when the enclave has no authorizer", async () => {
    const storage = storageFetch();
    await boot({ profile: "enclave", outboundFetch: storage.fetch });

    const { params, adapter } = built[0]!;
    await expect(
      params.readOnly!.authorizeRead({ method: "GET", url: "https://x" }),
    ).rejects.toThrow();
    const warn = vi.spyOn(params.logger!, "warn");
    const url = adapter.urlForKey("scope.name/1");
    await expect(adapter.exists(url)).resolves.toBe(true);
    await expect(adapter.exists(url)).resolves.toBe(true);

    expect(storage.reads).toEqual([null, null]);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it("marks the standard server account as a held key", async () => {
    await boot({ profile: "standard", outboundFetch: storageFetch().fetch });

    expect(built.length).toBeGreaterThan(0);
    for (const { params } of built) {
      expect(params.serverAccountKind).toBe("server-key");
      expect(params.readOnly).toBeUndefined();
    }
  });
});
