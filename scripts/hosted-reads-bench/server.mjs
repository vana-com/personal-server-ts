// The built server in the enclave profile, with stream reads on, for one
// made-up account. `run.mjs` starts it; see README.md. `/bench/memory` answers
// with this process's memory, and its cgroup's where there is one.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const root = new URL("../../packages/server/", import.meta.url);
const require = createRequire(new URL("package.json", root));
const load = (name) => import(pathToFileURL(require.resolve(name)).href);
const { createServer } = await import(new URL("dist/bootstrap.js", root).href);
const { OWNER_MASTER_KEY_MESSAGE, createPublicOnlyAccount } =
  await import("@opendatalabs/personal-server-ts-core/keys");
const { createMemoryModeRecordStore } =
  await import("@opendatalabs/personal-server-ts-core/sync/account-mode");
const { ServerConfigSchema } =
  await import("@opendatalabs/personal-server-ts-core/schemas");
const { buildWeb3SignedHeader } = await import("@opendatalabs/vana-sdk/node");
const { privateKeyToAccount } = await import("viem/accounts");
const { serve } = await load("@hono/node-server");

const remote = process.env.BENCH_REMOTE_URL;
const scope = process.env.BENCH_SCOPE;
const owner = privateKeyToAccount(`0x${"31".repeat(32)}`);
const server = privateKeyToAccount(`0x${"32".repeat(32)}`);
const grantee = privateKeyToAccount(`0x${"33".repeat(32)}`);
const addedAt = "2026-01-21T10:00:00.000Z";

const number = (name) =>
  process.env[name] ? Number(process.env[name]) : undefined;
const readNumber = (path) => {
  try {
    const value = Number(readFileSync(path, "utf8"));
    return Number.isFinite(value) ? value : null;
  } catch {
    return null;
  }
};
function memory() {
  const { rss, heapUsed, external } = process.memoryUsage();
  return {
    rssBytes: rss,
    heapUsedBytes: heapUsed,
    externalBytes: external,
    peakRssBytes: process.resourceUsage().maxRSS * 1024,
    cgroupPeakBytes:
      readNumber("/sys/fs/cgroup/memory.peak") ??
      readNumber("/sys/fs/cgroup/memory/memory.max_usage_in_bytes"),
    cgroupLimitBytes:
      readNumber("/sys/fs/cgroup/memory.max") ??
      readNumber("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
  };
}

process.env.PS_ACCESS_TOKEN = "bench";
const context = await createServer(
  ServerConfigSchema.parse({
    tunnel: { enabled: false },
    sync: { enabled: true },
    logging: { level: "error", pretty: false },
    gateway: { url: remote, chainId: 14800 },
    storage: { config: { vana: { apiUrl: remote } } },
  }),
  {
    rootPath: process.env.BENCH_ROOT,
    profile: "enclave",
    ownerSignature: await owner.signMessage({
      message: OWNER_MASTER_KEY_MESSAGE,
    }),
    accountModeStore: createMemoryModeRecordStore(),
    serverAccount: createPublicOnlyAccount({
      address: server.address,
      publicKey: server.publicKey,
    }),
    storageReadAuthorizer: async () => "Web3Signed bench",
    cutoverReadAuthorizer: ({ aud, uri }) =>
      buildWeb3SignedHeader({
        signMessage: (message) => server.signMessage({ message }),
        aud,
        method: "GET",
        uri,
      }),
    hostedStreamReads: {
      maxSourceBytes: number("BENCH_MAX_SOURCE_BYTES"),
      waitMs: number("BENCH_WAIT_MS"),
    },
    gatewayClient: {
      isRegisteredBuilder: async () => true,
      getBuilder: async () => ({
        id: grantee.address,
        ownerAddress: owner.address,
        granteeAddress: grantee.address,
        publicKey: grantee.publicKey,
        appUrl: "https://assistant.test",
        addedAt,
      }),
      getGrant: async () => ({
        id: "grant-1",
        grantorAddress: owner.address,
        granteeId: grantee.address,
        scopes: [scope],
        status: "confirmed",
        addedAt,
        expiresAt: null,
        expired: false,
        revokedAt: null,
        paymentStatus: "paid",
        grantVersion: "1",
      }),
      getServer: async () => ({
        id: "server",
        ownerAddress: owner.address,
        revokedAt: null,
      }),
      getDataPoint: async () => null,
      listDataPointsByOwner: async () => ({ dataPoints: [], cursor: null }),
      listGrantsByUser: async () => [],
    },
  },
);

/** The authenticated connection for the benchmark. */
const connection = {
  id: "connection",
  displayName: "Claude",
  granteeAddress: grantee.address,
  granteePublicKey: grantee.publicKey,
  encryptedGranteePrivateKey: {
    kind: "plaintext",
    privateKey: `0x${"33".repeat(32)}`,
  },
  tokenHash: "00",
  status: "approved",
  grants: [{ grantId: "grant-1", scopes: [scope] }],
  createdAt: addedAt,
};

const http = serve(
  {
    fetch: async (request) => {
      const { pathname } = new URL(request.url);
      if (pathname === "/bench/memory") return Response.json(memory());
      if (pathname !== "/bench/mcp") return context.app.fetch(request);
      return context.app.executeHostedMcp(
        new Request(new URL("/mcp", request.url), {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
          },
          body: JSON.stringify(await request.json()),
          signal: request.signal,
        }),
        connection,
      );
    },
    hostname: "127.0.0.1",
    port: 0,
  },
  ({ port }) => process.send({ port, bootMs: performance.now() }),
);

process.on("message", async () => {
  http.closeAllConnections();
  http.close();
  await context.cleanup();
  process.exit(0);
});
