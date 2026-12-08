// Boots a built Personal Server against a COPY of a Desktop server directory,
// offline: the gateway is an in-memory fake, the tunnel is off, and every
// outbound request that is not to this machine is refused. Prints one JSON
// line `{ ready, port, devToken }` on stdout, then serves until SIGTERM.
//
// Env:
//   PS_CHECKOUT                 built personal-server-ts checkout (dist used)
//   PS_ROOT                     the copied Desktop server dir (never the live one)
//   PS_PORT                     free port (not 8080)
//   VANA_MASTER_KEY_SIGNATURE   the owner's master key signature
//   OWNER_ADDRESS               the owner's address
//   PS_CHAIN_ID, PS_GATEWAY_URL the Desktop network identity; it names the
//                               local database and is never contacted
import path from "node:path";
import { pathToFileURL } from "node:url";

const need = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
};
const checkout = need("PS_CHECKOUT");
const rootPath = need("PS_ROOT");
const port = Number(need("PS_PORT"));
const owner = need("OWNER_ADDRESS").toLowerCase();
if (rootPath.includes("/.vana/")) {
  throw new Error("PS_ROOT must be a copy, never the live Desktop directory");
}
const dist = (p) =>
  pathToFileURL(path.join(checkout, "packages/server/dist", p)).href;
const { loadConfig } = await import(dist("config/index.js"));
const { createServer } = await import(dist("bootstrap.js"));
const { listenHttpServer } = await import(dist("listen.js"));

const realFetch = globalThis.fetch;
const refused = new Set();
const offlineFetch = async (input, init) => {
  const url = new URL(
    typeof input === "string" ? input : (input.url ?? String(input)),
  );
  // MCP grant registration posts to the gateway itself (strict
  // registration): the fake gateway answers it in process.
  if (
    url.pathname === "/v1/grants" &&
    (init?.method ?? "GET").toUpperCase() === "POST" &&
    process.env.PS_GATEWAY_URL &&
    url.hostname === new URL(process.env.PS_GATEWAY_URL).hostname
  ) {
    const created = await gatewayClient.createGrant(JSON.parse(init.body));
    return new Response(JSON.stringify(created), {
      status: 201,
      headers: { "content-type": "application/json" },
    });
  }
  if (!["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)) {
    refused.add(url.hostname);
    throw new Error(`offline replay: refused ${url.hostname}`);
  }
  return realFetch(input, init);
};
globalThis.fetch = offlineFetch;

// The fake gateway: the builder exists, a grant the server creates is stored
// and answered back exactly, as the real gateway would after confirmation.
const grants = new Map();
const builders = new Map();
const unavailable = async () => {
  throw new Error("offline replay: gateway call not supported");
};
const gatewayClient = {
  isRegisteredBuilder: async () => true,
  getBuilder: async (address) => {
    const key = String(address).toLowerCase();
    if (!builders.has(key)) {
      builders.set(key, {
        // The gateway's builder id is a bytes32, not the address.
        id: `0x${key.slice(2).padStart(64, "0")}`,
        ownerAddress: owner,
        granteeAddress: address,
        publicKey: "0x04",
        appUrl: "https://replay.test",
        addedAt: new Date().toISOString(),
      });
    }
    return builders.get(key);
  },
  createGrant: async (request) => {
    const grantId = `0x${(grants.size + 1).toString(16).padStart(64, "0")}`;
    grants.set(grantId, {
      id: grantId,
      grantorAddress: owner,
      granteeId: request.granteeId,
      scopes: [...request.scopes],
      status: "confirmed",
      addedAt: new Date().toISOString(),
      expiresAt: null,
      expired: false,
      revokedAt: null,
      revocationSignature: null,
      paymentStatus: "paid",
      paidAt: null,
      paidBy: null,
      grantVersion: "1",
    });
    return { grantId };
  },
  getGrant: async (id) => grants.get(id) ?? null,
  listGrantsByUser: async () => [...grants.values()],
  getSchemaForScope: async () => null,
  getServer: async () => null,
  getDataPoint: async () => null,
  listDataPointsByOwner: async () => ({ dataPoints: [], cursor: null }),
  getSchema: async () => null,
  registerServer: unavailable,
  registerDataPoint: unavailable,
  revokeGrant: unavailable,
};

const config = await loadConfig({ rootPath });
config.server.port = port;
config.server.origin = `http://localhost:${port}`;
config.tunnel.enabled = false;
config.sync.enabled = false;
config.replication.enabled = false;
config.devUi.enabled = true;
config.gateway.url = process.env.PS_GATEWAY_URL ?? config.gateway.url;
if (process.env.PS_CHAIN_ID)
  config.gateway.chainId = Number(process.env.PS_CHAIN_ID);
process.env.LOCAL_AUTH_PORT = String(port + 1);

const context = await createServer(config, {
  rootPath,
  gatewayClient,
  outboundFetch: offlineFetch,
  // Desktop opens its approval screen from this URL; the replay reads the
  // authorization id from the redirect instead of opening it.
  mcpOAuthApprovalUrl: "http://localhost:1/desktop-mcp-approval",
  mcpExposeUnsharedScopes: true,
});
const server = await listenHttpServer({
  fetch: context.app.fetch,
  port,
  onListening: () => {
    process.stdout.write(
      `${JSON.stringify({ ready: true, port, devToken: context.devToken })}\n`,
    );
  },
});

const stop = async () => {
  process.stderr.write(
    `outbound requests refused: ${JSON.stringify([...refused])}\n`,
  );
  await new Promise((resolve) => server.close(resolve));
  await context.cleanup().catch(() => {});
  process.exit(0);
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
