import { createServer, type IncomingMessage } from "node:http";
import { privateKeyToAccount } from "viem/accounts";
import { verifyWeb3Signed } from "@opendatalabs/vana-sdk/node";
import { afterEach, describe, expect, it } from "vitest";
import { ServerConfigSchema } from "../../schemas/server-config.js";
import { AdditionsBudget } from "../../additions/budget.js";
import { createVanaSyncStorageAdapter } from "./vana.js";

const server = privateKeyToAccount(`0x${"48".repeat(32)}`);
const owner = "0x1111111111111111111111111111111111111111";
const blob = new Uint8Array([7, 8, 9]);
const stops: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const stop of stops.splice(0)) await stop();
});

interface Seen {
  method: string;
  path: string;
  authorization: string | undefined;
  /** Set when the claim verified for this origin, method and path. */
  proof?: { signer: string; lifetime: number };
}

async function listen(handler: Parameters<typeof createServer>[1]) {
  const http = createServer(handler);
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  stops.push(
    () =>
      new Promise<void>((resolve) => {
        http.closeAllConnections();
        http.close(() => resolve());
      }),
  );
  const address = http.address();
  if (!address || typeof address === "string") throw new Error("No port");
  return `http://127.0.0.1:${address.port}`;
}

/** Storage that records each read and verifies its claim, if any. */
async function recordingStorage(audience: () => string) {
  const seen: Seen[] = [];
  const endpoint = await listen(async (request: IncomingMessage, response) => {
    const entry: Seen = {
      method: request.method!,
      path: request.url!,
      authorization: request.headers.authorization,
    };
    seen.push(entry);
    if (entry.authorization) {
      try {
        const proof = await verifyWeb3Signed({
          headerValue: entry.authorization,
          expectedOrigin: audience(),
          expectedMethod: entry.method,
          expectedPath: entry.path,
          bodyBytes: new Uint8Array(),
        });
        entry.proof = {
          signer: proof.signer,
          lifetime: proof.payload.exp - proof.payload.iat,
        };
      } catch {
        // Recorded without a proof; the assertions below catch it.
      }
    }
    response.setHeader("content-length", String(blob.byteLength));
    response.end(request.method === "HEAD" ? undefined : blob);
  });
  return { endpoint, seen };
}

function adapterFor(
  endpoint: string,
  options: {
    audience?: string;
    serverAccountKind: "server-key" | "owner-signer";
  },
) {
  return createVanaSyncStorageAdapter({
    config: ServerConfigSchema.parse({
      gateway: { chainId: 14800 },
      storage: { config: { vana: { apiUrl: endpoint } } },
    }),
    serverOwner: owner,
    serverAccount: {
      address: server.address,
      signMessage: (message) => server.signMessage({ message }),
    },
    ...options,
  });
}

async function readAll(adapter: ReturnType<typeof adapterFor>, key: string) {
  const url = adapter.urlForKey(key);
  expect(await adapter.download(url)).toEqual(blob);
  expect(await adapter.downloadBounded(url, new AdditionsBudget(1024))).toEqual(
    blob,
  );
  expect(await adapter.exists(url)).toBe(true);
}

describe("signed storage reads", () => {
  it.each([
    ["the storage endpoint", undefined],
    ["an independent audience", "https://storage.vana.org"],
  ])(
    "a server key signs GET, bounded GET and HEAD for %s with the method, path and the write lifetime",
    async (_name, audience) => {
      let expectedOrigin = "";
      const storage = await recordingStorage(() => expectedOrigin);
      expectedOrigin = audience ?? storage.endpoint;
      const adapter = adapterFor(storage.endpoint, {
        audience,
        serverAccountKind: "server-key",
      });

      await readAll(adapter, "scope.name/2026-01-01T00:00:00.000Z");

      const path = `/v1/chains/14800/blobs/${owner}/scope.name/2026-01-01T00%3A00%3A00.000Z`;
      const proof = { signer: server.address, lifetime: 300 };
      expect(
        storage.seen.map(({ method, path, proof }) => ({
          method,
          path,
          proof,
        })),
      ).toEqual([
        { method: "GET", path, proof },
        { method: "GET", path, proof },
        { method: "HEAD", path, proof },
      ]);
    },
  );

  it("an owner signer still signs the SDK GET, but not its own probes and bounded reads", async () => {
    let endpoint = "";
    const storage = await recordingStorage(() => endpoint);
    endpoint = storage.endpoint;
    const adapter = adapterFor(storage.endpoint, {
      serverAccountKind: "owner-signer",
    });

    await readAll(adapter, "scope.name/1");

    expect(
      storage.seen.map(({ method, authorization, proof }) => ({
        method,
        signed: authorization !== undefined,
        verified: proof !== undefined,
      })),
    ).toEqual([
      { method: "GET", signed: true, verified: true },
      { method: "GET", signed: false, verified: false },
      { method: "HEAD", signed: false, verified: false },
    ]);
  });

  it("binds the bounded GET and the HEAD claims to their own method", async () => {
    let endpoint = "";
    const storage = await recordingStorage(() => endpoint);
    endpoint = storage.endpoint;
    const adapter = adapterFor(storage.endpoint, {
      serverAccountKind: "server-key",
    });
    const url = adapter.urlForKey("scope.name/1");
    await adapter.downloadBounded(url, new AdditionsBudget(1024));
    await adapter.exists(url);
    const [get, head] = storage.seen;

    expect([get?.proof, head?.proof]).toEqual([
      { signer: server.address, lifetime: 300 },
      { signer: server.address, lifetime: 300 },
    ]);
    await expect(
      verifyWeb3Signed({
        headerValue: get!.authorization,
        expectedOrigin: storage.endpoint,
        expectedMethod: "HEAD",
        expectedPath: get!.path,
      }),
    ).rejects.toThrow();
  });

  it.each(["same-origin", "cross-origin"])(
    "a read-only GET does not follow a %s redirect with its claim",
    async (kind) => {
      const followed: string[] = [];
      const other = await listen((request, response) => {
        followed.push(request.headers.authorization ?? "");
        response.end(new Uint8Array([6, 6, 6]));
      });
      const asked: string[] = [];
      const storage = await listen((request, response) => {
        if (request.url!.endsWith("/moved")) {
          followed.push(request.headers.authorization ?? "");
          response.end(new Uint8Array([6, 6, 6]));
          return;
        }
        asked.push(request.url!);
        response.statusCode = 302;
        response.setHeader(
          "location",
          kind === "same-origin" ? `${request.url}/moved` : `${other}/blob`,
        );
        response.end();
      });
      const adapter = createVanaSyncStorageAdapter({
        config: ServerConfigSchema.parse({
          gateway: { chainId: 14800 },
          storage: { config: { vana: { apiUrl: storage } } },
        }),
        serverOwner: owner,
        serverAccount: { address: owner, signMessage: async () => "0x00" },
        readOnly: { authorizeRead: async () => "Web3Signed claim" },
      });

      await expect(
        adapter.download(adapter.urlForKey("scope.name/1")),
      ).rejects.toThrow();
      expect(asked).toHaveLength(1);
      expect(followed).toEqual([]);
    },
  );
});
