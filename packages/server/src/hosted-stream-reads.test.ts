/**
 * Always-on reads of an account that uses stream sync. A whole enclave-profile
 * server over a fake Gateway and storage that hold logs a real Desktop
 * published, asked as an MCP client of a granted connection asks it.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hexToBytes, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { canonicalJobRequestBytes } from "@opendatalabs/vana-sdk/crypto/envelope/job";
import {
  BUILDER_REGISTRATION_TYPES,
  GRANT_REGISTRATION_TYPES,
  MASTER_KEY_MESSAGE,
  builderRegistrationDomain,
  buildWeb3SignedHeader,
  drkId,
  encryptWithPassword,
  grantRegistrationDomain,
  wrapCapsule,
  type GatewayClient,
} from "@opendatalabs/vana-sdk/node";
import {
  createOwnerKeyring,
  createPublicOnlyAccount,
  openpgpWriteKey,
} from "@opendatalabs/personal-server-ts-core/keys";
import {
  createHostedReadAccess,
  type HostedReadAccess,
} from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import { generateMcpGrantee } from "@opendatalabs/personal-server-ts-core/mcp";
import { deriveBuilderId } from "@opendatalabs/personal-server-ts-core/policy";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { createMemoryModeRecordStore } from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { computeDataPointId } from "@opendatalabs/personal-server-ts-core/sync";
import {
  controlScope,
  logScope,
  parseScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import {
  createServer,
  type CreateServerOptions,
  type ServerContext,
} from "./bootstrap.js";
import { endRequest } from "@opendatalabs/personal-server-ts-core/test-utils";
import { acquireInContainer } from "./hosted-sandbox.test-utils.js";
import { readHostedStreamReadsEnv } from "./hosted-stream-reads.js";
import * as hierarchy from "./storage/hierarchy.js";
import * as accessLog from "./logging/access-log.js";
import {
  createHostedAccount,
  GATEWAY,
  STORAGE,
} from "./localdb/hosted-account.test-utils.js";

const TOKEN = "sandbox-token";
const networkFetch = globalThis.fetch;
const chainId = 14800;
const owner = privateKeyToAccount(`0x${"31".repeat(32)}`);
const server = privateKeyToAccount(`0x${"32".repeat(32)}`);
const SIGNATURE = await owner.signMessage({ message: MASTER_KEY_MESSAGE });
const DRK = `0x${"0d".repeat(32)}` as Hex;
const OTHER_DRK = `0x${"0e".repeat(32)}` as Hex;
const grantee = generateMcpGrantee();
const capsule = await wrapCapsule({
  owner: owner.address,
  drkId: drkId(hexToBytes(DRK)),
  drk: hexToBytes(DRK),
  signature65: hexToBytes(SIGNATURE),
});
const legacyDelivery: CreateServerOptions = {
  ownerSignature: undefined,
  ownerDrk: {
    drk: DRK,
    ownerAddress: owner.address,
    capsule: { nonce: capsule.nonce, ct: capsule.ct },
    streamRoot: "legacy-v1",
    active: true,
  },
};

const CHAT = "pdpp.chatgpt.conversations";
const CHAT_MESSAGES = "pdpp.chatgpt.messages";
const SPOTIFY = "pdpp.spotify.saved_tracks";
/** The connector is `anthropic`; the name comes from its declared source. */
const CLAUDE = "pdpp.claude.conversations";
const LOADING =
  "Your ChatGPT data is still loading. Try again in a few seconds.";
const TOO_LARGE =
  "Your ChatGPT data is too large for always-on right now. Open Vana on your computer to use it.";
const CANNOT_REACH = "Vana can't reach your data right now. Try again shortly.";
/** The answer while nobody can say whether the grant still stands. */
const UNCONFIRMED = {
  error: "temporarily_unavailable",
  retryable: true,
  message: CANNOT_REACH,
};

const config = () =>
  ServerConfigSchema.parse({
    tunnel: { enabled: false },
    sync: { enabled: true },
    logging: { level: "fatal", pretty: false },
    gateway: { url: GATEWAY, chainId },
    storage: { config: { vana: { apiUrl: STORAGE } } },
  });
const dataRegistry = config().gateway.contracts.dataRegistry as Hex;

type Account = Awaited<ReturnType<typeof createHostedAccount>>;
const contexts: ServerContext[] = [];
const accounts: Account[] = [];
const directories: string[] = [];
/**
 * What the grants of the running MCP call open. Every path that is asked of
 * storage in a call must be one of them, in every test here: a signer that
 * refuses the others must never stop a read that the grants allow.
 */
const access = new AsyncLocalStorage<HostedReadAccess>();
const outsideAccess: string[] = [];

beforeEach(() => {
  vi.stubEnv("PS_ACCESS_TOKEN", TOKEN);
  for (const name of ["VANA_OWNER_PRIVATE_KEY", "VANA_DRK", "OWNER_ADDRESS"])
    vi.stubEnv(name, "");
});
afterEach(async () => {
  for (const context of contexts.splice(0)) await context.cleanup();
  for (const account of accounts.splice(0)) await account.close();
  for (const directory of directories.splice(0))
    await rm(directory, { recursive: true, force: true });
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  expect(outsideAccess.splice(0)).toEqual([]);
});

async function account(
  streamRoot: "legacy-v1" | "drk" = "legacy-v1",
  partTargetBytes?: number,
) {
  const made = await createHostedAccount({
    owner,
    masterSignature: SIGNATURE,
    drk: DRK,
    streamRoot,
    chainId,
    dataRegistry,
    partTargetBytes,
  });
  accounts.push(made);
  made.remote.receipt = await made.switchReceipt();
  vi.stubGlobal("fetch", made.fetch);
  return made;
}
const chats = (...titles: string[]) => ({
  conversations: titles.map((title, i) => ({ id: `c${i}`, title })),
});
const tracks = (...names: string[]) => ({
  saved_tracks: names.map((name, i) => ({ id: `t${i}`, name })),
});

/** The grant as the Gateway shows it; a test changes it under the server. */
interface Grant {
  scopes: string[];
  revoked: boolean;
}

function gatewayClient(grant: Grant): GatewayClient {
  return {
    isRegisteredBuilder: async () => true,
    getBuilder: async () => ({
      id: grantee.key.address,
      ownerAddress: owner.address,
      granteeAddress: grantee.key.address,
      publicKey: grantee.key.publicKey,
      appUrl: "https://assistant.test",
      addedAt: "2026-01-21T10:00:00.000Z",
    }),
    getGrant: async () => ({
      id: "grant-1",
      grantorAddress: owner.address,
      granteeId: grantee.key.address,
      scopes: grant.scopes,
      status: "confirmed",
      addedAt: "2026-01-21T10:00:00.000Z",
      expiresAt: null,
      expired: false,
      revokedAt: grant.revoked ? "2026-01-22T10:00:00.000Z" : null,
      paymentStatus: "paid",
      grantVersion: "1",
    }),
    getServer: async () => ({
      id: "server",
      ownerAddress: owner.address,
      revokedAt: null,
    }),
    getDataPoint: async () => null,
    listDataPointsByOwner: async () => {
      throw new Error("no listing");
    },
    listGrantsByUser: async () => [],
  } as unknown as GatewayClient;
}

async function boot(scopes: string[], options: CreateServerOptions = {}) {
  const root = await mkdtemp(join(tmpdir(), "hosted-reads-"));
  directories.push(root);
  const grant: Grant = { scopes, revoked: false };
  /** What the node agent was asked to sign, by kind. */
  const signed: string[] = [];
  /** The storage paths that MCP calls asked for, and their grants open. */
  const allowed: string[] = [];
  const context = await createServer(config(), {
    rootPath: root,
    profile: "enclave",
    ownerSignature: SIGNATURE,
    accountModeStore: createMemoryModeRecordStore(),
    gatewayClient: gatewayClient(grant),
    serverAccount: createPublicOnlyAccount({
      address: server.address,
      publicKey: server.publicKey,
    }),
    storageReadAuthorizer: async ({ method, url }) => {
      signed.push(`storage ${method}`);
      const open = access.getStore();
      if (open) {
        const path = new URL(url).pathname;
        (open.mayReadPath(path) ? allowed : outsideAccess).push(path);
      }
      return "Web3Signed storage";
    },
    cutoverReadAuthorizer: ({ aud, uri }) => {
      signed.push("cutover GET");
      return buildWeb3SignedHeader({
        signMessage: (message) => server.signMessage({ message }),
        aud,
        method: "GET",
        uri,
        nonce: randomUUID(),
      });
    },
    hostedStreamReads: {},
    ...options,
  });
  contexts.push(context);
  let id = 0;
  const bearer = {
    Authorization: `Bearer ${TOKEN}`,
    "Content-Type": "application/json",
  };
  async function rpc(method: string, params: Record<string, unknown> = {}) {
    const grants = [{ grantId: "grant-1", scopes }];
    const call = async () =>
      context.app.request("/enclave/v1/mcp", {
        method: "POST",
        headers: bearer,
        body: JSON.stringify({
          owner: owner.address,
          connection: {
            id: "connection",
            displayName: "Claude",
            granteeAddress: grantee.key.address,
            granteePublicKey: grantee.key.publicKey,
            encryptedGranteePrivateKey: grantee.key.encryptedPrivateKey,
            tokenHash: "00",
            status: "approved",
            grants,
            createdAt: "2026-01-21T10:00:00.000Z",
          },
          request: { jsonrpc: "2.0", id: ++id, method, params },
        }),
      });
    const response = await access.run(
      createHostedReadAccess({ owner: owner.address, chainId, grants }),
      call,
    );
    const text = await response.text();
    if (response.status !== 200)
      throw new Error(`MCP ${method}: ${response.status} ${text}`);
    const data = /^data: (.*)$/m.exec(text)?.[1] ?? text;
    return (JSON.parse(data) as { result: Record<string, unknown> }).result;
  }
  return {
    context,
    root,
    grant,
    signed,
    allowed,
    rpc,
    /** A tool's JSON answer, and whether the client sees an error. */
    async tool(name: string, args: Record<string, unknown> = {}) {
      const result = (await rpc("tools/call", {
        name,
        arguments: args,
      })) as { isError?: boolean; content: { text: string }[] };
      return {
        isError: result.isError === true,

        body: JSON.parse(result.content[0]!.text) as any,
      };
    },
    get: async (path: string, as: "owner" | "grantee" = "owner") => {
      const uri = path.split("?")[0]!;
      const sign = (message: string) =>
        as === "owner"
          ? owner.signMessage({ message })
          : grantee.account.signMessage(message);
      return context.app.request(path, {
        headers: {
          Authorization: await buildWeb3SignedHeader({
            signMessage: sign,
            aud: context.config.server.origin!,
            method: "GET",
            uri,
            ...(as === "grantee" && { grantId: "grant-1" }),
          }),
        },
      });
    },
    status: async () =>
      (
        await context.app.request("/v1/sync/status", { headers: bearer })
      ).json() as Promise<Record<string, unknown>>,
    ready: async (...wanted: string[]) =>
      (
        await context.app.request("/enclave/v1/fleet/readiness", {
          method: "POST",
          headers: bearer,
          body: JSON.stringify({
            hydrate: true,
            scopes: wanted.map((scope) => ({ scope, minimumVersion: 7 })),
          }),
        })
      ).json() as Promise<unknown>,
  };
}
type Hosted = Awaited<ReturnType<typeof boot>>;

/** Every block of a scope, page after page. */
async function wholeScope(hosted: Hosted, scope: string): Promise<string> {
  let text = "";
  let cursor: string | undefined;
  do {
    const { isError, body } = await hosted.tool("read_scope", {
      scope,
      ...(cursor && { cursor }),
    });
    expect(isError, JSON.stringify(body)).toBe(false);
    text += JSON.stringify(body.blocks);
    cursor = body.nextCursor as string | undefined;
  } while (cursor);
  return text;
}
const connectorsOf = (keys: readonly string[]) =>
  new Set(keys.map((key) => key.split("~")[0]!.replace("pdpp.", "")));

describe("a switched account with reads on", () => {
  it.each([
    ["legacy-v1", "the master signature", { ownerSignature: SIGNATURE }],
    ["legacy-v1", "a DRK delivery", legacyDelivery],
    [
      "drk",
      "a DRK delivery",
      {
        ownerSignature: undefined,
        ownerDrk: {
          drk: DRK,
          ownerAddress: owner.address,
          streamRoot: "drk" as const,
          active: true,
        },
      },
    ],
  ] as const)(
    "serves a %s account with %s, through a whole MCP session, as Desktop does",
    async (streamRoot, _with, delivery) => {
      const a = await account(streamRoot, 4_096);
      await a.collect("chatgpt", {
        conversations: [
          { id: "gone", title: "deleted later" },
          { id: "kept", title: "garden plans" },
          { id: "large", title: "€".repeat(9_000) },
        ],
        messages: [{ id: 1, text: "not granted" }],
      });
      await a.collect("spotify", tracks("Blue in Green"));
      await a.collect("anthropic", chats("sourdough"));
      await a.collect("chatgpt", {}, { conversations: ["gone"] });

      const granted = [CHAT, SPOTIFY, CLAUDE];
      const hosted = await boot(granted, delivery);
      const opened = await hosted.rpc("initialize", {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "claude", version: "1" },
      });
      expect(opened).toHaveProperty("serverInfo");
      const { tools } = (await hosted.rpc("tools/list")) as {
        tools: { name: string }[];
      };
      expect(tools.map(({ name }) => name)).toEqual(
        expect.arrayContaining([
          "list_granted_scopes",
          "read_scope",
          "search_personal_context",
        ]),
      );

      const listed = await hosted.tool("list_granted_scopes");
      expect(listed.isError).toBe(false);
      expect(
        listed.body.scopes.map((entry: { scope: string; dataStatus: string }) =>
          [entry.scope, entry.dataStatus].join(" "),
        ),
      ).toEqual(
        [...granted].sort().map((scope) => expect.stringContaining(scope)),
      );

      for (const scope of granted) {
        const desktop = (await a.desktopBody(scope)) as Record<string, unknown>;
        const viaGet = await hosted.get(`/v1/data/${scope}`);
        expect(viaGet.status).toBe(200);
        expect(await viaGet.json()).toEqual(desktop);
      }
      const read = await wholeScope(hosted, CHAT);
      expect(read).toContain("garden plans");
      expect(read).not.toContain("deleted later");

      const found = await hosted.tool("search_personal_context", {
        query: "sourdough",
      });
      expect(found.body.results).toHaveLength(1);
      expect(found.body.results[0]).toMatchObject({ scope: CLAUDE });
      expect(found.body.errors).toEqual([]);

      const blocks = await hosted.tool("list_scope_blocks", { scope: CHAT });
      expect(blocks.body.manifestAvailable).toBe(true);
      expect(blocks.body.blocks.length).toBeGreaterThan(0);
    },
    60_000,
  );

  it("downloads only the granted source, and serves only the granted stream of it", async () => {
    const a = await account();
    await a.collect("chatgpt", {
      ...chats("garden plans"),
      messages: [{ id: 1, text: "private words" }],
    });
    await a.collect("spotify", tracks("Blue in Green"));
    const hosted = await boot([CHAT]);
    expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
    // The other stream is loaded, as it is in the same log. The grant's check
    // refuses it by name, in a listing, and in a search.
    const refused = await hosted.tool("read_scope", { scope: CHAT_MESSAGES });
    expect(refused).toMatchObject({
      isError: true,
      body: { error: "scope_not_granted" },
    });
    const viaHttp = await hosted.get(`/v1/data/${CHAT_MESSAGES}`, "grantee");
    expect(viaHttp.status).toBe(403);
    const listing = await hosted.get("/v1/data", "grantee");
    expect(await listing.json()).toMatchObject({
      total: 1,
      scopes: [{ scope: CHAT }],
      sources: [{ source: "chatgpt", state: "ready", scopes: [CHAT] }],
    });
    const search = await hosted.tool("search_personal_context", {
      query: "private words",
      scopes: [CHAT, CHAT_MESSAGES, SPOTIFY],
    });
    expect(search.body.results).toEqual([]);
    expect(connectorsOf(a.remote.gets)).toEqual(new Set(["chatgpt"]));
    // The storage check of this file saw these reads.
    expect(hosted.allowed.length).toBeGreaterThan(0);
  });

  it("finds every block that holds a word, though one page holds them all", async () => {
    const a = await account();
    await a.collect("chatgpt", {
      ...chats("garden plans"),
      messages: Array.from({ length: 2000 }, (_, i) => ({
        id: i,
        text:
          `Line ${i}: ${"lorem ipsum dolor ".repeat(6)}` +
          (i % 50 === 0 ? " quasarword" : ""),
      })),
    });
    const hosted = await boot([CHAT_MESSAGES]);
    const holding = (await wholeScope(hosted, CHAT_MESSAGES))
      .split("block-")
      .filter((block) => block.includes("quasarword")).length;
    expect(holding).toBeGreaterThan(5);
    const found = await hosted.tool("search_personal_context", {
      query: "quasarword",
      scopes: [CHAT_MESSAGES],
      maxResults: 20,
    });
    expect(found.body.errors).toEqual([]);
    expect(found.body.results).toHaveLength(holding);
  }, 60_000);

  it("expands a wildcard grant to what its source holds", async () => {
    const a = await account();
    await a.collect("chatgpt", {
      ...chats("garden plans"),
      messages: [{ id: 1, text: "hello" }],
    });
    await a.collect("spotify", tracks("Blue in Green"));
    const hosted = await boot(["pdpp.chatgpt.*"]);
    const listed = await hosted.tool("list_granted_scopes");
    expect(
      listed.body.scopes.map((entry: { scope: string }) => entry.scope),
    ).toEqual([CHAT, CHAT_MESSAGES]);
    const search = await hosted.tool("search_personal_context", {
      query: "hello",
    });
    expect(search.body.results).toMatchObject([{ scope: CHAT_MESSAGES }]);
    expect(connectorsOf(a.remote.gets)).toEqual(new Set(["chatgpt"]));
  });

  it("searches a large source in few reads, whatever page a client asks for", async () => {
    const a = await account();
    await a.collect("chatgpt", {
      conversations: Array.from({ length: 300 }, (_, id) => ({
        id,
        title: id === 299 ? "needle" : `${id} `.repeat(500),
      })),
    });
    const hosted = await boot([CHAT]);
    await hosted.tool("list_granted_scopes");
    const before = a.remote.requests.length;
    const search = await hosted.tool("search_personal_context", {
      query: "needle",
      maxBytes: 1_024,
    });
    expect(search.body.results).toMatchObject([{ scope: CHAT }]);
    expect(search.body.truncatedScopes).toEqual([]);
    // Each read asks the Gateway once; the source is several hundred KB.
    expect(a.remote.requests.length - before).toBeLessThan(10);
  });

  describe("with a source of more than one page of a search", () => {
    const filler = "lorem ipsum dolor sit amet ".repeat(100);
    /** About 5 MB; a search goes through it in pages of 4 MiB. */
    const messages = Array.from({ length: 1_900 }, (_, id) => ({
      id,
      text: `${id === 7 ? "rareword" : id % 100 === 0 ? "someword" : id} ${filler}`,
    }));
    const search = (
      hosted: Hosted,
      query: string,
      args: Record<string, unknown> = {},
    ) =>
      hosted.tool("search_personal_context", {
        query,
        scopes: [CHAT_MESSAGES],
        ...args,
      });

    it("searches all of it with one read, and goes on from any place", async () => {
      const a = await account();
      await a.collect("chatgpt", { messages });
      const hosted = await boot([CHAT_MESSAGES]);
      expect(await search(hosted, "absentword")).toMatchObject({
        isError: false,
        body: {
          results: [],
          searchedScopes: [CHAT_MESSAGES],
          truncatedScopes: [],
        },
      });
      const { logs } = (await (await hosted.get("/v1/access-logs")).json()) as {
        logs: unknown[];
      };
      expect(logs).toHaveLength(1);

      const all = await search(hosted, "someword", { maxResults: 20 });
      const refs = (body: { results: { blockRef: string }[] }) =>
        body.results.map(({ blockRef }) => blockRef);
      const found: string[] = [];
      let cursor: string | undefined;
      do {
        const { body } = await search(hosted, "someword", {
          maxResults: 2,
          cursor,
        });
        found.push(...refs(body));
        cursor = body.nextSearchCursor;
      } while (cursor);
      expect(found.length).toBeGreaterThan(2);
      expect(found.sort()).toEqual(refs(all.body).sort());
    });

    it("shows each change on the next search", async () => {
      const a = await account();
      await a.collect("chatgpt", { messages });
      const hosted = await boot([CHAT_MESSAGES]);
      const first = await search(hosted, "someword", { maxResults: 1 });
      const cursor = first.body.nextSearchCursor as string;
      expect(cursor).toBeTruthy();
      expect((await search(hosted, "rareword")).body.results).toHaveLength(1);

      await a.collect("chatgpt", { messages: [{ id: 7, text: "newword" }] });
      expect((await search(hosted, "rareword")).body.results).toEqual([]);
      expect((await search(hosted, "newword")).body.results).toHaveLength(1);
      expect(
        (await search(hosted, "someword", { maxResults: 1, cursor })).body,
      ).toMatchObject({ error: "search_cursor_stale" });

      await a.collect("chatgpt", {}, { messages: [7] });
      expect((await search(hosted, "newword")).body.results).toEqual([]);

      const refused = async () =>
        expect(
          JSON.stringify((await search(hosted, "someword")).body),
        ).not.toContain("lorem");
      hosted.grant.scopes = [CHAT];
      await refused();
      hosted.grant.scopes = [CHAT_MESSAGES];
      expect((await search(hosted, "someword")).body.results).not.toEqual([]);
      hosted.grant.revoked = true;
      await refused();
      hosted.grant.revoked = false;
      await a.deleteSource("chatgpt");
      await refused();
    });

    it("gives nothing of a grant revoked while its pages were searched", async () => {
      const a = await account();
      await a.collect("chatgpt", { messages });
      const hosted = await boot([CHAT_MESSAGES]);
      const ask = () => search(hosted, "rareword");
      await ask();
      let requests = 0;
      a.remote.intercept = async () => void requests++;
      expect((await ask()).body.results).toHaveLength(1);
      let left = requests;
      a.remote.intercept = async () => {
        if (--left === 0) hosted.grant.revoked = true;
      };
      expect(await ask()).toMatchObject({
        isError: true,
        body: { error: "access_not_confirmed" },
      });
      expect(left).toBeLessThanOrEqual(0);
    });

    it("gives nothing that was deleted after its pages were searched", async () => {
      const a = await account();
      await a.collect("chatgpt", { messages });
      const writer = accessLog.createAccessLogWriter;
      let whileLogged: (() => Promise<void>) | undefined;
      vi.spyOn(accessLog, "createAccessLogWriter").mockImplementation((dir) => {
        const logs = writer(dir);
        return {
          async write(entry) {
            const action = whileLogged;
            whileLogged = undefined;
            await action?.();
            await logs.write(entry);
          },
        };
      });
      try {
        const hosted = await boot([CHAT_MESSAGES]);
        expect((await search(hosted, "rareword")).body.results).toHaveLength(1);
        let deleted = false;
        whileLogged = async () => {
          await a.deleteSource("chatgpt");
          await hosted.get("/v1/data");
          deleted = true;
        };
        const answer = await search(hosted, "rareword");
        expect(deleted).toBe(true);
        expect(answer.isError).toBe(true);
        expect(JSON.stringify(answer.body)).not.toContain("lorem");
      } finally {
        vi.mocked(accessLog.createAccessLogWriter).mockRestore();
      }
    });
  });

  it("writes nothing, signs only the two reads, and logs no record content", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([CHAT, "memory.claude", "write:memory.claude"]);
    const before = JSON.stringify([...a.gateway.versions]);
    const objects = [...a.blobs.keys()];
    await wholeScope(hosted, CHAT);
    await hosted.tool("search_personal_context", {
      query: "garden",
      scopes: [CHAT],
    });
    for (const [tool, args] of [
      ["remember", { text: "a fact", scope: "memory.claude" }],
      ["forget", { key: "a", scope: "memory.claude" }],
    ] as const)
      expect(await hosted.tool(tool, args)).toMatchObject({
        isError: true,
        body: { message: "Claude can't save memories through always-on yet." },
      });
    expect(a.remote.writes).toEqual([]);
    expect(JSON.stringify([...a.gateway.versions])).toBe(before);
    expect([...a.blobs.keys()]).toEqual(objects);
    expect(new Set(hosted.signed)).toEqual(
      new Set(["cutover GET", "storage GET"]),
    );

    // The access log is the server's own file, not a stream database.
    const files = (await readdir(hosted.root, { recursive: true })).filter(
      (name) => !name.endsWith("/"),
    );
    expect(files.filter((name) => /stream-sync.*\.sqlite/.test(name))).toEqual(
      [],
    );
    const logs = await Promise.all(
      files
        .filter((name) => name.startsWith("logs/"))
        .map((name) => readFile(join(hosted.root, name), "utf8")),
    );
    expect(logs.join("\n")).toContain(CHAT);
    expect(logs.join("\n")).not.toContain("garden");
  });

  it("shows new data, a delete and a reconnect on the next read", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("first"));
    const hosted = await boot([CHAT]);
    expect(await wholeScope(hosted, CHAT)).toContain("first");
    const gets = a.remote.gets.length;
    expect(await wholeScope(hosted, CHAT)).toContain("first");
    expect(a.remote.gets).toHaveLength(gets);

    await a.collect("chatgpt", chats("second"));
    expect(await wholeScope(hosted, CHAT)).toContain("second");

    await a.deleteSource("chatgpt");
    const gone = await hosted.tool("read_scope", { scope: CHAT });
    expect(gone).toMatchObject({
      isError: true,
      body: { message: "This source was disconnected.", retryable: false },
    });
    const listed = await hosted.tool("list_granted_scopes");
    expect(listed.body.scopes).toMatchObject([
      { scope: CHAT, reason: "This source was disconnected." },
    ]);

    await a.collect("chatgpt", chats("third"));
    const back = await wholeScope(hosted, CHAT);
    expect(back).toContain("third");
    expect(back).not.toContain("second");
  });

  it("stops at once when the grant is revoked", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([CHAT]);
    expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
    const before = a.remote.gets.length;
    hosted.grant.revoked = true;
    for (const tool of ["read_scope", "list_scope_blocks"])
      expect(await hosted.tool(tool, { scope: CHAT })).toMatchObject({
        isError: true,
        body: { error: "scope_not_granted", grantedScopes: [] },
      });
    const search = await hosted.tool("search_personal_context", {
      query: "garden",
    });
    expect(search.body.results ?? []).toEqual([]);
    const listed = await hosted.tool("list_granted_scopes");
    expect(listed.body.scopes).toEqual([]);
    const viaHttp = await hosted.get(`/v1/data/${CHAT}`, "grantee");
    expect(viaHttp.status).toBe(403);
    expect(a.remote.gets).toHaveLength(before);
  });

  describe("when the Gateway goes back to an older state", () => {
    /** All rows the Gateway has of one source, to show them again later. */
    const rowsOf = (a: Account, connector: string) =>
      [...a.gateway.versions]
        .filter(([scope]) => parseScope(scope)?.connector === connector)
        .map(([scope, rows]) => [scope, [...rows]] as const);
    const show = (a: Account, rows: ReturnType<typeof rowsOf>) => {
      for (const [scope, versions] of rows)
        a.gateway.versions.set(scope, [...versions]);
    };
    /** No way to ask for the scope may answer with `text`. */
    async function refusedToAll(hosted: Hosted, text: string) {
      const read = await hosted.tool("read_scope", { scope: CHAT });
      expect(read).toMatchObject({
        isError: true,
        body: { message: CANNOT_REACH, retryable: true },
      });
      const answers = [
        JSON.stringify(read.body),
        JSON.stringify(
          await hosted.tool("search_personal_context", { query: "garden" }),
        ),
      ];
      for (const caller of ["owner", "grantee"] as const) {
        const response = await hosted.get(`/v1/data/${CHAT}`, caller);
        expect(response.status).toBe(503);
        answers.push(await response.text());
      }
      for (const answer of answers) expect(answer).not.toContain(text);
    }

    it.each([
      ["held in memory", false],
      ["evicted for another source", true],
    ])("shows no deleted record again, %s", async (_when, evicted) => {
      const a = await account();
      const filler = randomUUID().repeat(40);
      await a.collect("chatgpt", chats("garden secret", `kept ${filler}`));
      await a.collect("spotify", tracks(`song ${filler}`));
      const older = rowsOf(a, "chatgpt");
      await a.collect("chatgpt", {}, { conversations: ["c0"] });
      const newer = rowsOf(a, "chatgpt");
      const stored = [...a.blobs.values()].map(({ length }) => length);
      const hosted = await boot([CHAT, SPOTIFY], {
        hostedStreamReads: evicted
          ? { maxTotalBytes: stored.reduce((sum, bytes) => sum + bytes) - 1 }
          : {},
      });
      const read = await wholeScope(hosted, CHAT);
      expect(read).toContain("kept");
      expect(read).not.toContain("garden secret");
      await wholeScope(hosted, SPOTIFY);
      const before = a.remote.gets.length;
      await wholeScope(hosted, CHAT);
      expect(a.remote.gets.length > before).toBe(evicted);
      if (evicted) await wholeScope(hosted, SPOTIFY);
      show(a, older);
      await refusedToAll(hosted, "garden secret");
      show(a, newer);
      expect(await wholeScope(hosted, CHAT)).toContain("kept");
    });

    it("shows no data of a disconnected source again", async () => {
      const a = await account();
      await a.collect("chatgpt", chats("garden secret"));
      const older = rowsOf(a, "chatgpt");
      const hosted = await boot([CHAT]);
      await wholeScope(hosted, CHAT);
      await a.deleteSource("chatgpt");
      expect(await hosted.tool("read_scope", { scope: CHAT })).toMatchObject({
        isError: true,
        body: { message: "This source was disconnected." },
      });
      show(a, older);
      await refusedToAll(hosted, "garden secret");
    });
  });

  it("stops a download at the limit, whatever length storage declares", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([CHAT], {
      hostedStreamReads: { maxSourceBytes: 100_000 },
    });
    const chunk = new Uint8Array(10_000);
    let sent = 0;
    let cancelled = 0;
    a.remote.intercept = async (_url, key) =>
      key === null
        ? undefined
        : new Response(
            new ReadableStream({
              pull(controller) {
                // Without the limit this ends only at 20 MB.
                if (sent >= 20_000_000) return controller.close();
                sent += chunk.length;
                controller.enqueue(chunk);
              },
              cancel: () => void cancelled++,
            }),
          );
    expect(await hosted.tool("read_scope", { scope: CHAT })).toMatchObject({
      isError: true,
      body: { message: TOO_LARGE, retryable: false },
    });
    expect(cancelled).toBeGreaterThan(0);
    expect(sent).toBeLessThan(300_000);
  });

  it("does not load for a live call what only an abandoned one wanted", async () => {
    const a = await account();
    const titles = ["garden plans"];
    await a.collect("chatgpt", chats(...titles));
    await a.collect("anthropic", chats(...titles));
    await a.collect("spotify", tracks(...titles));
    await a.collect("github", {
      repositories: [{ id: "r1", name: "garden repo" }],
    });
    const REPOSITORIES = "pdpp.github.repositories";
    const hosted = await boot([CHAT, CLAUDE, SPOTIFY, REPOSITORIES], {
      hostedStreamReads: { waitMs: 1_000 },
    });
    let release = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    a.remote.intercept = async (_url, key) => {
      if (key) await held;
    };
    const abandoned = await hosted.tool("search_personal_context", {
      query: "garden",
      scopes: [CHAT, CLAUDE, SPOTIFY],
    });
    expect(abandoned.isError).toBe(true);
    // Two sources load at once; the third never had its turn.
    const begun = connectorsOf(a.remote.gets);
    expect(begun.size).toBe(2);
    const live = hosted.tool("read_scope", { scope: REPOSITORIES });
    release();
    const read = await live;
    expect(read.isError, JSON.stringify(read.body)).toBe(false);
    expect(connectorsOf(a.remote.gets)).toEqual(new Set([...begun, "github"]));
  });

  describe("when the grant changes while the data is read", () => {
    /** Two sources; `change` runs as the Gateway or storage next answers. */
    async function changing() {
      const a = await account();
      await a.collect("chatgpt", chats("garden plans"));
      await a.collect("spotify", tracks("garden song"));
      const gateway = gatewayClient({ scopes: [], revoked: false });
      const grants = { down: false };
      const hosted: Hosted = await boot([CHAT, SPOTIFY], {
        gatewayClient: {
          ...gateway,
          getGrant: async (id: string) => {
            if (grants.down) throw new Error("the Gateway is down");
            return gatewayClient(hosted.grant).getGrant(id);
          },
        },
      });
      return {
        hosted,
        grants,
        /** Runs `change` with the first request `on` picks, once. */
        during(on: (key: string | null) => boolean, change: () => void) {
          a.remote.intercept = async (_url, key) => {
            if (!on(key)) return;
            a.remote.intercept = undefined;
            change();
          };
        },
        /** Runs `change` with the last answer `call` gets from the Gateway. */
        async atLast<T>(call: () => Promise<T>, change: () => void) {
          let requests = 0;
          a.remote.intercept = undefined;
          await call();
          a.remote.intercept = async () => void requests++;
          await call();
          let left = requests;
          a.remote.intercept = async () => {
            if (--left === 0) change();
          };
          const answer = await call();
          expect(left).toBeLessThanOrEqual(0);
          a.remote.intercept = undefined;
          return answer;
        },
      };
    }

    it("lists only what the grant still covers", async () => {
      const { hosted, during } = await changing();
      during(
        (key) => key !== null,
        () => (hosted.grant.scopes = [SPOTIFY]),
      );
      const narrowed = await hosted.get("/v1/data", "grantee");
      expect(narrowed.status).toBe(200);
      const body = await narrowed.json();
      expect(body).toMatchObject({ total: 1, scopes: [{ scope: SPOTIFY }] });
      expect(JSON.stringify(body)).not.toContain("chatgpt");

      during(
        () => true,
        () => (hosted.grant.revoked = true),
      );
      const revoked = await hosted.get("/v1/data", "grantee");
      expect(revoked.status).toBe(403);
      expect(await revoked.text()).not.toContain(SPOTIFY);
    });

    it.each(["versions", "lineage"])(
      "gives no %s of a scope once it is revoked",
      async (kind) => {
        const { hosted, during } = await changing();
        const path = `/v1/data/${CHAT}/${kind}`;
        expect((await hosted.get(path, "grantee")).status).toBe(200);
        during(
          () => true,
          () => (hosted.grant.revoked = true),
        );
        expect((await hosted.get(path, "grantee")).status).toBe(403);
      },
    );

    /** Every part of a search answer, as text: none may name a lost scope. */
    const search = async (hosted: Hosted) =>
      hosted.tool("search_personal_context", { query: "garden" });

    it("gives no search result, name or error of a grant revoked meanwhile", async () => {
      const { hosted, atLast } = await changing();
      const { isError, body } = await atLast(
        () => search(hosted),
        () => (hosted.grant.revoked = true),
      );
      expect(isError).toBe(true);
      expect(body).toEqual({
        error: "access_not_confirmed",
        retryable: true,
        message: expect.any(String),
      });
    });

    it.each([
      [CHAT, "garden plans", SPOTIFY],
      [SPOTIFY, "garden song", CHAT],
    ])(
      "keeps the results of %s when only the other scope is taken back",
      async (kept, title, lost) => {
        const { hosted, atLast } = await changing();
        const { isError, body } = await atLast(
          () => search(hosted),
          () => (hosted.grant.scopes = [kept]),
        );
        expect(isError).toBe(false);
        expect(body.results).toHaveLength(1);
        expect(body.results[0].preview).toContain(title);
        expect(body).toMatchObject({ searchedScopes: [kept], errors: [] });
        expect(JSON.stringify(body)).not.toContain(lost);
      },
    );

    it("answers no search when the grant cannot be checked again", async () => {
      const { hosted, atLast, grants } = await changing();
      const { isError, body } = await atLast(
        () => search(hosted),
        () => (grants.down = true),
      );
      expect(isError).toBe(true);
      expect(body).toEqual(UNCONFIRMED);
    });

    it("gives no list of blocks once it is revoked", async () => {
      const { hosted, atLast } = await changing();
      const list = () => hosted.tool("list_scope_blocks", { scope: CHAT });
      expect(JSON.stringify((await list()).body)).toContain("$.data");
      const { isError, body } = await atLast(
        list,
        () => (hosted.grant.revoked = true),
      );
      expect(isError).toBe(true);
      expect(JSON.stringify(body)).not.toMatch(/\$\.data|sizeBytes/);
    });
  });

  describe.each([
    ["every source loads", false],
    ["no source loads", true],
  ])("checks the grant when %s", (_what, storageDown) => {
    const CALLS: [string, Record<string, unknown>][] = [
      ["read_scope", { scope: CHAT }],
      ["list_scope_blocks", { scope: CHAT }],
      ["search_personal_context", { query: "plans" }],
      ["list_granted_scopes", {}],
      ["list_granted_sources", {}],
    ];
    async function start() {
      const a = await account();
      await a.collect("chatgpt", chats("garden plans"));
      await a.collect("spotify", tracks("garden song"));
      if (storageDown)
        a.remote.intercept = async (_url, key) =>
          key ? new Response("down", { status: 503 }) : undefined;
      const gateway = gatewayClient({ scopes: [], revoked: false });
      const grants = { down: false };
      const hosted: Hosted = await boot([CHAT, SPOTIFY], {
        gatewayClient: {
          ...gateway,
          getGrant: async (id: string) => {
            if (grants.down) throw new Error("the Gateway is down");
            return gatewayClient(hosted.grant).getGrant(id);
          },
        },
        hostedStreamReads: { waitMs: 1_000 },
      });
      return { hosted, grants };
    }

    it("and names nothing of a revoked one", async () => {
      const { hosted } = await start();
      hosted.grant.revoked = true;
      for (const [name, args] of CALLS) {
        const { body } = await hosted.tool(name, args);
        // The scope the caller itself named is the only one it may see.
        const told = JSON.stringify(body).replaceAll(CHAT, "");
        expect(told, name).not.toMatch(/chatgpt|spotify|garden/i);
      }
      for (const path of ["/v1/data", `/v1/data/${CHAT}`])
        expect((await hosted.get(path, "grantee")).status, path).toBe(403);
    });

    it("and never takes a check that cannot run for no data", async () => {
      const { hosted, grants } = await start();
      grants.down = true;
      for (const [name, args] of CALLS)
        expect(await hosted.tool(name, args), name).toEqual({
          isError: true,
          body: UNCONFIRMED,
        });
      for (const path of ["/v1/data", `/v1/data/${CHAT}`]) {
        const response = await hosted.get(path, "grantee");
        expect(response.status, path).toBeGreaterThanOrEqual(500);
        expect(await response.text(), path).not.toContain("garden");
      }
    });
  });

  it("serves a connection with a wildcard, a write entry and many scopes", async () => {
    const a = await account();
    await a.collect("chatgpt", {
      ...chats("garden plans"),
      messages: [{ id: 1, text: "garden words" }],
    });
    const others = Array.from(
      { length: 60 },
      (_, i) => `pdpp.source${i}.entries`,
    );
    const hosted = await boot([
      "write:memory.claude",
      ...others,
      "pdpp.chatgpt.*",
    ]);
    expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
    const listed = await hosted.tool("list_granted_scopes");
    const names = listed.body.scopes.map(
      ({ scope }: { scope: string }) => scope,
    );
    expect(names).toEqual([CHAT, CHAT_MESSAGES, ...others].sort());
    const search = await hosted.tool("search_personal_context", {
      query: "garden",
      scopes: ["pdpp.chatgpt.*"],
    });
    expect(search.body).toMatchObject({ errors: [] });
    expect(
      search.body.results.map(({ scope }: { scope: string }) => scope).sort(),
    ).toEqual([CHAT, CHAT_MESSAGES]);
    const listing = await hosted.get("/v1/data", "grantee");
    expect(await listing.json()).toMatchObject({ total: 2 });
  });

  it("uploads, deletes, registers and signs nothing, whichever route is asked", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const published: string[] = [];
    const publish = (what: string) => async () => {
      published.push(what);
      throw new Error(`${what} is not expected`);
    };
    const hosted = await boot([CHAT], {
      gatewayClient: new Proxy(
        gatewayClient({ scopes: [CHAT], revoked: false }),
        {
          get: (target, name, receiver) =>
            typeof name === "string" && /^(get|is|list|then)/.test(name)
              ? Reflect.get(target, name, receiver)
              : publish(String(name)),
        },
      ),
      additionsWriter: {
        storageAdapter: {
          urlForKey: (key: string) => `${STORAGE}/${key}`,
          download: publish("download"),
          exists: async () => false,
          upload: publish("upload"),
          delete: publish("delete"),
        },
        signer: {
          signAddData: publish("signAddData"),
          signGrantRegistration: publish("signGrantRegistration"),
        },
      } as unknown as CreateServerOptions["additionsWriter"],
    });
    const before = JSON.stringify([...a.gateway.versions]);
    const asked = new Set<string>();
    for (const path of ["", "/additions", `/${CHAT}`, `/${CHAT}/versions`])
      for (const verb of ["GET", "POST", "PUT", "DELETE"])
        asked.add(`${verb} /v1/data${path}`);
    for (const { method, path } of hosted.context.app.routes)
      for (const verb of method === "ALL" ? ["GET", "POST"] : [method])
        asked.add(`${verb} ${path.replace(/:\w+(\{[^}]*\})?\??/g, CHAT)}`);
    expect(asked.size).toBeGreaterThan(50);
    for (const one of asked) {
      const [verb, path] = one.split(" ") as [string, string];
      const url = path.replaceAll("*", "x");
      const isRead = verb === "GET" || verb === "HEAD";
      const body = isRead ? undefined : "{}";
      const response = await Promise.race([
        hosted.context.app.request(url, {
          method: verb,
          body,
          headers: {
            Authorization: url.startsWith("/enclave/")
              ? `Bearer ${TOKEN}`
              : await buildWeb3SignedHeader({
                  signMessage: (message) => owner.signMessage({ message }),
                  aud: hosted.context.config.server.origin!,
                  method: verb,
                  uri: url,
                  ...(body && { body: new TextEncoder().encode(body) }),
                }),
          },
        }),
        new Promise<null>((resolve) => setTimeout(resolve, 5_000, null)),
      ]);
      await response?.body?.cancel();
    }
    expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
    expect(published).toEqual([]);
    expect(a.remote.writes).toEqual([]);
    expect(JSON.stringify([...a.gateway.versions])).toBe(before);
    expect(new Set(hosted.signed)).toEqual(
      new Set(["cutover GET", "storage GET"]),
    );
  }, 60_000);

  it("serves no warm copy while the Gateway is down or shows less", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("first"));
    const log = logScope("chatgpt", "");
    const older = [...a.gateway.versions.get(log)!];
    await a.collect("chatgpt", chats("second"));
    const hosted = await boot([CHAT]);
    expect(await wholeScope(hosted, CHAT)).toContain("second");

    a.remote.intercept = async (_url, key) =>
      key === null ? new Response("down", { status: 503 }) : undefined;
    const down = await hosted.tool("read_scope", { scope: CHAT });
    expect(down).toMatchObject({
      isError: true,
      body: { message: CANNOT_REACH, retryable: true },
    });
    const listed = await hosted.tool("list_granted_scopes");
    expect(listed.body.scopes).toMatchObject([
      { scope: CHAT, dataStatus: "unavailable", reason: CANNOT_REACH },
    ]);

    // A Gateway that drops a source's control row has lost a write.
    a.remote.intercept = undefined;
    const control = controlScope("chatgpt", "");
    const rows = a.gateway.versions.get(control)!;
    const newest = a.gateway.versions.get(log)!;
    a.gateway.versions.delete(control);
    const lost = await hosted.tool("read_scope", { scope: CHAT });
    expect(lost).toMatchObject({
      isError: true,
      body: { message: CANNOT_REACH, retryable: true },
    });
    a.gateway.versions.set(control, rows);
    expect(await wholeScope(hosted, CHAT)).toContain("second");

    // Nor is an older log served, once a newer one was read.
    a.gateway.versions.set(log, older);
    expect(await hosted.tool("read_scope", { scope: CHAT })).toMatchObject({
      isError: true,
      body: { message: CANNOT_REACH, retryable: true },
    });
    a.gateway.versions.set(log, newest);
    expect(await wholeScope(hosted, CHAT)).toContain("second");
  });

  it("refuses a Gateway behind the positions the host kept, and hands over new ones", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("first"));
    const saved: { connector: string; logPosition: number }[] = [];
    const first = await boot([CHAT], {
      hostedStreamReads: {
        positions: {
          load: async () => [],
          save: async (position) => void saved.push(position),
        },
      },
    });
    await wholeScope(first, CHAT);
    expect(saved).toMatchObject([{ connector: "chatgpt", namespace: "" }]);
    const ahead = { ...saved[0]!, logPosition: saved[0]!.logPosition + 1 };
    const next = await boot([CHAT], {
      hostedStreamReads: {
        positions: {
          load: async () => [ahead as never],
          save: async () => undefined,
        },
      },
    });
    expect(await next.tool("read_scope", { scope: CHAT })).toMatchObject({
      isError: true,
      body: { message: CANNOT_REACH, retryable: true },
    });
  });

  it("names the source that failed and still answers from the others", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    await a.collect("spotify", tracks("garden song"));
    const key = [...a.blobs.keys()].find((name) => name.includes("chatgpt"))!;
    const good = a.blobs.get(key)!;
    const hosted = await boot([CHAT, SPOTIFY]);

    for (const [bytes, message, retryable] of [
      [undefined, CANNOT_REACH, true],
      [
        Uint8Array.from(good, (byte, i) => (i > 40 ? byte ^ 1 : byte)),
        "Always-on needs to be set up again in Vana.",
        false,
      ],
    ] as const) {
      if (bytes) a.blobs.set(key, bytes);
      else a.blobs.delete(key);
      const read = await hosted.tool("read_scope", { scope: CHAT });
      expect(read).toMatchObject({
        isError: true,
        body: { message, retryable },
      });

      const listed = await hosted.tool("list_granted_scopes");
      expect(listed.body).toMatchObject({
        scopes: [
          { scope: CHAT, dataStatus: "unavailable", reason: message },
          { scope: SPOTIFY },
        ],
      });
      const search = await hosted.tool("search_personal_context", {
        query: "garden",
      });
      expect(search.body).toMatchObject({
        results: [{ scope: SPOTIFY }],
        errors: [
          { scope: CHAT, error: "scope_unavailable", bodyPreview: message },
        ],
        notice:
          "ChatGPT couldn't be loaded, so these results don't include it.",
      });
      const viaHttp = await hosted.get("/v1/data");
      expect(await viaHttp.json()).toMatchObject({
        scopes: [{ scope: SPOTIFY }],
        sources: expect.arrayContaining([
          expect.objectContaining({
            source: "chatgpt",
            state: "failed",
            message,
          }),
        ]),
      });
    }
    a.blobs.set(key, good);
    expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
  });

  it("refuses a source above the limit, beside one that fits", async () => {
    const a = await account();
    await a.collect("chatgpt", {
      conversations: [{ id: 1, title: randomUUID().repeat(400) }],
    });
    await a.collect("spotify", tracks("garden song"));
    const hosted = await boot([CHAT, SPOTIFY], {
      hostedStreamReads: { maxSourceBytes: 8_000 },
    });
    expect(await hosted.tool("read_scope", { scope: CHAT })).toMatchObject({
      isError: true,
      body: { message: TOO_LARGE, retryable: false },
    });
    expect(await wholeScope(hosted, SPOTIFY)).toContain("garden song");
  });

  it("answers within its wait while a source still loads, and shares that load", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    await a.collect("spotify", tracks("garden song"));
    await a.collect("anthropic", chats("garden notes"));
    const hosted = await boot([CHAT, SPOTIFY, CLAUDE], {
      hostedStreamReads: { waitMs: 2_000 },
    });
    let release = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    a.remote.intercept = async (_url, key) => {
      if (key?.includes("chatgpt")) await held;
    };
    const [read, search, other] = await Promise.all([
      hosted.tool("read_scope", { scope: CHAT }),
      hosted.tool("search_personal_context", { query: "garden" }),
      hosted.tool("read_scope", { scope: CLAUDE }),
    ]);
    expect(read).toMatchObject({
      isError: true,
      body: { message: LOADING, retryable: true },
    });
    expect(
      search.body.results.map((hit: { scope: string }) => hit.scope).sort(),
    ).toEqual([CLAUDE, SPOTIFY]);
    expect(search.body.errors).toMatchObject([
      { scope: CHAT, error: "scope_unavailable", bodyPreview: LOADING },
    ]);
    expect(other.isError).toBe(false);
    release();
    await vi.waitFor(async () =>
      expect((await hosted.tool("read_scope", { scope: CHAT })).isError).toBe(
        false,
      ),
    );
    const chatObjects = a.remote.gets.filter((key) => key.includes("chatgpt"));
    expect(chatObjects).toHaveLength(new Set(chatObjects).size);
  });

  it.each(["*", "pdpp.*"])(
    "searches the ready sources of a %s grant and names the stalled one",
    async (pattern) => {
      const a = await account();
      await a.collect("chatgpt", chats("garden plans"));
      await a.collect("spotify", tracks("garden song"));
      await a.collect("anthropic", chats("garden notes"));
      const hosted = await boot([pattern], {
        hostedStreamReads: { waitMs: 2_000 },
      });
      let release = () => {};
      const held = new Promise<void>((resolve) => (release = resolve));
      a.remote.intercept = async (_url, key) => {
        if (key?.includes("chatgpt")) await held;
      };
      const search = await hosted.tool("search_personal_context", {
        query: "garden",
      });
      release();
      expect(search.isError).toBe(false);
      expect(
        search.body.results.map((hit: { scope: string }) => hit.scope),
      ).toEqual(expect.arrayContaining([CLAUDE, SPOTIFY]));
      expect(search.body.errors).toMatchObject([
        {
          scope: "pdpp.chatgpt.*",
          error: "scope_unavailable",
          bodyPreview: LOADING,
        },
      ]);
      expect(search.body.notice).toContain("ChatGPT couldn't be loaded");
    },
  );

  it.each(["*", "pdpp.*"])(
    "names the sources of a %s grant that lost their control row",
    async (pattern) => {
      const a = await account();
      await a.collect("chatgpt", chats("garden plans"));
      await a.collect("spotify", tracks("garden song"));
      await a.collect("anthropic", chats("garden notes"));
      await a.deleteSource("anthropic");
      const search = async (hosted: Hosted) => {
        const { isError, body } = await hosted.tool("search_personal_context", {
          query: "garden",
        });
        expect(isError).toBe(false);
        return {
          found: body.results.map((hit: { scope: string }) => hit.scope),
          failed: (body.errors ?? []).map(
            (error: { scope: string }) => error.scope,
          ),
        };
      };
      const warm = await boot([pattern]);
      // A source the owner deleted is not a failure.
      expect(await search(warm)).toEqual({
        found: expect.arrayContaining([CHAT, SPOTIFY]),
        failed: [],
      });
      a.gateway.versions.delete(controlScope("chatgpt", ""));
      const lost = { found: [SPOTIFY], failed: ["pdpp.chatgpt.*"] };
      // One server read the source before; the other never saw it.
      expect(await search(warm)).toEqual(lost);
      expect(await search(await boot([pattern]))).toEqual(lost);
      // The Gateway shows nothing of it, and only one of them can know.
      for (const scope of [...a.gateway.versions.keys()])
        if (parseScope(scope)?.connector === "chatgpt")
          a.gateway.versions.delete(scope);
      expect(await search(warm)).toEqual(lost);
      expect(await search(await boot([pattern]))).toEqual({
        found: [SPOTIFY],
        failed: [],
      });
    },
  );

  it("ends the load and the read after it within one wait", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([CHAT], { hostedStreamReads: { waitMs: 400 } });
    await vi.waitFor(() => wholeScope(hosted, CHAT), 5_000);
    const listings = { all: 0, slowFrom: Infinity };
    a.remote.intercept = async (url, key) => {
      if (key !== null || url.pathname.includes("cutover")) return;
      if (++listings.all >= listings.slowFrom)
        await new Promise((resolve) => setTimeout(resolve, 1_500));
    };
    await wholeScope(hosted, CHAT);
    // The load answers in time, and the Gateway is slow to confirm it.
    listings.slowFrom = listings.all;
    listings.all = 0;
    const start = Date.now();
    const read = await hosted.tool("read_scope", { scope: CHAT });
    expect(read).toMatchObject({ isError: true, body: { retryable: true } });
    expect(Date.now() - start).toBeLessThan(1_000);
  });

  it.each([`/v1/data/${CHAT}`, "/v1/data"])(
    "ends GET %s within one wait, the check of the mode included",
    async (path) => {
      const a = await account();
      const receipt = a.remote.receipt;
      a.remote.receipt = null;
      const hosted = await boot([CHAT], {
        hostedStreamReads: { waitMs: 2_000 },
      });
      await hosted.tool("read_scope", { scope: CHAT });
      await a.collect("chatgpt", chats("garden plans"));
      a.remote.receipt = receipt;
      a.remote.intercept = async (url, key) => {
        if (key) await new Promise(() => {});
        if (url.pathname.endsWith("cutover/status"))
          await new Promise((resolve) => setTimeout(resolve, 1_500));
      };
      const start = Date.now();
      const response = await hosted.get(path, "grantee");
      expect(Date.now() - start).toBeLessThan(2_500);
      expect(await response.text()).toContain(LOADING);
    },
  );

  it("answers from a warm source while reads of a stalled one wait", async () => {
    const a = await account();
    await a.collect("spotify", tracks("garden song"));
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([CHAT, SPOTIFY], {
      hostedStreamReads: { waitMs: 4_000 },
    });
    await wholeScope(hosted, SPOTIFY);
    let release = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    a.remote.intercept = async (_url, key) => {
      if (key?.includes("chatgpt")) await held;
    };
    let waiting = 3;
    // More than may hold a whole scope at once.
    const stalled = Array.from({ length: 3 }, () =>
      hosted.tool("read_scope", { scope: CHAT }).finally(() => waiting--),
    );
    await vi.waitFor(() =>
      expect(connectorsOf(a.remote.gets)).toContain("chatgpt"),
    );
    expect(await wholeScope(hosted, SPOTIFY)).toContain("garden song");
    expect(waiting).toBe(3);
    release();
    for (const read of await Promise.all(stalled))
      expect(read.isError).toBe(false);
  });

  it("loads a cold source while the first download of another stalls", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    await a.collect("spotify", tracks("garden song"));
    const hosted = await boot([CHAT, SPOTIFY], {
      hostedStreamReads: { waitMs: 4_000 },
    });
    let release = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    a.remote.intercept = async (_url, key) => {
      if (key?.includes("chatgpt")) await held;
    };
    const stalled = hosted.tool("read_scope", { scope: CHAT });
    await vi.waitFor(() =>
      expect(connectorsOf(a.remote.gets)).toEqual(new Set(["chatgpt"])),
    );
    expect(await wholeScope(hosted, SPOTIFY)).toContain("garden song");
    release();
    expect((await stalled).isError).toBe(false);
  });

  describe("while the Gateway hangs on a grant", () => {
    /**
     * A read asks for its grant when it starts, before it reads and before it
     * answers. `hang(n)` starts one whose check hangs after `n` have passed.
     */
    async function hanging() {
      const a = await account();
      await a.collect("chatgpt", chats("garden plans"));
      await a.collect("spotify", tracks("garden song"));
      const scopes = [CHAT, SPOTIFY];
      const gateway = gatewayClient({ scopes, revoked: false });
      let passes = Infinity;
      let hung = 0;
      const hosted = await boot(scopes, {
        gatewayClient: {
          ...gateway,
          getGrant: (id: string) => {
            if (passes-- > 0) return gateway.getGrant(id);
            passes = Infinity;
            hung++;
            return new Promise<never>(() => {});
          },
        },
      });
      for (const scope of scopes) await wholeScope(hosted, scope);
      const hang = async (after: number, args: Record<string, unknown>) => {
        const before = hung;
        passes = after;
        const read = hosted.tool("read_scope", { scope: CHAT, ...args });
        await vi.waitFor(() => expect(hung).toBe(before + 1));
        return { read };
      };
      /** How long a read of another source takes now. */
      const otherRead = async () => {
        const start = Date.now();
        expect(await wholeScope(hosted, SPOTIFY)).toContain("garden song");
        return Date.now() - start;
      };
      return { hang, otherRead };
    }

    it.each([
      ["before they read", 1, 1_000],
      ["with the data in memory", 2, 7_000],
    ])(
      "refuses two reads that hang %s, and answers a third",
      async (_when, after, limit) => {
        const { hang, otherRead } = await hanging();
        const stuck = [await hang(after, {}), await hang(after, {})];
        expect(await otherRead()).toBeLessThan(limit);
        for (const { read } of stuck) {
          const { isError, body } = await read;
          expect(isError).toBe(true);
          expect(body).toMatchObject({
            message: expect.stringContaining("could not confirm your access"),
            retryable: true,
          });
        }
      },
      20_000,
    );

    it("gives the turn of a read that timed out to the next one", async () => {
      const { hang, otherRead } = await hanging();
      const stuck = [
        await hang(2, { timeoutMs: 1_000 }),
        await hang(2, { timeoutMs: 1_000 }),
      ];
      for (const { read } of stuck)
        expect((await read).body.error).toBe("scope_read_timeout");
      expect(await otherRead()).toBeLessThan(1_000);
    }, 20_000);
  });

  it("checks the mode of an account that may still switch for each call, and never after", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const { receipt } = a.remote;
    a.remote.receipt = null;
    const hosted = await boot([CHAT]);
    await vi.waitFor(() =>
      expect(hosted.context.syncManager!.getStatus().lastSync).not.toBeNull(),
    );
    const cost = async (call: () => Promise<unknown>) => {
      const reads = () =>
        a.remote.requests.filter((line) => line.endsWith("cutover/status"))
          .length;
      const before = reads();
      await call();
      return reads() - before;
    };
    const read = () => hosted.tool("read_scope", { scope: CHAT });
    // Once to load, and once more before an answer from old files leaves.
    expect(await cost(read)).toBe(2);
    a.remote.receipt = receipt;
    // The call that finds the switch also reads the stream.
    expect(
      await cost(async () => expect((await read()).isError).toBe(false)),
    ).toBe(1);
    expect(await cost(read)).toBe(0);
    expect(await cost(() => hosted.get(`/v1/data/${CHAT}`))).toBe(0);
  });

  describe("with more granted sources than fit in memory together", () => {
    const CONNECTORS = ["chatgpt", "anthropic", "spotify", "github"];
    const SCOPES = [CHAT, CLAUDE, SPOTIFY, "pdpp.github.repositories"];
    async function crowded(scopes: string[], waitMs = 10_000) {
      const a = await account();
      for (const [i, connector] of CONNECTORS.entries())
        await a.collect(connector, {
          [SCOPES[i]!.split(".")[2]!]: [
            { id: 1, name: `needle ${randomUUID().repeat(200)}` },
          ],
        });
      const sizes = CONNECTORS.map((connector) =>
        [...a.blobs]
          .filter(([key]) => key.startsWith(`pdpp.${connector}`))
          .reduce((sum, [, bytes]) => sum + bytes.length, 0),
      );
      const largest = Math.max(...sizes);
      // Room for one and a half: no two are ever held at once.
      expect(Math.min(...sizes) * 2).toBeGreaterThan(largest * 1.5);
      const hosted = await boot(scopes, {
        hostedStreamReads: {
          maxSourceBytes: Math.ceil(largest * 1.2),
          maxTotalBytes: Math.ceil(largest * 1.5),
          waitMs,
        },
      });
      return { a, hosted };
    }
    const found = (body: { results: { scope: string }[] }) =>
      body.results.map(({ scope }) => scope).sort();

    it("answers each source, alone and to concurrent calls", async () => {
      const { hosted } = await crowded(SCOPES);
      for (const scope of [...SCOPES, ...SCOPES])
        expect(await wholeScope(hosted, scope)).toContain("needle");
      const answers = await Promise.all(
        [...SCOPES, ...SCOPES, ...SCOPES].map((scope) =>
          hosted.tool("read_scope", { scope }),
        ),
      );
      for (const { isError, body } of answers)
        expect(isError, JSON.stringify(body)).toBe(false);
    }, 60_000);

    it.each([
      ["named one by one", SCOPES, SCOPES],
      // A pattern also finds the source by its connector's name.
      [
        "under a pattern",
        ["pdpp.*"],
        [...SCOPES, "pdpp.anthropic.conversations"],
      ],
    ])(
      "lists and searches all of them in turn, %s",
      async (_how, scopes, all) => {
        const { hosted } = await crowded(scopes);
        const listed = await hosted.tool("list_granted_scopes");
        expect(
          listed.body.scopes.map(
            (entry: { scope: string; dataStatus: string }) =>
              `${entry.scope} ${entry.dataStatus}`,
          ),
        ).toEqual([...all].sort().map((scope) => `${scope} unknown`));
        const searches = await Promise.all(
          Array.from({ length: 3 }, () =>
            hosted.tool("search_personal_context", { query: "needle" }),
          ),
        );
        for (const { body } of searches) {
          expect(body.errors).toEqual([]);
          expect(body.notice).toBeUndefined();
          expect(found(body)).toEqual([...all].sort());
        }
      },
      60_000,
    );

    it.each(["*", "pdpp.*"])(
      "searches every source of a %s grant while storage is slow",
      async (pattern) => {
        const { a, hosted } = await crowded([pattern], 25_000);
        a.remote.intercept = async (_url, key) => {
          if (key) await new Promise((resolve) => setTimeout(resolve, 1_200));
        };
        const { body } = await hosted.tool("search_personal_context", {
          query: "needle",
          maxResults: 50,
        });
        expect(body.errors).toEqual([]);
        expect(body.notice).toBeUndefined();
        expect(found(body)).toEqual(expect.arrayContaining([...SCOPES].sort()));
      },
      60_000,
    );

    it("lists over HTTP what fits, and says why the rest is left out", async () => {
      const { hosted } = await crowded(SCOPES);
      const listing = (await (
        await hosted.get("/v1/data", "grantee")
      ).json()) as {
        scopes: unknown[];
        sources: { state: string; message?: string; retryable?: boolean }[];
      };
      expect(listing.scopes).toHaveLength(1);
      const left = listing.sources.filter(({ state }) => state === "failed");
      expect(left).toHaveLength(3);
      for (const source of left)
        expect(source).toMatchObject({
          message:
            "That is too much data for always-on to read at once. Ask about one source at a time.",
          retryable: false,
        });
    });
  });

  it("says so when the delivered key is not the account's", async () => {
    const a = await account("drk");
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([CHAT], {
      ownerSignature: undefined,
      ownerDrk: {
        drk: OTHER_DRK,
        ownerAddress: owner.address,
        streamRoot: "drk",
        active: true,
      },
    });
    expect(await hosted.tool("read_scope", { scope: CHAT })).toMatchObject({
      isError: true,
      body: {
        message: "Always-on needs to be set up again in Vana.",
        retryable: false,
      },
    });
  });

  it("reports itself ready to its host, and refuses reads once it stops", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([CHAT]);
    expect(await hosted.status()).toMatchObject({
      syncing: false,
      lastSync: expect.any(String),
      pendingFiles: 0,
      blocked: null,
    });
    expect(await hosted.ready("chatgpt.conversations")).toMatchObject([
      { state: "ready", dataVersion: 7 },
    ]);
    expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
    contexts.splice(contexts.indexOf(hosted.context), 1);
    await hosted.context.cleanup();
    const after = await hosted.tool("read_scope", { scope: CHAT });
    expect(after.isError).toBe(true);
    expect(JSON.stringify(after.body)).not.toContain("garden plans");
  });
});

/** The host's own start path, with only the Docker commands faked. */
describe("a host that starts the server of a switched account", () => {
  it.each([
    ["on", {}],
    ["off", undefined],
  ])("gets it with reads %s", async (reads, hostedStreamReads) => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    vi.stubGlobal("fetch", (async (input, init) =>
      new URL(String(input instanceof Request ? input.url : input)).hostname ===
      "127.0.0.1"
        ? networkFetch(input, init)
        : a.fetch(input, init)) as typeof fetch);
    const hosted = await boot([CHAT], {
      hostedStreamReads,
      hydrateScopes: [CHAT],
    });
    const { removed } = await acquireInContainer(hosted.context.app, {
      VANA_MASTER_KEY_SIGNATURE: SIGNATURE,
      PS_ACCESS_TOKEN: TOKEN,
      PS_SERVER_ADDRESS: server.address,
      PS_SERVER_PUBLIC_KEY: server.publicKey,
      PS_HYDRATE_SCOPES: CHAT,
    });
    expect(removed).toBe(false);
    // Nothing is loaded ahead of a read.
    expect(a.remote.gets).toEqual([]);
    if (reads === "on")
      expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
    else
      expect(await hosted.tool("read_scope", { scope: CHAT })).toMatchObject({
        isError: true,
        body: {
          message: "Always-on needs an update before it can read this source.",
        },
      });
  });
});

it("refuses the jobs of a switched account, and loads nothing for them", async () => {
  const a = await account();
  await a.collect("chatgpt", chats("garden plans"));
  const gatewayConfig = { chainId, contracts: config().gateway.contracts };
  const builder = {
    ownerAddress: owner.address,
    granteeAddress: grantee.key.address as Hex,
    publicKey: grantee.key.publicKey as Hex,
    appUrl: "https://assistant.test",
  };
  const granteeId = deriveBuilderId(builder, gatewayConfig);
  const grantId = `0x${"55".repeat(32)}` as Hex;
  const gateway = gatewayClient({ scopes: [CHAT], revoked: false });
  const grant = {
    ...(await gateway.getGrant(grantId))!,
    id: grantId,
    granteeId,
    expiresAt: "0",
    signature: await owner.signTypedData({
      domain: grantRegistrationDomain(gatewayConfig),
      types: GRANT_REGISTRATION_TYPES,
      primaryType: "GrantRegistration",
      message: {
        grantorAddress: owner.address,
        granteeId,
        scopes: [CHAT],
        grantVersion: 1n,
        expiresAt: 0n,
      },
    }),
  };
  const hosted = await boot([CHAT], {
    gatewayClient: {
      ...gateway,
      getGrant: async () => grant,
      getBuilder: async () => ({
        ...builder,
        id: granteeId,
        addedAt: "2026-01-21T10:00:00.000Z",
        signature: await owner.signTypedData({
          domain: builderRegistrationDomain(gatewayConfig),
          types: BUILDER_REGISTRATION_TYPES,
          primaryType: "BuilderRegistration",
          message: builder,
        }),
      }),
      getServer: async () => ({
        id: "server",
        ownerAddress: owner.address,
        publicKey: server.publicKey,
        revokedAt: null,
      }),
    } as unknown as GatewayClient,
    jobResultUpload: {
      storageEndpoint: STORAGE,
      agentEndpoint: "http://agent.test",
      accessToken: TOKEN,
      chainId,
    },
  });
  const request = {
    v: 1 as const,
    jobId: randomUUID(),
    owner: owner.address,
    builder: builder.granteeAddress,
    builderPublicKey: builder.publicKey,
    grantId,
    scope: CHAT,
    operation: "raw_read" as const,
    pinnedVersion: null,
    deadline: new Date(Date.now() + 60_000).toISOString(),
  };
  const response = await hosted.context.app.request(
    "/enclave/v1/jobs/execute",
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        request,
        auth: await buildWeb3SignedHeader({
          signMessage: (message) => grantee.account.signMessage(message),
          aud: GATEWAY,
          method: "POST",
          uri: "/v1/jobs/execute",
          body: canonicalJobRequestBytes(request),
        }),
      }),
    },
  );
  expect(await response.json()).toEqual({
    error: {
      code: "INTERNAL",
      message: "stream data is not available from this server",
      retryable: true,
    },
  });
  expect(response.status).toBe(500);
  expect(a.remote.gets).toEqual([]);
  expect(a.remote.writes).toEqual([]);
  // The same server serves the same scope to a read.
  expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
});

describe("the release of an answer", () => {
  it.each(["", "/versions", "/lineage"])(
    "names no source in an error once the grant is revoked: GET /v1/data/:scope%s",
    async (path) => {
      const a = await account();
      await a.collect("chatgpt", chats("garden"));
      const hosted = await boot([CHAT], {
        hostedStreamReads: { maxSourceBytes: 10 },
      });
      a.remote.intercept = async (_url, key) => {
        if (key) hosted.grant.revoked = true;
      };
      const answer = await hosted.get(`/v1/data/${CHAT}${path}`, "grantee");
      expect(hosted.grant.revoked).toBe(true);
      expect(answer.status).toBe(403);
      expect(await answer.text()).not.toMatch(/chatgpt/i);
    },
  );

  it.each([2, 3])(
    "does not bring back a deleted record when listing %i of a wildcard search is older",
    async (older) => {
      const a = await account();
      await a.collect("chatgpt", chats("garden secret", "kept"));
      const log = logScope("chatgpt", "");
      const old = [...a.gateway.versions.get(log)!];
      await a.collect("chatgpt", {}, { conversations: ["c0"] });
      const hosted = await boot(["*"]);
      let listings = 0;
      a.remote.intercept = async (url) => {
        if (url.pathname === "/v1/data" && ++listings === older)
          a.gateway.versions.set(log, old);
      };
      const found = await hosted.tool("search_personal_context", {
        query: "garden",
      });
      expect(JSON.stringify(found)).not.toContain("garden secret");
    },
  );

  it("names a source that a wildcard grant saw before and that is gone", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    await a.collect("spotify", tracks("garden song"));
    const hosted = await boot(["*"]);
    // Lists ChatGPT, and loads only Spotify.
    expect((await hosted.tool("read_scope", { scope: SPOTIFY })).isError).toBe(
      false,
    );
    for (const key of [...a.gateway.versions.keys()])
      if (parseScope(key)?.connector === "chatgpt")
        a.gateway.versions.delete(key);
    const { body } = await hosted.tool("search_personal_context", {
      query: "garden",
    });
    expect(body.errors).toMatchObject([
      { scope: "pdpp.chatgpt.*", error: "scope_unavailable" },
    ]);
  });

  describe("after another request read a deletion", () => {
    /** `call` pauses at its n-th grant check, and the deletion is read. */
    async function overtaken<T>(
      n: number,
      call: (hosted: Hosted) => Promise<T>,
    ): Promise<{ answer: T; checks: number }> {
      const a = await account();
      await a.collect("chatgpt", chats("garden secret", "kept"));
      const gateway = gatewayClient({ scopes: [CHAT], revoked: false });
      let checks = 0;
      const paused = Promise.withResolvers<void>();
      const resumed = Promise.withResolvers<void>();
      const hosted = await boot([CHAT], {
        gatewayClient: {
          ...gateway,
          getGrant: async (id: string) => {
            if (++checks === n) {
              paused.resolve();
              await resumed.promise;
            }
            return gateway.getGrant(id);
          },
        },
      });
      const first = call(hosted);
      await Promise.race([paused.promise, first]);
      await a.collect("chatgpt", {}, { conversations: ["c0"] });
      expect(await wholeScope(hosted, CHAT)).not.toContain("garden secret");
      resumed.resolve();
      return { answer: await first, checks };
    }
    const asText = async (hosted: Hosted, path: string) => {
      const answer = await hosted.get(path, "grantee");
      return `${answer.status} ${await answer.text()}`;
    };

    it.each([2, 3, 4])("drops the older read at check %i", async (n) => {
      const viaMcp = await overtaken(n, (hosted) =>
        hosted.tool("read_scope", { scope: CHAT }),
      );
      expect(viaMcp.checks).toBeGreaterThanOrEqual(n);
      expect(JSON.stringify(viaMcp.answer)).not.toContain("garden secret");
      expect(JSON.stringify(viaMcp.answer)).toContain("kept");

      const viaHttp = await overtaken(n, (hosted) =>
        asText(hosted, `/v1/data/${CHAT}`),
      );
      expect(viaHttp.checks).toBeGreaterThanOrEqual(n);
      expect(viaHttp.answer).toMatch(/^200 /);
      expect(viaHttp.answer).not.toContain("garden secret");
      expect(viaHttp.answer).toContain("kept");
    });

    it("drops an older search", async () => {
      const { answer } = await overtaken(4, (hosted) =>
        hosted.tool("search_personal_context", { query: "garden" }),
      );
      expect(answer).toMatchObject({ isError: false, body: { results: [] } });
    });
  });

  it("ends when the data changes each time it is made", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("one"));
    let changes = 0;
    const gateway = gatewayClient({ scopes: [CHAT], revoked: false });
    let changing = false;
    const hosted: Hosted = await boot([CHAT], {
      gatewayClient: {
        ...gateway,
        getGrant: async (id: string) => {
          if (changing) {
            changing = false;
            changes++;
            await a.collect("chatgpt", chats(`title ${changes}`));
            await hosted.ready("*");
            await hosted.get("/v1/data");
            changing = true;
          }
          return gateway.getGrant(id);
        },
      },
    });
    changing = true;
    const viaMcp = await hosted.tool("read_scope", { scope: CHAT });
    expect(viaMcp).toEqual({ isError: true, body: UNCONFIRMED });
    const viaHttp = await hosted.get(`/v1/data/${CHAT}`, "grantee");
    expect(viaHttp.status).toBe(503);
    expect(await viaHttp.text()).toContain('"retryable":true');
  });

  describe("when the sources of a wildcard search change meanwhile", () => {
    /** A search that `change` runs in, once `isThen` a request of it. */
    async function searched(
      isThen: (url: URL, key: string | null, listings: number) => boolean,
      change: (a: Account, hosted: Hosted) => unknown,
    ) {
      const a = await account();
      await a.collect("chatgpt", chats("garden plans"));
      const hosted = await boot(["*"]);
      let listings = 0;
      let changed = false;
      a.remote.intercept = async (url, key) => {
        if (url.pathname === "/v1/data") listings++;
        if (changed || !isThen(url, key, listings)) return;
        changed = true;
        await change(a, hosted);
      };
      const { body } = await hosted.tool("search_personal_context", {
        query: "garden",
      });
      expect(changed).toBe(true);
      return body;
    }
    const scopesOf = (body: { results: { scope: string }[] }) =>
      [...new Set(body.results.map(({ scope }) => scope))].sort();

    it("finds what an import added to another scope of the source", async () => {
      const body = await searched(
        // After its discovery, and before it reads.
        (_url, _key, listings) => listings === 2,
        (a) =>
          a.collect("chatgpt", {
            ...chats("garden plans", "garden two"),
            messages: [{ id: "m", content: "garden message" }],
          }),
      );
      expect(scopesOf(body)).toEqual([CHAT, CHAT_MESSAGES]);
      expect(body.notice).toBeUndefined();
    });

    it("finds what an import added between the loads of a limited search", async () => {
      const a = await account();
      await a.collect("chatgpt", chats("garden one"));
      await a.collect("spotify", tracks("garden song"));
      const hosted = await boot(["*"]);
      let listings = 0;
      // The first load expanded ChatGPT; the second, for Spotify, sees more.
      a.remote.intercept = async (url) => {
        if (url.pathname === "/v1/data" && ++listings === 2)
          await a.collect("chatgpt", {
            ...chats("garden one", "garden two"),
            messages: [{ id: "m", content: "garden message" }],
          });
      };
      const { body } = await hosted.tool("search_personal_context", {
        query: "garden",
        maxScopes: 3,
        scopes: [
          "pdpp.chatgpt.*",
          "pdpp.github.*",
          "pdpp.slack.*",
          CHAT,
          "pdpp.spotify.*",
        ],
      });
      expect(listings).toBeGreaterThan(2);
      expect(scopesOf(body)).toEqual([CHAT, CHAT_MESSAGES, SPOTIFY]);
      expect(body.notice).toBeUndefined();
    });

    it("finds a source that another request saw first", async () => {
      const body = await searched(
        // Its discovery has the listing, and loads ChatGPT.
        (_url, key) => key !== null,
        async (a, hosted) => {
          await a.collect("spotify", tracks("garden song"));
          const other = await hosted.tool("read_scope", { scope: SPOTIFY });
          expect(other.isError).toBe(false);
        },
      );
      expect(scopesOf(body)).toEqual([CHAT, SPOTIFY]);
      expect(body.notice).toBeUndefined();
    });

    /** Before each answer leaves, `change` runs and another request reads it. */
    async function alwaysChanging(
      change: (a: Account, n: number) => Promise<void>,
      call: (hosted: Hosted) => ReturnType<Hosted["tool"]>,
    ) {
      const a = await account();
      await a.collect("chatgpt", chats("garden 0", "garden kept"));
      const gateway = gatewayClient({ scopes: ["*"], revoked: false });
      let changes = 0;
      let isChanging = false;
      const hosted: Hosted = await boot(["*"], {
        gatewayClient: {
          ...gateway,
          getGrant: async (id: string) => {
            if (isChanging) {
              isChanging = false;
              await change(a, ++changes);
              await hosted.get("/v1/data");
              isChanging = true;
            }
            return gateway.getGrant(id);
          },
        },
      });
      isChanging = true;
      const answer = await call(hosted);
      isChanging = false;
      expect(changes).toBeGreaterThanOrEqual(3);
      return answer;
    }
    const CHANGED =
      "New data arrived while this answer was made, so it may not include the newest. Ask again for the latest.";

    it.each(["search_personal_context", "list_granted_scopes"])(
      "answers %s during an import that does not end, and says so",
      async (name) => {
        const { isError, body } = await alwaysChanging(
          (a, n) =>
            a.collect("chatgpt", {
              conversations: [{ id: `n${n}`, title: `garden ${n}` }],
            }),
          (hosted) =>
            hosted.tool(
              name,
              name === "list_granted_scopes" ? {} : { query: "garden" },
            ),
        );
        expect(isError, JSON.stringify(body)).toBe(false);
        expect(body.notice).toBe(CHANGED);
        if (name === "search_personal_context")
          expect(JSON.stringify(body.results)).toContain("garden kept");
        else expect(JSON.stringify(body.scopes)).toContain(CHAT);
      },
    );

    it.each([
      [
        "a record",
        (a: Account, n: number) =>
          a.collect(
            "chatgpt",
            {
              conversations: [{ id: `c${n + 1}`, title: "garden" }],
            },
            { conversations: [`c${n - 1}`] },
          ),
      ],
      [
        "the source",
        async (a: Account, n: number) => {
          await a.deleteSource("chatgpt");
          await a.collect("chatgpt", chats(`new ${n}`));
        },
      ],
    ])("gives no answer when each change deletes %s", async (_what, change) => {
      const answer = await alwaysChanging(change, (hosted) =>
        hosted.tool("search_personal_context", { query: "garden" }),
      );
      expect(answer).toEqual({ isError: true, body: UNCONFIRMED });
    });
  });

  it("reports only the reads of the answer that leaves", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    await a.collect("spotify", tracks("garden song"));
    const grant: Grant = { scopes: [CHAT, SPOTIFY], revoked: false };
    const reported: string[] = [];
    let checks = 0;
    const hosted = await boot(grant.scopes, {
      gatewayClient: {
        ...gatewayClient(grant),
        getGrant: async (id: string) => {
          if (++checks === 6) grant.scopes = [SPOTIFY];
          return gatewayClient(grant).getGrant(id);
        },
      },
      readFulfillmentReporter: {
        report: async ({ scope }) => void reported.push(scope),
      },
    });
    const { body } = await hosted.tool("search_personal_context", {
      query: "garden",
    });
    expect(body.searchedScopes).toEqual([SPOTIFY]);
    expect(reported).toEqual([SPOTIFY]);

    reported.length = 0;
    expect((await hosted.get(`/v1/data/${SPOTIFY}`, "grantee")).status).toBe(
      200,
    );
    expect(reported).toEqual([SPOTIFY]);
  });

  it("leaves no record over HTTP of an answer that was refused", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const grant: Grant = { scopes: [CHAT], revoked: false };
    const reported: string[] = [];
    let checks = 0;
    let revokeAt = Infinity;
    const hosted = await boot([CHAT], {
      gatewayClient: {
        ...gatewayClient(grant),
        getGrant: async (id: string) => {
          if (++checks === revokeAt) grant.revoked = true;
          return gatewayClient(grant).getGrant(id);
        },
      },
      readFulfillmentReporter: {
        report: async ({ scope }) => void reported.push(scope),
      },
    });
    const logged = async () => {
      const response = await hosted.get("/v1/access-logs");
      const { logs } = (await response.json()) as { logs: { scope: string }[] };
      return logs.map(({ scope }) => scope);
    };
    expect((await hosted.get(`/v1/data/${CHAT}`, "grantee")).status).toBe(200);
    expect(reported).toEqual([CHAT]);
    expect(await logged()).toEqual([CHAT]);

    // The last check of the same read: its answer is made by then.
    revokeAt = checks * 2;
    expect((await hosted.get(`/v1/data/${CHAT}`, "grantee")).status).toBe(403);
    expect(checks).toBe(revokeAt);
    expect(reported).toEqual([CHAT]);
    expect(await logged()).toEqual([CHAT]);
  });

  it.each(["http", "mcp"])(
    "does not give over %s what was deleted while its access was logged",
    async (route) => {
      const a = await account();
      await a.collect("chatgpt", chats("garden before"));
      const writer = accessLog.createAccessLogWriter;
      let whileLogged: (() => Promise<void>) | undefined;
      vi.spyOn(accessLog, "createAccessLogWriter").mockImplementation((dir) => {
        const logs = writer(dir);
        return {
          async write(entry) {
            const action = whileLogged;
            whileLogged = undefined;
            await action?.();
            await logs.write(entry);
          },
        };
      });
      try {
        const hosted = await boot([CHAT]);
        let seen = false;
        whileLogged = async () => {
          await a.deleteSource("chatgpt");
          const listing = (await (await hosted.get("/v1/data")).json()) as {
            sources: { state: string }[];
          };
          seen = listing.sources.some(({ state }) => state === "deleted");
        };
        const answer =
          route === "http"
            ? await (async () => {
                const response = await hosted.get(
                  `/v1/data/${CHAT}`,
                  "grantee",
                );
                return `${response.status} ${await response.text()}`;
              })()
            : JSON.stringify(await hosted.tool("read_scope", { scope: CHAT }));
        expect(seen).toBe(true);
        expect(answer).not.toContain("garden before");
        expect(answer).toMatch(/"retryable":\s?true/);
        if (route === "http") expect(answer).toMatch(/^503 /);
      } finally {
        vi.mocked(accessLog.createAccessLogWriter).mockRestore();
      }
    },
  );

  it("leaves no record of a search continuation it refused", async () => {
    const a = await account();
    await a.collect(
      "chatgpt",
      chats(
        ...Array.from(
          { length: 8 },
          (_, i) => `garden ${i} ${"text".repeat(3000)}`,
        ),
      ),
    );
    const reported: string[] = [];
    const hosted = await boot([CHAT], {
      readFulfillmentReporter: {
        report: async ({ scope }) => void reported.push(scope),
      },
    });
    const logged = async () => {
      const response = await hosted.get("/v1/access-logs");
      return ((await response.json()) as { logs: unknown[] }).logs.length;
    };
    const search = (cursor?: string) =>
      hosted.tool("search_personal_context", {
        query: "garden",
        limit: 1,
        cursor,
      });
    const first = await search();
    expect(first.body.nextSearchCursor).toBeTruthy();
    const before = await logged();
    reported.length = 0;
    await a.collect("chatgpt", chats("garden new"));
    const second = await search(first.body.nextSearchCursor);
    expect(second.body.error).toBe("search_cursor_stale");
    expect(await logged()).toBe(before);
    expect(reported).toEqual([]);
  });

  it("gives a limited search's places to the scopes granted now", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    await a.collect("spotify", tracks("garden song"));
    const grant: Grant = { scopes: [CHAT, SPOTIFY], revoked: false };
    const hosted = await boot(grant.scopes, {
      gatewayClient: gatewayClient(grant),
    });
    // The stored grant still names ChatGPT, which comes first.
    grant.scopes = [SPOTIFY];
    const answer = await hosted.tool("search_personal_context", {
      query: "garden",
      maxScopes: 1,
    });
    expect(answer.isError).toBe(false);
    expect(answer.body.searchedScopes).toEqual([SPOTIFY]);
    expect(JSON.stringify(answer.body)).not.toContain("garden plans");
  });

  it("counts a scope once when a later pattern covers it too", async () => {
    const a = await account();
    await a.collect("chatgpt", {
      ...chats("garden plans"),
      messages: [{ id: "m", content: "garden message" }],
    });
    await a.collect("spotify", tracks("garden song"));
    await a.deleteSource("spotify");
    const hosted = await boot(["*"]);
    const { body } = await hosted.tool("search_personal_context", {
      query: "garden",
      scopes: [CHAT, SPOTIFY, "pdpp.chatgpt.*"],
      maxScopes: 2,
    });
    expect(body.searchedScopes).toEqual([CHAT, CHAT_MESSAGES]);
    expect(body.skippedScopes).toEqual([]);
  });

  it.each(["absent", "deleted"])(
    "keeps a limited search to its places when a scope was %s and a later pattern loads it",
    async (state) => {
      const a = await account();
      await a.collect("chatgpt", chats("garden start"));
      if (state === "deleted") await a.deleteSource("chatgpt");
      const hosted = await boot(["*"]);
      let listings = 0;
      a.remote.intercept = async (url) => {
        if (url.pathname === "/v1/data" && ++listings === 2) {
          await a.collect("chatgpt", {
            ...chats("garden after"),
            messages: [{ id: "m", content: "garden new" }],
          });
        }
      };
      const { body } = await hosted.tool("search_personal_context", {
        query: "garden",
        scopes: [CHAT_MESSAGES, "pdpp.chatgpt.*"],
        maxScopes: 1,
      });
      expect(listings).toBeGreaterThanOrEqual(2);
      expect({
        errors: body.errors,
        searched: body.searchedScopes,
        matches: body.results.map((result: { scope: string }) => result.scope),
      }).toEqual({
        errors: [],
        searched: [CHAT_MESSAGES],
        matches: [CHAT_MESSAGES],
      });
    },
  );

  it("says that the last import of a source did not finish", async () => {
    const a = await account();
    const { intake } = a.desktop;
    await intake.begin("run", {
      connector: "chatgpt",
      artifactDigest: "chatgpt",
      wantFull: true,
      join: true,
      connect: true,
      observedAt: Date.UTC(2026, 0, 21, 10),
      owner: { address: owner.address, leaseId: null },
    });
    await intake.batch("run", {
      batch: 0,
      records: [
        { stream: "conversations", data: { id: "a", title: "garden" } },
      ],
    });
    await intake.end(
      "run",
      endRequest({
        lastBatch: 0,
        streams: ["conversations"],
        live: ["conversations"],
        finish: "certified_failed_done",
      }),
    );
    await a.desktop.cycle();
    const hosted = await boot([CHAT]);
    const message =
      "The last import of ChatGPT didn't finish, so some of it may be missing.";
    for (const name of ["read_scope", "list_scope_blocks"])
      expect(await hosted.tool(name, { scope: CHAT }), name).toMatchObject({
        isError: false,
        body: { warnings: [{ code: "incomplete_collection", message }] },
      });
    for (const query of ["garden", "nothing"])
      expect(
        (await hosted.tool("search_personal_context", { query })).body.notice,
      ).toBe(message);
    const listed = await hosted.tool("list_granted_scopes");
    expect(listed.body.scopes).toMatchObject([
      {
        scope: CHAT,
        dataStatus: "incomplete",
        reason: expect.stringContaining(message),
      },
    ]);
    // A grantee's listing leaves the scope out, and says why nothing is there.
    const viaHttp = await hosted.get("/v1/data", "grantee");
    expect(await viaHttp.json()).toMatchObject({
      scopes: [],
      sources: [
        { source: "chatgpt", state: "incomplete", message, scopes: [CHAT] },
      ],
    });
    expect((await (await hosted.get("/v1/data")).json()).sources).toMatchObject(
      [{ source: "chatgpt", state: "ready" }],
    );

    await a.collect("chatgpt", chats("garden", "more"));
    expect(
      await (await hosted.get("/v1/data", "grantee")).json(),
    ).toMatchObject({
      scopes: [{ scope: CHAT }],
      sources: [{ source: "chatgpt", state: "ready" }],
    });
  });

  it("has no older version to give for a time or a file, and loads nothing for it", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([CHAT]);
    const before = a.remote.gets.length;
    for (const selector of [
      "at=2020-01-01T00:00:00Z",
      "at=2099-01-01T00:00:00Z",
      "fileId=x",
    ])
      for (const caller of ["owner", "grantee"] as const) {
        const response = await hosted.get(
          `/v1/data/${CHAT}?${selector}`,
          caller,
        );
        expect(response.status, `${caller} ${selector}`).toBe(410);
        const text = await response.text();
        expect(text).toContain("STREAM_HISTORY_UNAVAILABLE");
        expect(text).not.toContain("garden");
      }
    expect(a.remote.gets).toHaveLength(before);
  });

  it("gives no place of a limited search to a disconnected source", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    await a.collect("spotify", tracks("garden song"));
    const hosted = await boot(["pdpp.chatgpt.*", "pdpp.spotify.*"]);
    await a.deleteSource("chatgpt");
    const { body } = await hosted.tool("search_personal_context", {
      query: "garden",
      maxScopes: 1,
    });
    expect(body.searchedScopes).toEqual([SPOTIFY]);
    expect(JSON.stringify(body.results)).toContain("garden song");
  });

  it.each([
    ["disconnected", {}, 410],
    ["too large", { maxSourceBytes: 900 }, 503],
  ])(
    "gives no place of a limited search to a scope asked by name that is %s",
    async (what, hostedStreamReads, status) => {
      const a = await account();
      await a.collect("chatgpt", chats("garden plans ".repeat(200)));
      await a.collect("spotify", tracks("garden song"));
      if (what === "disconnected") await a.deleteSource("chatgpt");
      const hosted = await boot(["*"], { hostedStreamReads });
      for (const next of [SPOTIFY, "pdpp.spotify.*"]) {
        const { body } = await hosted.tool("search_personal_context", {
          query: "garden",
          scopes: [CHAT, next],
          maxScopes: 1,
        });
        expect(body.searchedScopes, next).toEqual([SPOTIFY]);
        expect(body.skippedScopes, next).toEqual([]);
        expect(body.errors, next).toMatchObject([
          { scope: CHAT, error: "scope_unavailable", status },
        ]);
      }
    },
  );

  it("loads each source of a wildcard search once, and calls none of them missing", async () => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    await a.collect("spotify", tracks("garden song"));
    const hosted = await boot(["*"]);
    const { body } = await hosted.tool("search_personal_context", {
      query: "garden",
      maxScopes: 1,
    });
    expect(body.searchedScopes).toHaveLength(1);
    expect(new Set(a.remote.gets).size).toBe(a.remote.gets.length);
    const listed = await hosted.tool("list_granted_scopes");
    expect(
      listed.body.scopes.map(({ scope }: { scope: string }) => scope),
    ).toEqual(expect.arrayContaining([CHAT, SPOTIFY]));
    expect(JSON.stringify(listed.body)).not.toContain("needs_refresh");
  });
});

describe("the switch itself", () => {
  const OLD = "chatgpt.conversations";
  /** The old file of an account, as the Gateway and storage hold it. */
  async function withOldFile(
    a: Account,
    held?: (what: "lookup" | "object" | "other") => Promise<void>,
    isThere = true,
  ) {
    const key = openpgpWriteKey(
      createOwnerKeyring({ legacySignature: SIGNATURE, drk: hexToBytes(DRK) }),
      OLD,
      false,
    );
    const bytes = key.store(
      await encryptWithPassword(
        new TextEncoder().encode(
          JSON.stringify({
            version: "1.0",
            scope: OLD,
            collectedAt: "2026-01-21T10:00:00Z",
            data: { text: "old-secret" },
          }),
        ),
        key.password,
      ),
    );
    a.remote.intercept = async (url, object) => {
      const isObject = object?.startsWith(`${OLD}/`) === true;
      const isLookup = url.pathname.endsWith(
        computeDataPointId(owner.address, OLD),
      );
      await held?.(isObject ? "object" : isLookup ? "lookup" : "other");
      if (isObject) return new Response(bytes.slice());
      if (isLookup && !isThere) return new Response("{}", { status: 404 });
      if (isLookup)
        return Response.json({
          data: {
            id: computeDataPointId(owner.address, OLD),
            ownerAddress: owner.address,
            scope: OLD,
            dataHash: `0x${"11".repeat(32)}`,
            metadataHash: `0x${"22".repeat(32)}`,
            expectedVersion: "1",
            addedAt: "2026-01-21T10:00:00.000Z",
            deletedAt: null,
          },
        });
    };
  }

  it("moves a warm server from old files to streams on the next read", async () => {
    const a = await account();
    const receipt = a.remote.receipt;
    a.remote.receipt = null;
    await withOldFile(a);
    const hosted = await boot([OLD, CHAT]);
    expect(await wholeScope(hosted, OLD)).toContain("old-secret");

    await a.collect("chatgpt", chats("garden plans"));
    a.remote.receipt = receipt;
    expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
    const old = await hosted.tool("read_scope", { scope: OLD });
    expect(JSON.stringify(old.body)).not.toContain("old-secret");
    const listed = await hosted.tool("list_granted_scopes");
    expect(JSON.stringify(listed.body)).not.toContain("old-secret");
  });

  describe.each([
    ["on", {}],
    ["off", undefined],
  ])("learned of during a read, with reads %s", (reads, hostedStreamReads) => {
    type Pause = "lookup" | "object" | "grant" | "second grant";
    /**
     * Pauses `call` where `at` says, and lets another request find the switch
     * unless `told` is false.
     */
    async function switchDuring<T>(
      at: Pause,
      call: (hosted: Hosted) => Promise<T>,
      isThere = true,
      told = true,
    ) {
      const a = await account();
      const receipt = a.remote.receipt;
      a.remote.receipt = null;
      const paused = Promise.withResolvers<void>();
      const resumed = Promise.withResolvers<void>();
      let left = Infinity;
      const pause = () => {
        if (--left !== 0) return undefined;
        paused.resolve();
        return resumed.promise;
      };
      await withOldFile(
        a,
        async (what) => {
          if (what === at) await pause();
        },
        isThere,
      );
      const gateway = gatewayClient({ scopes: [OLD, CHAT], revoked: false });
      const hosted = await boot([OLD, CHAT], {
        hostedStreamReads,
        gatewayClient: {
          ...gateway,
          getGrant: async (id: string) => {
            if (at.endsWith("grant")) await pause();
            return gateway.getGrant(id);
          },
        },
      });
      await hosted.status();
      left = at === "second grant" ? 2 : 1;
      const answer = call(hosted);
      await paused.promise;
      await a.collect("chatgpt", chats("garden plans"));
      a.remote.receipt = receipt;
      if (told) {
        const other = await hosted.get(`/v1/data/${CHAT}`);
        expect(other.status).toBe(reads === "on" ? 200 : 503);
      }
      resumed.resolve();
      return { hosted, answer: await answer };
    }
    /** The next read of the same server gets the streams, if it reads any. */
    async function expectStreamsNext(hosted: Hosted) {
      if (reads === "on")
        expect(await wholeScope(hosted, CHAT)).toContain("garden plans");
      const next = await hosted.get(`/v1/data/${CHAT}`, "grantee");
      expect(next.status).toBe(reads === "on" ? 200 : 503);
      const old = await hosted.tool("read_scope", { scope: OLD });
      expect(JSON.stringify(old.body)).not.toContain("old-secret");
    }
    const PAUSES: Pause[] = ["lookup", "object", "grant", "second grant"];

    it.each(
      PAUSES.flatMap((at) =>
        (
          [
            ["read_scope", { scope: OLD }],
            ["search_personal_context", { query: "secret", scopes: [OLD] }],
            ["list_granted_scopes", {}],
          ] as const
        )
          // A listing checks no grant of its own: the second check ends it.
          .map(([name, args]) => [name, at, args] as const),
      ).filter(
        ([name, at]) => name !== "list_granted_scopes" || at !== "second grant",
      ),
    )("gives nothing old from %s paused at its %s", async (name, at, args) => {
      const { hosted, answer } = await switchDuring(at, (server) =>
        server.tool(name, args),
      );
      const text = JSON.stringify(answer.body);
      expect(text).not.toContain("old-secret");
      expect(text).not.toContain("2026-01-21T10:00:00Z");
      if (reads === "off")
        expect(answer.isError || /needs an update/.test(text)).toBe(true);
      await expectStreamsNext(hosted);
    });

    it.each(PAUSES)(
      "gives nothing old over HTTP paused at its %s",
      async (at) => {
        const { hosted, answer } = await switchDuring(at, (server) =>
          server.get(`/v1/data/${OLD}`, "grantee"),
        );
        expect(await answer.text()).not.toContain("old-secret");
        // The streams hold nothing under the old name.
        expect(answer.status === 404).toBe(
          reads === "on" && at !== "second grant",
        );
        if (answer.status !== 404) expect(answer.status).toBe(503);
        await expectStreamsNext(hosted);
      },
    );

    it.each([
      ["read_scope", { scope: OLD }],
      ["search_personal_context", { query: "secret", scopes: [OLD] }],
    ] as const)(
      "gives nothing old from %s when nothing else learns of the switch",
      async (name, args) => {
        const { hosted, answer } = await switchDuring(
          "object",
          (server) => server.tool(name, args),
          true,
          false,
        );
        expect(answer.isError).toBe(true);
        expect(JSON.stringify(answer.body)).not.toContain("old-secret");
        await expectStreamsNext(hosted);
      },
    );

    it("gives nothing old over HTTP when nothing else learns of the switch", async () => {
      const { hosted, answer } = await switchDuring(
        "object",
        (server) => server.get(`/v1/data/${OLD}`, "grantee"),
        true,
        false,
      );
      expect(answer.status).toBe(503);
      expect(await answer.text()).not.toContain("old-secret");
      await expectStreamsNext(hosted);
    });

    it("does not say there is no data when the old files had none", async () => {
      const { answer } = await switchDuring(
        "lookup",
        (server) => server.tool("list_granted_scopes"),
        false,
      );
      const found = answer.body.scopes.find(
        ({ scope }: { scope: string }) => scope === CHAT,
      );
      if (reads === "on") expect(found).toHaveProperty("collectedAt");
      else expect(found.reason).toContain("needs an update");
    });
  });

  it("keeps refusing a switched account when reads are off", async () => {
    const a = await account();
    await withOldFile(a);
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([OLD, CHAT], { hostedStreamReads: undefined });
    for (const scope of [OLD, CHAT]) {
      expect((await hosted.tool("read_scope", { scope })).isError).toBe(true);
      const viaHttp = await hosted.get(`/v1/data/${scope}`);
      expect(viaHttp.status).toBe(503);
      expect(JSON.stringify(await viaHttp.json())).toContain(
        "STREAM_READ_UNAVAILABLE",
      );
    }
    expect(a.remote.gets).toEqual([]);
  });

  it.each(["http", "mcp"])(
    "counts a slow check of the account mode as part of the wait, over %s",
    async (kind) => {
      const a = await account();
      a.remote.receipt = null;
      const hosted = await boot([CHAT], { hostedStreamReads: { waitMs: 300 } });
      await hosted.tool("read_scope", { scope: CHAT });
      a.remote.intercept = async (url) => {
        if (url.pathname.endsWith("cutover/status"))
          await new Promise((resolve) => setTimeout(resolve, 2_000));
      };
      const startedAt = Date.now();
      const answer =
        kind === "http"
          ? await (await hosted.get(`/v1/data/${CHAT}`, "grantee")).text()
          : JSON.stringify(await hosted.tool("read_scope", { scope: CHAT }));
      expect(Date.now() - startedAt).toBeLessThan(1_500);
      expect(answer).toContain('"retryable":true');
    },
  );
});

/** The tools as Claude uses them, over an account that has not switched. */
describe("the size limits and old files", () => {
  /** One old file per scope; each declares its length, as storage does. */
  async function withOldFiles(files: Record<string, string>) {
    const a = await account();
    a.remote.receipt = null;
    const keyring = createOwnerKeyring({
      legacySignature: SIGNATURE,
      drk: hexToBytes(DRK),
    });
    const points = new Map<string, unknown>();
    const objects = new Map<string, Uint8Array<ArrayBuffer>>();
    for (const [scope, text] of Object.entries(files)) {
      const key = openpgpWriteKey(keyring, scope, false);
      const collectedAt = "2026-01-21T10:00:00Z";
      const body = { version: "1.0", scope, collectedAt, data: { text } };
      const bytes = key.store(
        await encryptWithPassword(
          new TextEncoder().encode(JSON.stringify(body)),
          key.password,
        ),
      );
      objects.set(`${scope}/1`, new Uint8Array(bytes));
      const id = computeDataPointId(owner.address, scope);
      points.set(id, {
        id,
        ownerAddress: owner.address,
        scope,
        dataHash: `0x${"11".repeat(32)}`,
        metadataHash: `0x${"22".repeat(32)}`,
        expectedVersion: "1",
        addedAt: "2026-01-21T10:00:00.000Z",
        deletedAt: null,
      });
    }
    a.remote.intercept = async (url, object) => {
      const bytes = object && objects.get(object);
      if (bytes)
        return new Response(bytes, {
          headers: { "content-length": String(bytes.length) },
        });
      const data = points.get(url.pathname.split("/").at(-1)!);
      if (data) return Response.json({ data });
      if (url.pathname === "/v1/data")
        return Response.json({
          data: { dataPoints: [...points.values()] },
          pagination: { nextCursor: null, hasMore: false },
        });
    };
    return a;
  }
  const BIG = "chatgpt.conversations";
  const SMALL = "spotify.savedTracks";
  describe.each(["start", "between pages", "last page"])(
    "access changes at %s",
    (when) => {
      it.each(["revoke", "expire", "remove builder", "change key"])(
        "withholds the entire search on %s",
        async (what) => {
          await withOldFiles({
            [BIG]: "quasarword private-match " + "plain text ".repeat(18_000),
          });
          const grant = { scopes: [BIG], revoked: false };
          const gateway = gatewayClient(grant);
          let changed = when === "start";
          const hosted = await boot([BIG], {
            gatewayClient: {
              ...gateway,
              async getBuilder(address) {
                const app = await gateway.getBuilder(address);
                if (changed && what === "remove builder") return null;
                if (changed && what === "change key")
                  return { ...app!, publicKey: owner.publicKey };
                return app;
              },
              async getGrant(id) {
                const current = await gateway.getGrant(id);
                if (changed && what === "expire")
                  return { ...current!, expiresAt: "1" };
                if (changed && what === "revoke")
                  return { ...current!, revokedAt: new Date().toISOString() };
                return current;
              },
            },
          });
          const read = hierarchy.readScopeBlocks;
          const pages = vi
            .spyOn(hierarchy, "readScopeBlocks")
            .mockImplementation(async (...args) => {
              const page = await read(...args);
              if (when === (page.nextCursor ? "between pages" : "last page"))
                changed = true;
              return page;
            });
          try {
            const result = await hosted.tool("search_personal_context", {
              query: "quasarword",
            });
            expect(changed).toBe(true);
            if (when === "start") expect(pages).not.toHaveBeenCalled();
            else expect(pages.mock.calls.length).toBeGreaterThan(1);
            expect(JSON.stringify(result.body)).not.toContain("private-match");
            expect(result.body.results ?? []).toEqual([]);
          } finally {
            pages.mockRestore();
          }
        },
      );
    },
  );

  it("does not release a partial old-file search after its grant narrows", async () => {
    await withOldFiles({ [BIG]: "garden plans", [SMALL]: "garden song" });
    const grant = { scopes: [BIG, SMALL], revoked: false };
    const hosted = await boot(grant.scopes, {
      gatewayClient: gatewayClient(grant),
    });
    const read = hierarchy.readScopeBlocks;
    const pages = vi
      .spyOn(hierarchy, "readScopeBlocks")
      .mockImplementation(async (...args) => {
        const page = await read(...args);
        grant.scopes = [BIG];
        return page;
      });
    try {
      const result = await hosted.tool("search_personal_context", {
        query: "garden",
      });
      expect(result.body).toMatchObject({ error: "access_not_confirmed" });
      expect(JSON.stringify(result.body)).not.toContain("garden plans");
    } finally {
      pages.mockRestore();
    }
  });

  it("withholds a search revoked while its file reads are being logged", async () => {
    await withOldFiles({ [BIG]: "garden plans" });
    const grant = { scopes: [BIG], revoked: false };
    const report = vi.fn();
    const writer = vi
      .spyOn(accessLog, "createAccessLogWriter")
      .mockReturnValue({
        write: async () => {
          grant.revoked = true;
        },
      });
    try {
      const hosted = await boot([BIG], {
        gatewayClient: gatewayClient(grant),
        readFulfillmentReporter: { report },
      });
      const answer = await hosted.tool("search_personal_context", {
        query: "garden",
      });
      expect(grant.revoked).toBe(true);
      expect(JSON.stringify(answer.body)).not.toContain("garden plans");
      expect(answer.isError).toBe(true);
      expect(report).not.toHaveBeenCalled();
    } finally {
      writer.mockRestore();
    }
  });

  it("withholds a grant that expires while the last mode lookup finishes", async () => {
    const a = await withOldFiles({ [BIG]: "garden plans" });
    const gateway = gatewayClient({ scopes: [BIG], revoked: false });
    const end = Date.now() + 60_000;
    const hosted = await boot([BIG], {
      gatewayClient: {
        ...gateway,
        async getGrant(id) {
          return {
            ...(await gateway.getGrant(id))!,
            expiresAt: new Date(end).toISOString(),
          };
        },
      },
    });
    const intercept = a.remote.intercept;
    let modes = 0;
    a.remote.intercept = async (url, key) => {
      if (url.pathname.endsWith("cutover/status") && ++modes === 2) {
        await new Promise((resolve) => setTimeout(resolve, 10));
        vi.setSystemTime(end);
      }
      return intercept?.(url, key);
    };
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const answer = await hosted.tool("search_personal_context", {
        query: "garden",
      });
      expect(modes).toBe(2);
      expect(JSON.stringify(answer.body)).not.toContain("garden plans");
      expect(answer.isError).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([1, 3])(
    "checks one permission per source searching %i old files",
    async (sources) => {
      const text = "a line of text about ordinary things and nothing else. "
        .repeat(175_000)
        .slice(0, 9_400_000);
      await withOldFiles({
        [BIG]: text + " quasarword",
        [SMALL]: text.slice(0, 250_000),
        "github.repos": text.slice(0, 250_000),
      });
      const scopes = ["*"];
      const gateway = gatewayClient({ scopes, revoked: false });
      const calls: string[] = [];
      const wait = async (name: string) => {
        calls.push(name);
        await new Promise((resolve) => setTimeout(resolve, 80));
      };
      const inner = globalThis.fetch;
      vi.stubGlobal(
        "fetch",
        async (input: RequestInfo | URL, init?: RequestInit) => {
          const url = new URL(
            input instanceof Request ? input.url : input.toString(),
          );
          if (url.origin === GATEWAY)
            await wait(
              url.pathname.endsWith("cutover/status") ? "mode" : "files",
            );
          return inner(input, init);
        },
      );
      const hosted = await boot(scopes, {
        gatewayClient: {
          ...gateway,
          async getBuilder(address) {
            await wait("builder");
            return gateway.getBuilder(address);
          },
          async getGrant(id) {
            await wait("grant");
            return gateway.getGrant(id);
          },
          async getServer(address) {
            await wait("server");
            return gateway.getServer(address);
          },
        },
      });
      calls.length = 0;
      const { body } = await hosted.tool("search_personal_context", {
        query: "quasarword",
        timeoutMs: 30_000,
        ...(sources === 1 && { scopes: [BIG] }),
      });
      // Before reuse these files took 388 and 408 Gateway calls without
      // latency, and timed out before the match with 80 ms per request.
      // Count requests instead of asserting wall time on a shared runner.
      expect(calls.filter((name) => name === "mode")).toHaveLength(2);
      expect(calls.filter((name) => name === "files")).toHaveLength(1);
      expect(calls.filter((name) => name === "builder")).toHaveLength(
        sources + 1,
      );
      expect(calls.filter((name) => name === "grant")).toHaveLength(
        sources + 2,
      );
      expect(calls).toHaveLength(7 + 2 * sources);
      expect(body.searchedScopes).toHaveLength(sources);
      expect(body.results[0].preview).toContain("quasarword");
    },
    60_000,
  );
  const LIMIT = { hostedStreamReads: { maxSourceBytes: 10_000 } };
  const bigAndSmall = () =>
    withOldFiles({
      [BIG]: `garden ${"x".repeat(40_000)}`,
      [SMALL]: "garden song",
    });

  it("tells each tool which source is too large, and still answers from the other", async () => {
    const a = await bigAndSmall();
    const hosted = await boot([BIG, SMALL], LIMIT);
    for (const name of ["read_scope", "list_scope_blocks"])
      expect(await hosted.tool(name, { scope: BIG }), name).toMatchObject({
        isError: true,
        body: { scope: BIG, retryable: false, message: TOO_LARGE },
      });

    const { isError, body } = await hosted.tool("search_personal_context", {
      query: "garden",
    });
    expect(isError).toBe(false);
    expect(body.searchedScopes).toEqual([SMALL]);
    expect(body.results).toMatchObject([{ scope: SMALL }]);
    expect(body.notice).toBe(
      "ChatGPT couldn't be loaded, so these results don't include it.",
    );
    expect(body.errors).toMatchObject([
      { scope: BIG, error: "scope_unavailable", bodyPreview: TOO_LARGE },
    ]);

    const listed = await hosted.tool("list_granted_scopes");
    expect(listed.body.scopes).toMatchObject([
      {
        scope: BIG,
        dataStatus: "unavailable",
        recommendedAccess: "none",
        reason: TOO_LARGE,
      },
      { scope: SMALL, dataStatus: "ready" },
    ]);
    // Every call above named it, and only the first one asked storage.
    expect(a.remote.gets.filter((key) => key.startsWith(BIG))).toHaveLength(1);
  });

  it("does not tell an HTTP reader to try again", async () => {
    await bigAndSmall();
    const hosted = await boot([BIG], LIMIT);
    const answer = await hosted.get(`/v1/data/${BIG}`, "grantee");
    expect(answer.status).toBe(503);
    expect(await answer.json()).toMatchObject({
      error: {
        message: TOO_LARGE,
        details: { reason: "too_large", retryable: false },
      },
    });
  });

  it("tells an HTTP reader that a file is missing for good, and why", async () => {
    const a = await bigAndSmall();
    const answer = a.remote.intercept!;
    a.remote.intercept = async (url, object) =>
      object ? new Response(null, { status: 404 }) : answer(url, object);
    const hosted = await boot([SMALL], LIMIT);
    const read = await hosted.get(`/v1/data/${SMALL}`, "grantee");
    expect(read.status).toBe(503);
    expect(await read.json()).toMatchObject({
      error: {
        message: "Part of this source is missing from Vana's storage.",
        details: { reason: "object_missing", retryable: false },
      },
    });
  });

  it("names what a wildcard search left out for room, and reads it alone", async () => {
    const names = ["chatgpt", "github", "linkedin", "spotify", "youtube"];
    const scopes = names.map((name) => `${name}.items`);
    await withOldFiles(
      Object.fromEntries(
        scopes.map((scope) => [scope, `garden ${"x".repeat(8_000)}`]),
      ),
    );
    const hosted = await boot(["*"], LIMIT);
    const { body } = await hosted.tool("search_personal_context", {
      query: "garden",
    });
    expect(body.searchedScopes).toHaveLength(2);
    expect(
      [
        ...body.searchedScopes,
        ...body.errors.map(({ scope }: { scope: string }) => scope),
      ].sort(),
    ).toEqual(scopes);
    for (const { bodyPreview } of body.errors)
      expect(bodyPreview).toBe(
        "That is too much data for always-on to read at once. Ask about one source at a time.",
      );
    const listed = await hosted.tool("list_granted_scopes");
    const accessOf = (status: string) =>
      listed.body.scopes
        .filter((one: { dataStatus: string }) => one.dataStatus === status)
        .map((one: { recommendedAccess: string }) => one.recommendedAccess);
    expect(accessOf("ready")).toHaveLength(2);
    expect(accessOf("unavailable")).toEqual(["read", "read", "read"]);
    for (const scope of scopes)
      expect(await wholeScope(hosted, scope)).toContain("garden");
  });

  describe("a call that has loaded its files and not read them yet", () => {
    const names = ["chatgpt", "github", "spotify"];
    const [A, B, C] = names.map((name) => `${name}.items`) as [
      string,
      string,
      string,
    ];
    /** There is room for two. `pause` stops the next look at the grant. */
    async function threeFiles(search = false) {
      const text = `garden ${"x".repeat(8_000)}`;
      const a = await withOldFiles({ [A]: text, [B]: text, [C]: text });
      let paused: { reached(): void; resumed: Promise<void> } | undefined;
      const grant: Grant = { scopes: ["*"], revoked: false };
      const gateway = gatewayClient(grant);
      const hosted = await boot(["*"], {
        ...LIMIT,
        gatewayClient: {
          ...gateway,
          getGrant: async (id: string) => {
            const now = paused;
            if (now && (search || a.remote.gets.length > 0)) {
              paused = undefined;
              // A search starts the grant lookup alongside loading. Hold
              // that first lookup until both files have been requested.
              if (search)
                await vi.waitFor(() => expect(a.remote.gets).toHaveLength(2));
              now.reached();
              await now.resumed;
            }
            return gateway.getGrant(id);
          },
        },
      });
      const pause = () => {
        const reached = Promise.withResolvers<void>();
        const resumed = Promise.withResolvers<void>();
        paused = { reached: reached.resolve, resumed: resumed.promise };
        return { reached: reached.promise, resume: resumed.resolve };
      };
      return { hosted, grant, pause };
    }

    it.each(["read_scope", "HTTP"])(
      "still has them after other calls, over %s",
      async (kind) => {
        const { hosted, pause } = await threeFiles();
        const { reached, resume } = pause();
        const reading =
          kind === "HTTP"
            ? hosted.get(`/v1/data/${A}`, "grantee").then((r) => r.text())
            : wholeScope(hosted, A);
        await reached;
        for (const scope of [B, C])
          expect(await wholeScope(hosted, scope)).toContain("garden");
        resume();
        expect(await reading).toContain("garden");
      },
    );

    it.each(["answers", "is refused", "times out"])(
      "lets others have the room once it %s",
      async (what) => {
        const { hosted, grant, pause } = await threeFiles(true);
        const { reached, resume } = pause();
        const searching = hosted.tool("search_personal_context", {
          query: "garden",
          scopes: [A, B],
        });
        await reached;
        expect(await hosted.tool("read_scope", { scope: C })).toMatchObject({
          isError: true,
          body: { scope: C, retryable: true },
        });
        grant.revoked = what === "is refused";
        // Otherwise the look at the grant ends by its own limit.
        if (what !== "times out") resume();
        const { isError, body } = await searching;
        expect(isError).toBe(what === "times out");
        if (!isError)
          expect(body.searchedScopes).toEqual(grant.revoked ? [] : [A, B]);
        grant.revoked = false;
        expect(await wholeScope(hosted, C)).toContain("garden");
      },
      15_000,
    );

    it("lets others have the room once an HTTP list is refused", async () => {
      const { hosted, grant, pause } = await threeFiles();
      grant.scopes = [A, B];
      const { reached, resume } = pause();
      const listing = hosted.get("/v1/data?grantId=grant-1", "grantee");
      await reached;
      grant.revoked = true;
      resume();
      expect((await listing).ok).toBe(false);
      Object.assign(grant, { scopes: ["*"], revoked: false });
      expect(await wholeScope(hosted, C)).toContain("garden");
    });
  });

  it("has no limit with stream reads off", async () => {
    await bigAndSmall();
    const hosted = await boot([BIG], { hostedStreamReads: undefined });
    expect(await wholeScope(hosted, BIG)).toContain("garden");
  });

  it("holds the files of an earlier server to the limits as well", async () => {
    const a = await bigAndSmall();
    const before = await boot([BIG, SMALL], { hostedStreamReads: undefined });
    for (const scope of [BIG, SMALL])
      expect(await wholeScope(before, scope)).toContain("garden");
    contexts.splice(contexts.indexOf(before.context), 1);
    await before.context.cleanup();
    a.remote.gets.length = 0;
    const hosted = await boot([BIG, SMALL], {
      ...LIMIT,
      rootPath: before.root,
    });
    expect(await hosted.tool("read_scope", { scope: BIG })).toMatchObject({
      isError: true,
      body: { message: TOO_LARGE },
    });
    expect(await wholeScope(hosted, SMALL)).toContain("garden");
    expect(a.remote.gets).toEqual([`${BIG}/1`, `${SMALL}/1`]);
  });
});

/** The same for streams; `read_scope` and a search are tested above. */
it("says for each tool that a stream source is too large, after one object", async () => {
  const a = await account();
  await a.collect(
    "chatgpt",
    chats(...Array<string>(3).fill("garden ".repeat(900))),
  );
  await a.collect("spotify", tracks("garden song"));
  const hosted = await boot([CHAT, SPOTIFY], {
    hostedStreamReads: { maxSourceBytes: 8_000 },
  });
  expect(await hosted.tool("list_scope_blocks", { scope: CHAT })).toMatchObject(
    {
      isError: true,
      body: { scope: CHAT, retryable: false, message: TOO_LARGE },
    },
  );
  const { body } = await hosted.tool("search_personal_context", {
    query: "garden",
  });
  expect(body.searchedScopes).toEqual([SPOTIFY]);
  expect(body.notice).toBe(
    "ChatGPT couldn't be loaded, so these results don't include it.",
  );
  expect(body.errors).toMatchObject([{ scope: CHAT, bodyPreview: TOO_LARGE }]);
  const listed = await hosted.tool("list_granted_scopes");
  expect(listed.body.scopes).toMatchObject([
    { scope: CHAT, recommendedAccess: "none", reason: TOO_LARGE },
    { scope: SPOTIFY },
  ]);
  expect(a.remote.gets.filter((key) => key.includes("chatgpt"))).toHaveLength(
    1,
  );
});

describe("the list of recent calls", () => {
  it.each([
    ["holds the text of a search by default", undefined, ["garden"]],
    ["holds nothing when it is turned off", false, []],
  ] as const)("%s", async (_name, mcpActivityRecording, texts) => {
    const a = await account();
    await a.collect("chatgpt", chats("garden plans"));
    const hosted = await boot([CHAT], { mcpActivityRecording });
    const found = await hosted.tool("search_personal_context", {
      query: "garden",
    });
    expect(found.body.results).toHaveLength(1);
    const response = await hosted.get("/v1/mcp/activity");
    expect(response.status).toBe(200);
    const { events } = (await response.json()) as {
      events: { queryPreview?: string }[];
    };
    expect(events.map(({ queryPreview }) => queryPreview)).toEqual(texts);
  });
});

describe("the settings", () => {
  it("are off unless turned on, and refuse a value they cannot use", () => {
    expect(readHostedStreamReadsEnv({})).toBeUndefined();
    expect(
      readHostedStreamReadsEnv({ HOSTED_STREAM_WAIT_MS: "5" }),
    ).toBeUndefined();
    expect(
      readHostedStreamReadsEnv({
        HOSTED_STREAM_READS: "true",
        HOSTED_STREAM_MAX_SOURCE_BYTES: "1000",
        HOSTED_STREAM_MAX_TOTAL_BYTES: "3000",
        HOSTED_STREAM_WAIT_MS: "5000",
      }),
    ).toEqual({ maxSourceBytes: 1_000, maxTotalBytes: 3_000, waitMs: 5_000 });
    for (const bad of [
      { HOSTED_STREAM_READS: "yes" },
      { HOSTED_STREAM_WAIT_MS: "30000" },
      { HOSTED_STREAM_MAX_SOURCE_BYTES: "-1" },
    ])
      expect(() => readHostedStreamReadsEnv(bad)).toThrow(/HOSTED_STREAM/);
  });
});
