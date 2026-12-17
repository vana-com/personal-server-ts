/**
 * The parts a sandbox of one person is made of, put together without the app:
 * grant checks, stream reads, a storage that refuses what it cannot sign, and
 * the executor over them.
 */
import { setTimeout as sleep } from "node:timers/promises";
import { pino } from "pino";
import { afterEach, describe, expect, it, vi } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { MASTER_KEY_MESSAGE } from "@opendatalabs/vana-sdk/node";
import { createHostedReadAccess } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import { createOwnerKeyring } from "@opendatalabs/personal-server-ts-core/keys";
import { READ_ONLY_MCP_PROFILE } from "@opendatalabs/personal-server-ts-core/mcp";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { encodeDataBlockCursor } from "@opendatalabs/personal-server-ts-core/storage/blocks";
import { createVanaSyncStorageAdapter } from "@opendatalabs/personal-server-ts-core/storage/adapters";
import { createGatewayStreamSyncRegistry } from "@opendatalabs/personal-server-ts-core/stream-sync";
import { failedLoad } from "@opendatalabs/personal-server-ts-core/sync";
import {
  createServerHostedStreamReads,
  hostedStreamSyncRead,
} from "../hosted-stream-reads.js";
import {
  createHostedAccount,
  GATEWAY,
  STORAGE,
} from "../localdb/hosted-account.test-utils.js";
import { createHostedMcpExecutor } from "./hosted-execute.js";
import { createPersonAccess } from "./person-access.js";
import {
  CHAIN_ID,
  gatewayConfig,
  signedBuilder,
  signedGrant,
} from "./signed-grants.test-utils.js";

const owner = privateKeyToAccount(`0x${"31".repeat(32)}`);
const server = privateKeyToAccount(`0x${"32".repeat(32)}`);
const app = privateKeyToAccount(`0x${"33".repeat(32)}`);
const SIGNATURE = await owner.signMessage({ message: MASTER_KEY_MESSAGE });
const builder = await signedBuilder(app);
const ORIGIN = "https://person.test";
const CHAT = "pdpp.chatgpt.conversations";
const SPOTIFY = "pdpp.spotify.saved_tracks";
const logger = pino({ level: "silent" });

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0).reverse()) await close();
});

async function person(granted: string[][]) {
  const account = await createHostedAccount({
    owner,
    masterSignature: SIGNATURE,
    drk: `0x${"0d".repeat(32)}`,
    streamRoot: "legacy-v1",
    chainId: CHAIN_ID,
    dataRegistry: gatewayConfig.contracts.dataRegistry as `0x${string}`,
  });
  closers.push(() => account.close());
  await account.collect("chatgpt", {
    conversations: [{ id: "c1", title: "garden plans" }],
  });
  await account.collect("spotify", {
    saved_tracks: [{ id: "t1", name: "Blue in Green" }],
  });

  const grants = await Promise.all(
    granted.map((scopes, i) => signedGrant(i + 1, owner, builder, scopes)),
  );
  const gateway = {
    getBuilder: vi.fn(async () => builder),
    getGrant: vi.fn(
      async (id: string) => grants.find((grant) => grant.id === id) ?? null,
    ),
  };
  const connection = {
    id: "connection",
    granteeAddress: app.address,
    granteePublicKey: app.publicKey,
    grants: grants.map(({ id, scopes }) => ({ grantId: id, scopes })),
  };
  /** The front door's part: signs what the grants of the request open. */
  const sign = vi.fn(async ({ url }: { url: string }) => {
    const access = createHostedReadAccess({
      owner: owner.address,
      chainId: CHAIN_ID,
      grants: connection.grants,
    });
    if (!access.mayReadPath(new URL(url).pathname)) throw new Error("refused");
    return "Web3Signed storage";
  });
  const config = ServerConfigSchema.parse({
    gateway: { url: GATEWAY, chainId: CHAIN_ID },
    storage: { config: { vana: { apiUrl: STORAGE } } },
  });
  const reads = createServerHostedStreamReads({
    settings: {},
    owner: owner.address,
    network: "test",
    keyring: createOwnerKeyring({
      legacySignature: SIGNATURE,
      streamRoot: "legacy-v1",
    }),
    registry: createGatewayStreamSyncRegistry({
      gatewayUrl: GATEWAY,
      ownerAddress: owner.address,
      fetch: account.fetch,
    }),
    storage: createVanaSyncStorageAdapter({
      config,
      serverOwner: owner.address,
      serverAccount: {
        address: server.address,
        signMessage: async () => {
          throw new Error("this server holds no key");
        },
      },
      readOnly: { authorizeRead: sign, onSigningFailure: "refuse" },
      fetch: account.fetch,
      logger,
    }),
    logger,
  });
  closers.push(() => reads.close());

  const open = createPersonAccess({
    owner: owner.address,
    chainId: CHAIN_ID,
    gateway: gateway as never,
    gatewayConfig,
    serverOrigin: ORIGIN,
  });
  const logged: unknown[] = [];
  const deps = {
    logger,
    profile: READ_ONLY_MCP_PROFILE,
    serverOrigin: ORIGIN,
    serverOwner: owner.address,
    gateway: gateway as never,
    accessLogWriter: {
      write: async (entry: unknown) => void logged.push(entry),
    },
    streamSyncRead: hostedStreamSyncRead(reads),
    accountStorageMode: {
      owner: owner.address,
      read: () => "switched" as const,
    },
  };
  async function rpc(
    method: string,
    params: Record<string, unknown> = {},
    overrides: Partial<Parameters<typeof createHostedMcpExecutor>[0]> = {},
    signal?: AbortSignal,
  ) {
    const opened = await open(connection);
    const response = await createHostedMcpExecutor({ ...deps, ...overrides })(
      new Request(`${ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal,
      }),
      opened.connection,
      opened.access,
    );
    return response.text();
  }
  const tool = (
    name: string,
    args: Record<string, unknown> = {},
    overrides = {},
    signal?: AbortSignal,
  ) => rpc("tools/call", { name, arguments: args }, overrides, signal);
  return { account, gateway, grants, sign, logged, rpc, tool };
}

describe("an executor put together without the app", () => {
  it("answers from the streams of several grants, with no key of the app", async () => {
    const { account, tool, logged } = await person([[CHAT], [SPOTIFY]]);
    expect(await tool("read_scope", { scope: CHAT })).toContain("garden plans");
    expect(await tool("read_scope", { scope: SPOTIFY })).toContain(
      "Blue in Green",
    );
    const found = await tool("search_personal_context", { query: "garden" });
    expect(found).toContain("garden plans");
    expect(found).not.toContain("Blue in Green");
    // Logged as reads of the app, not of the key that signed them here.
    expect(logged).not.toEqual([]);
    for (const entry of logged)
      expect(entry).toMatchObject({ builder: app.address });
    expect(account.remote.writes).toEqual([]);
  }, 30_000);

  it("loads only the sources that are granted", async () => {
    const { account, tool } = await person([[CHAT]]);
    expect(await tool("read_scope", { scope: CHAT })).toContain("garden plans");
    expect(await tool("read_scope", { scope: SPOTIFY })).not.toContain(
      "Blue in Green",
    );
    expect(account.remote.gets.join()).not.toContain("spotify");
  }, 30_000);

  it("sends storage nothing while reads are not signed, and then recovers", async () => {
    const { account, tool, sign } = await person([[CHAT]]);
    sign.mockRejectedValue(new Error("no live request"));
    const refused = await tool("read_scope", { scope: CHAT });
    expect(refused).toContain("Vana can't reach your data right now");
    expect(sign).toHaveBeenCalled();
    expect(
      account.remote.requests.filter((r) => r.includes("storage.test")),
    ).toEqual([]);
    sign.mockResolvedValue("Web3Signed storage");
    expect(await tool("read_scope", { scope: CHAT })).toContain("garden plans");
  }, 30_000);

  it("keeps the full tool list when a server does not choose a profile", async () => {
    const { rpc } = await person([[CHAT]]);
    const tools = await rpc("tools/list", {}, { profile: undefined });
    expect(tools).toContain('"remember"');
    expect(tools).toContain('"forget"');
  });

  it("answers the handshake and refuses a write without a load", async () => {
    const { account, rpc, tool } = await person([[CHAT]]);
    expect(await rpc("tools/list")).not.toContain("remember");
    expect(await tool("remember", { text: "hello" })).toContain("not found");
    expect(account.remote.requests).toEqual([]);
  });
});

describe("an executor over old files", () => {
  const unswitched = {
    accountStorageMode: {
      owner: owner.address,
      read: () => "unswitched" as const,
    },
    dataStorage: {} as never,
  };

  describe("the last check of a search", () => {
    const NOTES = "notes.entries";
    const PLAYS = "plays.history";
    const collectedAt = "2026-01-01T00:00:00Z";

    /** Searches two files; the match is in the last page of each. */
    async function search(
      {
        pagesEach = 2,
        onPage = () => {},
        write = async () => {},
        refreshAccountMode = async () => {},
        signal,
      }: {
        /** Only a file read in one page is reported as served. */
        pagesEach?: 1 | 2;
        onPage?: (page: number, grants: Grants, gateway: Gateway) => unknown;
        write?: (entry: number, grants: Grants) => Promise<void>;
        refreshAccountMode?: () => Promise<void>;
        signal?: AbortSignal;
      },
      timeoutMs = 10_000,
    ) {
      const { tool, grants, gateway } = await person([[NOTES], [PLAYS]]);
      const report = vi.fn(async () => {});
      let pages = 0;
      let entries = 0;
      const answer = await tool(
        "search_personal_context",
        { query: "garden", timeoutMs },
        {
          ...unswitched,
          refreshAccountMode,
          readFulfillmentReporter: { report },
          accessLogWriter: { write: () => write((entries += 1), grants) },
          loadScopes: async (scopes: string[]) =>
            scopes.map((scope) => ({ scope, collectedAt, state: "loaded" })),
          dataStorage: {
            findEntry: ({ scope }: { scope: string }) => ({
              scope,
              collectedAt,
            }),
            readScopeBlocks: async (
              scope: string,
              _collectedAt: string,
              { cursor }: { cursor?: string },
            ) => {
              await onPage((pages += 1), grants, gateway);
              const isLast = pagesEach === 1 || cursor !== undefined;
              return {
                scope,
                collectedAt,
                contentKind: "json",
                warnings: [],
                blocks: [
                  {
                    id: "one",
                    path: "$.text",
                    mediaType: "text/plain",
                    value: isLast ? "garden private-match" : "ordinary words",
                    sizeBytes: 24,
                  },
                ],
                nextCursor: isLast
                  ? undefined
                  : encodeDataBlockCursor({
                      scope,
                      collectedAt,
                      blockIndex: 1,
                    }),
              };
            },
          },
        },
        signal,
      );
      const found = { answer, report, pages, entries };
      return { ...found, entriesNow: () => entries };
    }
    const expectWithheld = ({ answer, report }: Found) => {
      expect(answer).toMatch(/access_not_confirmed|temporarily_unavailable/);
      expect(answer).not.toMatch(/private-match|nextCursor/);
      expect(report).not.toHaveBeenCalled();
    };
    type Person = Awaited<ReturnType<typeof person>>;
    type Grants = Person["grants"];
    type Gateway = Person["gateway"];
    type Found = Awaited<ReturnType<typeof search>>;

    it("lets a search go whose access still stands", async () => {
      const found = await search({});
      expect(found.answer).toContain("private-match");
      expect(found).toMatchObject({ pages: 4, entries: 4 });
      const whole = await search({ pagesEach: 1 });
      expect(whole).toMatchObject({ pages: 2, entries: 2 });
      expect(whole.report).toHaveBeenCalledTimes(2);
    });

    it("does not log a page that came too late for the answer", async () => {
      const found = await search(
        { onPage: (page) => page === 4 && sleep(1_250) },
        1_000,
      );
      expect(found.answer).toContain("private-match");
      expect(found.entries).toBe(3);
      await sleep(500);
      expect(found.entriesNow()).toBe(3);
    });

    it("reports only the files that are in the answer", async () => {
      const found = await search(
        { pagesEach: 1, write: (entry) => sleep(entry === 1 ? 620 : 275) },
        1_000,
      );
      expect(found.answer).toContain("scope_search_timeout");
      expect(found.report).toHaveBeenCalledTimes(1);
      expect(found.report).toHaveBeenCalledWith(
        expect.objectContaining({ scope: PLAYS }),
      );
    });

    it.each<[string, (grants: Grants, gateway: Gateway) => void]>([
      ["the grant loses its signature", ([grant]) => delete grant!.signature],
      [
        "the app has another key",
        (_, gateway) =>
          gateway.getBuilder.mockResolvedValue({
            ...builder,
            publicKey: owner.publicKey,
          }),
      ],
    ])("withholds all of it once %s", async (_what, change) => {
      const found = await search({
        onPage: (page, grants, gateway) =>
          page === 4 && change(grants, gateway),
      });
      expect(found.pages).toBe(4);
      expectWithheld(found);
    });

    it("waits for a log entry that outlasts the search, and then checks", async () => {
      const found = await search(
        {
          async write(entry, grants) {
            if (entry < 4) return;
            await sleep(1_300);
            delete grants[0]!.signature;
          },
        },
        1_000,
      );
      expect(found.entries).toBe(4);
      expectWithheld(found);
    });

    it.each<[string, () => Promise<void>]>([
      ["fails", () => Promise.reject(new Error("disk full"))],
      [
        "throws",
        () => {
          throw new Error("disk full");
        },
      ],
    ])(
      "withholds all of it when writing one log entry %s",
      async (_how, fail) => {
        const found = await search({
          pagesEach: 1,
          write: (entry) => (entry === 2 ? fail() : Promise.resolve()),
        });
        expect(found.entries).toBe(2);
        expectWithheld(found);
      },
    );

    it("reports nothing for a search that nobody waits for", async () => {
      const caller = new AbortController();
      const found = await search({
        pagesEach: 1,
        onPage: (page) => page === 2 && caller.abort(),
        signal: caller.signal,
      });
      expect(found.pages).toBe(2);
      expectWithheld(found);
    });
  });

  it("loads the files the request names, and holds them until its answer", async () => {
    const { tool } = await person([[CHAT], [SPOTIFY]]);
    const held: (AbortSignal | undefined)[] = [];
    const loadScopes = vi.fn(
      async (scopes: string[], options?: { heldUntil?: AbortSignal }) => {
        held.push(options?.heldUntil);
        expect(options?.heldUntil?.aborted).toBe(false);
        return scopes.map((scope) => failedLoad(scope, "too_large"));
      },
    );
    const answer = await tool(
      "read_scope",
      { scope: CHAT },
      { ...unswitched, loadScopes },
    );
    expect(answer).toContain("too large");
    expect(loadScopes.mock.calls[0]![0]).toEqual([CHAT]);
    expect(held.every((signal) => signal?.aborted)).toBe(true);
  });

  it("turns to the streams when a load says that the account reads them", async () => {
    const { tool } = await person([[CHAT]]);
    let mode: "unknown" | "switched" = "unknown";
    const answer = await tool(
      "read_scope",
      { scope: CHAT },
      {
        accountStorageMode: { owner: owner.address, read: () => mode },
        loadScopes: async (scopes: string[]) => {
          mode = "switched";
          return scopes.map((s) => failedLoad(s, "stream_sync_unavailable"));
        },
      },
    );
    expect(answer).toContain("garden plans");
  }, 30_000);

  it("has no data without a way to load files", async () => {
    const { tool } = await person([[CHAT]]);
    expect(await tool("read_scope", { scope: CHAT }, unswitched)).toContain(
      "Vana can't reach your data right now",
    );
  });
});

it("drops a hosted stream answer if its grant expires while logging the read", async () => {
  const { grants, tool } = await person([[CHAT]]);
  const expires = BigInt(Math.floor(Date.now() / 1000) + 60);
  grants[0] = await signedGrant(1, owner, builder, [CHAT], expires);
  const clock = vi.spyOn(Date, "now");
  try {
    const write = vi.fn(async () => {
      clock.mockReturnValue(Number(expires) * 1000 + 1);
    });
    const reply = await tool(
      "read_scope",
      { scope: CHAT },
      { accessLogWriter: { write } },
    );
    expect(write).toHaveBeenCalled();
    expect(reply).not.toContain("garden plans");
    expect(reply).toContain("temporarily_unavailable");
  } finally {
    clock.mockRestore();
  }
});
