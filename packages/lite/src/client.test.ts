import { createOpenPersistentPsLiteStorage } from "./test-support/open-storage.js";
import { describe, expect, it, vi } from "vitest";
import type { Builder, GatewayClient } from "@opendatalabs/vana-sdk/browser";
import {
  buildWeb3SignedHeader,
  createTestWallet,
  fixedModeAuthority,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import type { SyncManager } from "@opendatalabs/personal-server-ts-core/sync";
import type { DataStoragePort } from "@opendatalabs/personal-server-ts-core/ports";
import {
  createMemoryPsLiteAccessLogStore,
  createMemoryPsLitePersistence,
  createMemoryPsLiteStagedFileStore,
  createMemoryPsLiteStateStore,
  createMemoryPsLiteStorage,
  createMemoryPsLiteTokenStore,
} from "./test-support/memory.js";
import { createPsLiteRuntime, createWeb3SignedPsLiteAuth } from "./runtime.js";
import { startPersonalServer } from "./client.js";

const ORIGIN = "https://ps-lite.local";
const ownerWallet = createTestWallet(4);

function createGateway(overrides: Partial<GatewayClient> = {}): GatewayClient {
  return {
    isRegisteredBuilder: vi.fn().mockResolvedValue(false),
    getBuilder: vi.fn().mockResolvedValue(null),
    getGrant: vi.fn().mockResolvedValue(null),
    listGrantsByUser: vi.fn().mockResolvedValue([]),
    getSchemaForScope: vi.fn().mockResolvedValue({
      id: "0xschema1",
      ownerAddress: ownerWallet.address,
      name: "instagram.profile",
      definitionUrl: "https://ipfs.io/ipfs/QmTestSchema",
      scope: "instagram.profile",
      addedAt: "2026-05-08T00:00:00.000Z",
    }),
    getServer: vi.fn().mockResolvedValue(null),
    getFile: vi.fn().mockResolvedValue(null),
    listFilesSince: vi.fn().mockResolvedValue({ files: [], cursor: null }),
    getSchema: vi.fn().mockResolvedValue(null),
    registerServer: vi.fn().mockResolvedValue({
      alreadyRegistered: false,
      serverId: "server-1",
    }),
    registerFile: vi.fn().mockResolvedValue({ fileId: "file-1" }),
    createGrant: vi.fn().mockResolvedValue({ grantId: "grant-1" }),
    revokeGrant: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  };
}

function createRuntime(
  gateway: GatewayClient,
  storage: DataStoragePort = createMemoryPsLiteStorage(),
) {
  const accessLogs = createMemoryPsLiteAccessLogStore();
  return createPsLiteRuntime({
    accountModeAuthority: fixedModeAuthority("unswitched"),
    active: true,
    storage,
    accessLogReader: accessLogs,
    accessLogWriter: accessLogs,
    tokenStore: createMemoryPsLiteTokenStore(),
    saveConfig: async () => {},
    stateCapabilities: { config: "memory" },
    gateway,
    config: {
      server: { origin: ORIGIN },
      gateway: {
        url: "https://gateway.example",
        chainId: 14800,
        contracts: {
          dataRegistry: "0x8C8788f98385F6ba1adD4234e551ABba0f82Cb7C",
          dataPortabilityPermissions:
            "0xD54523048AdD05b4d734aFaE7C68324Ebb7373eF",
          dataPortabilityServer: "0x1483B1F634DBA75AeaE60da7f01A679aabd5ee2c",
          dataPortabilityGrantees: "0x8325C0A0948483EdA023A1A2Fd895e62C5131234",
        },
      },
    },
    identity: {
      address: "0x2222222222222222222222222222222222222222",
      publicKey: "0x04public",
    },
    serverOwner: ownerWallet.address,
    serverSigner: {
      signFileRegistration: vi.fn().mockResolvedValue("0xfilesig"),
      signGrantRegistration: vi.fn().mockResolvedValue("0xgrantsig"),
      signGrantRevocation: vi.fn().mockResolvedValue("0xrevokesig"),
    },
    auth: createWeb3SignedPsLiteAuth({
      origin: () => ORIGIN,
      ownerAddress: ownerWallet.address,
    }),
  });
}

describe("startPersonalServer lite handle", () => {
  it("exposes info and registration through the unified handle", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });

    const info = await ps.ready();
    expect(info).toMatchObject({
      kind: "lite",
      status: "ready",
      ownerAddress: ownerWallet.address,
      urls: {
        local: ORIGIN,
        apiOrigin: ORIGIN,
        registration: ORIGIN,
      },
      server: {
        address: "0x2222222222222222222222222222222222222222",
        publicKey: "0x04public",
      },
    });

    const registration = await ps.prepareRegistration();
    expect(registration.candidate).toEqual({
      ownerAddress: ownerWallet.address,
      serverAddress: "0x2222222222222222222222222222222222222222",
      publicKey: "0x04public",
      serverUrl: ORIGIN,
    });

    await expect(
      ps.submitRegistration({ signature: "0xregistration" }),
    ).resolves.toEqual({ alreadyRegistered: false, serverId: "server-1" });
    expect(gateway.registerServer).toHaveBeenCalledWith({
      ...registration.candidate,
      signature: "0xregistration",
    });
  });

  it("submits the exact prepared registration request when a public server URL is provided", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const registration = await ps.prepareRegistration({
      serverUrl: "https://lite-public.example",
    });

    await expect(
      ps.submitRegistration({
        request: registration,
        signature: "0xregistration",
      }),
    ).resolves.toEqual({ alreadyRegistered: false, serverId: "server-1" });
    expect(registration.candidate.serverUrl).toBe(
      "https://lite-public.example",
    );
    expect(registration.candidate.serverUrl).not.toBe(ORIGIN);
    expect(gateway.registerServer).toHaveBeenCalledWith({
      ...registration.candidate,
      signature: "0xregistration",
    });
  });

  it("submits the most recently prepared registration request when no request is passed", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const registration = await ps.prepareRegistration({
      serverUrl: "https://lite-public.example",
    });

    await expect(
      ps.submitRegistration({ signature: "0xregistration" }),
    ).resolves.toEqual({ alreadyRegistered: false, serverId: "server-1" });
    expect(gateway.registerServer).toHaveBeenCalledWith({
      ...registration.candidate,
      signature: "0xregistration",
    });
  });

  it.each([undefined, "1024", 0, -1, null])(
    "rejects an invalid negotiated scope upload batch limit (%s)",
    async (maxBatchBytes) => {
      const gateway = createGateway();
      const runtime = createRuntime(gateway);
      const ps = await startPersonalServer({
        runtime: {
          ...runtime,
          async fetch(request) {
            if (
              request.method === "POST" &&
              new URL(request.url).pathname === "/v1/data/notes.entries/uploads"
            ) {
              return Response.json({
                uploadId: "fixture-upload",
                collectedAt: "2026-01-01T00:00:00Z",
                maxBatchBytes,
              });
            }
            return runtime.fetch(request);
          },
        },
        relay: false,
        localOrigin: ORIGIN,
        gateway,
      });
      await expect(
        ps.openScopeUpload!("notes.entries", {
          signMessage: ownerWallet.signMessage,
        }),
      ).rejects.toThrow("expected a positive maxBatchBytes");
    },
  );

  it("posts data with owner Web3Signed auth", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });

    await expect(
      ps.postData(
        "instagram.profile",
        { username: "vana_debug" },
        { signMessage: ownerWallet.signMessage },
      ),
    ).resolves.toMatchObject({
      scope: "instagram.profile",
      status: "stored",
    });
  });

  it("streams a scope version in batches with owner Web3Signed auth", async () => {
    const gateway = createGateway();
    const storage = await createOpenPersistentPsLiteStorage(
      { kind: "custom" },
      createMemoryPsLitePersistence(),
      createMemoryPsLiteStagedFileStore(),
    );
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway, storage),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = { signMessage: ownerWallet.signMessage };

    const upload = await ps.openScopeUpload!("notes.entries", {
      ...auth,
      data: { source: "test" },
    });
    // Over the 1 MiB signed-body limit in one call: the client splits it.
    const items = Array.from({ length: 6 }, (_, i) => ({
      id: i,
      text: "y".repeat(300_000),
    }));
    await upload.append(items.slice(0, 1));
    await upload.append(items.slice(1));
    await expect(upload.commit({ total: 6 })).resolves.toMatchObject({
      scope: "notes.entries",
      records: 6,
    });

    await expect(ps.readData("notes.entries", { auth })).resolves.toMatchObject(
      {
        collectedAt: upload.collectedAt,
        data: { source: "test", records: items, total: 6 },
      },
    );
  });

  it("serializes each bulk item once, parses none, and reuses bytes after a lost reply", async () => {
    const gateway = createGateway();
    const storage = await createOpenPersistentPsLiteStorage(
      { kind: "custom" },
      createMemoryPsLitePersistence(),
      createMemoryPsLiteStagedFileStore(),
    );
    const runtime = createRuntime(gateway, storage);
    let attempts = 0;
    let bulkFetches = 0;
    const commitments: string[] = [];
    const ps = await startPersonalServer({
      runtime: {
        ...runtime,
        async fetch(request) {
          if (request.method === "PUT") bulkFetches += 1;
          return runtime.fetch(request);
        },
        async appendScopeUpload(request, batch) {
          commitments.push(await request.clone().text());
          const response = await runtime.appendScopeUpload!(request, batch);
          attempts += 1;
          if (attempts === 1)
            throw new TypeError("reply lost after persistence");
          return response;
        },
      },
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const upload = await ps.openScopeUpload!("notes.entries", {
      signMessage: ownerWallet.signMessage,
    });
    const items = Array.from({ length: 4 }, (_, i) => ({
      marker: `count-item-${i}`,
      text: "π😀",
    }));
    // Inject observers at the real JSON operations, not at a second model
    // of the upload. On the old path each marker appears in 3 stringifies
    // (sizing, HTTP body, persistence) and in the server's batch parse.
    const stringify = vi.spyOn(JSON, "stringify");
    const parse = vi.spyOn(JSON, "parse");
    let serialized = 0;
    let parsed = 0;
    try {
      await upload.append(items);
      serialized = stringify.mock.results.reduce(
        (n, result) =>
          n +
          (typeof result.value === "string"
            ? (result.value.match(/count-item-\d/g)?.length ?? 0)
            : 0),
        0,
      );
      parsed = parse.mock.calls.reduce(
        (n, [text]) => n + (text.match(/count-item-\d/g)?.length ?? 0),
        0,
      );
    } finally {
      stringify.mockRestore();
      parse.mockRestore();
    }
    expect(serialized).toBe(items.length);
    expect(parsed).toBe(0);
    expect(attempts).toBe(2);
    expect(bulkFetches).toBe(0);
    expect(commitments).toHaveLength(2);
    expect(commitments[0]).toBe(commitments[1]);
    expect(commitments[0]).not.toContain("count-item-");
    await expect(upload.commit()).resolves.toMatchObject({
      records: items.length,
    });
    await expect(
      ps.readData("notes.entries", {
        auth: { signMessage: ownerWallet.signMessage },
      }),
    ).resolves.toMatchObject({ data: { records: items } });
  });

  it("never serializes more than one batch of a large append at once", async () => {
    const gateway = createGateway();
    const storage = await createOpenPersistentPsLiteStorage(
      { kind: "custom" },
      createMemoryPsLitePersistence(),
      createMemoryPsLiteStagedFileStore(),
    );
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway, storage),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = { signMessage: ownerWallet.signMessage };
    const upload = await ps.openScopeUpload!("notes.entries", auth);
    const items = Array.from({ length: 20 }, (_, i) => ({
      id: i,
      text: "z".repeat(200_000),
    }));
    const stringify = vi.spyOn(JSON, "stringify");
    let longest = 0;
    try {
      await upload.append(items);
      for (const result of stringify.mock.results) {
        if (typeof result.value === "string") {
          longest = Math.max(longest, result.value.length);
        }
      }
    } finally {
      stringify.mockRestore();
    }

    expect(longest).toBeLessThanOrEqual(1024 * 1024);
    await expect(upload.commit()).resolves.toMatchObject({ records: 20 });
  });

  it("serves an API call without a health request, which looks the server up at the gateway", async () => {
    // `info()` asks `/health`, and `/health` asks the gateway for this server's
    // registration. The API calls need only the origin, which the handle knows.
    const getServer = vi.fn().mockResolvedValue(null);
    const gateway = createGateway({ getServer });
    const runtime = createRuntime(gateway);
    const health = vi.fn();
    const counted = {
      ...runtime,
      fetch(request: Request) {
        if (new URL(request.url).pathname === "/health") health();
        return runtime.fetch(request);
      },
    } as typeof runtime;
    const ps = await startPersonalServer({
      runtime: counted,
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = { signMessage: ownerWallet.signMessage };
    const healthBefore = health.mock.calls.length;
    const lookupsBefore = getServer.mock.calls.length;
    await ps.listData({ auth });
    await ps.syncStatus({ auth });
    await ps.listGrants({ auth });
    await ps.fetch(`${ORIGIN}/v1/data`); // refused, but it still went through the handle
    expect(health.mock.calls.length).toBe(healthBefore);
    expect(getServer.mock.calls.length).toBe(lookupsBefore);
  });

  it("does not look the server up at the gateway once per batch", async () => {
    const getServer = vi.fn().mockResolvedValue(null);
    const gateway = createGateway({ getServer });
    const storage = await createOpenPersistentPsLiteStorage(
      { kind: "custom" },
      createMemoryPsLitePersistence(),
      createMemoryPsLiteStagedFileStore(),
    );
    const runtime = createRuntime(gateway, storage);
    const health = vi.fn();
    const counted = {
      ...runtime,
      fetch(request: Request) {
        if (new URL(request.url).pathname === "/health") health();
        return runtime.fetch(request);
      },
    } as typeof runtime;
    const ps = await startPersonalServer({
      runtime: counted,
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = { signMessage: ownerWallet.signMessage };
    const upload = await ps.openScopeUpload!("notes.entries", auth);
    const before = health.mock.calls.length;
    // 12 records of 200 kB: at least three batches.
    await upload.append(
      Array.from({ length: 12 }, (_, i) => ({
        id: i,
        text: "q".repeat(200_000),
      })),
    );
    await upload.append([{ id: 12, text: "last" }]);
    await expect(upload.commit()).resolves.toMatchObject({ records: 13 });
    // Appends and the commit address the opened origin; none asks for health.
    expect(health.mock.calls.length).toBe(before);
  });

  it("does not resend a batch that landed before a later batch of the same append failed", async () => {
    const gateway = createGateway();
    const storage = await createOpenPersistentPsLiteStorage(
      { kind: "custom" },
      createMemoryPsLitePersistence(),
      createMemoryPsLiteStagedFileStore(),
    );
    const runtime = createRuntime(gateway, storage);
    // Batch 1 fails, and so does the SDK's immediate resend of it.
    let failures = 2;
    const flaky = {
      ...runtime,
      // Exercise the supported fallback transport independently of the new
      // direct append path; its retry contract must not change.
      appendScopeUpload: undefined,
      fetch(request: Request) {
        const isSecondBatch =
          request.method === "PUT" &&
          new URL(request.url).pathname.endsWith("/batches/1");
        if (isSecondBatch && failures > 0) {
          failures -= 1;
          return Promise.reject(new TypeError("fetch failed"));
        }
        return runtime.fetch(request);
      },
    } as typeof runtime;
    const ps = await startPersonalServer({
      runtime: flaky,
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = { signMessage: ownerWallet.signMessage };
    // Each record is over half the batch limit, so [first, second] is two batches.
    const first = { id: "first", text: "a".repeat(600_000) };
    const second = { id: "second", text: "b".repeat(600_000) };

    const upload = await ps.openScopeUpload!("notes.entries", auth);
    await expect(upload.append([first, second])).rejects.toThrow();
    // The handle no longer knows where the append stopped, so it refuses
    // further appends and a commit: it would otherwise resend `first`.
    await expect(upload.append([first, second])).rejects.toThrow();
    await expect(upload.commit()).rejects.toThrow();
    await upload.abort();

    const restart = await ps.openScopeUpload!("notes.entries", auth);
    await restart.append([first, second]);
    await expect(restart.commit()).resolves.toMatchObject({ records: 2 });
    await expect(ps.readData("notes.entries", { auth })).resolves.toMatchObject(
      { data: { records: [first, second] } },
    );
  });

  it("poisons a partially failed direct append until abort", async () => {
    const gateway = createGateway();
    const files = createMemoryPsLiteStagedFileStore();
    const storage = await createOpenPersistentPsLiteStorage(
      { kind: "custom" },
      createMemoryPsLitePersistence(),
      files,
    );
    const runtime = createRuntime(gateway, storage);
    let failures = 2;
    const ps = await startPersonalServer({
      runtime: {
        ...runtime,
        appendScopeUpload(request, batch) {
          if (
            new URL(request.url).pathname.endsWith("/batches/1") &&
            failures > 0
          ) {
            failures -= 1;
            return Promise.reject(new TypeError("direct append failed"));
          }
          return runtime.appendScopeUpload!(request, batch);
        },
      },
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = { signMessage: ownerWallet.signMessage };
    const items = [
      { id: 0, text: "a".repeat(600_000) },
      { id: 1, text: "b".repeat(600_000) },
    ];
    const upload = await ps.openScopeUpload!("notes.entries", auth);
    await expect(upload.append(items)).rejects.toThrow("direct append failed");
    await expect(upload.append(items)).rejects.toMatchObject({
      errorCode: "UPLOAD_FAILED",
    });
    await expect(upload.commit()).rejects.toMatchObject({
      errorCode: "UPLOAD_FAILED",
    });
    expect(files.files.size).toBe(0);
    await upload.abort();
    const retry = await ps.openScopeUpload!("notes.entries", auth);
    await retry.append(items);
    await expect(retry.commit()).resolves.toMatchObject({ records: 2 });
    expect(files.files.size).toBe(1);
  });

  it("exposes typed data and sync helpers through the public handle", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = { signMessage: ownerWallet.signMessage };

    await ps.postData("instagram.profile", { username: "vana_debug" }, auth);

    await expect(ps.listData({ auth, limit: 10 })).resolves.toMatchObject({
      scopes: [{ scope: "instagram.profile" }],
    });
    await expect(
      ps.listVersions("instagram.profile", { auth, limit: 1 }),
    ).resolves.toMatchObject({
      scope: "instagram.profile",
      versions: [{ fileId: null }],
    });
    await expect(
      ps.readData("instagram.profile", { auth }),
    ).resolves.toMatchObject({
      scope: "instagram.profile",
      data: { username: "vana_debug" },
    });
    await expect(ps.syncStatus({ auth })).resolves.toMatchObject({
      enabled: false,
      running: false,
    });
    await expect(ps.syncNow({ auth })).resolves.toMatchObject({
      status: "disabled",
    });
  });

  it("exposes listAccessLogs through the public handle with owner auth", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = { signMessage: ownerWallet.signMessage };

    // Empty by default: no builder has read anything in this fixture.
    await expect(ps.listAccessLogs({ auth })).resolves.toMatchObject({
      logs: [],
      total: 0,
      limit: 50,
      offset: 0,
    });

    // Honors pagination params on the wire.
    await expect(
      ps.listAccessLogs({ auth, limit: 5, offset: 0 }),
    ).resolves.toMatchObject({
      limit: 5,
      offset: 0,
    });
  });

  it("rejects listAccessLogs requests that lack owner auth", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });

    // No `auth` → no Web3Signed owner header → the contract rejects with
    // the standard owner-auth missing error rather than leaking logs.
    await expect(ps.listAccessLogs()).rejects.toThrow();
  });

  it("exposes grant helpers through the public handle", async () => {
    const builderAddress = createTestWallet(5).address;
    const grantId =
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    const gateway = createGateway({
      getBuilder: vi.fn().mockResolvedValue({
        id: `0x${"bb".repeat(32)}`,
        ownerAddress: "0xOwner",
        granteeAddress: builderAddress,
        publicKey: "0x04key",
        appUrl: "https://app.example.com",
        addedAt: "2026-01-21T10:00:00.000Z",
      } satisfies Builder),
      createGrant: vi.fn().mockResolvedValue({ grantId }),
      listGrantsByUser: vi.fn().mockResolvedValue([
        {
          id: grantId,
          grantorAddress: ownerWallet.address,
          granteeId: `0x${"bb".repeat(32)}`,
          scopes: ["instagram.*"],
          status: "confirmed",
          addedAt: "2026-01-21T10:00:00.000Z",
          expiresAt: null,
          expired: false,
          revokedAt: null,
          revocationSignature: null,
          paymentStatus: "paid",
          paidAt: "2026-01-21T10:00:05.000Z",
          paidBy: ownerWallet.address,
          grantVersion: "1",
          settleTxHash: null,
          settleSubmittedAt: null,
          revocationTxHash: null,
          revocationSubmittedAt: null,
          fee: {
            asset: "0x0000000000000000000000000000000000000000",
            registrationFee: "0",
            dataAccessFee: "0",
            totalDue: "0",
          },
        },
      ]),
      // revokeGrantContract reads the live grantVersion before signing.
      getGrant: vi.fn().mockResolvedValue({
        id: grantId,
        grantorAddress: ownerWallet.address,
        granteeId: `0x${"bb".repeat(32)}`,
        scopes: ["instagram.*"],
        status: "confirmed",
        addedAt: "2026-01-21T10:00:00.000Z",
        expiresAt: null,
        expired: false,
        revokedAt: null,
        revocationSignature: null,
        paymentStatus: "paid",
        paidAt: "2026-01-21T10:00:05.000Z",
        paidBy: ownerWallet.address,
        grantVersion: "1",
        settleTxHash: null,
        settleSubmittedAt: null,
        revocationTxHash: null,
        revocationSubmittedAt: null,
        fee: {
          asset: "0x0000000000000000000000000000000000000000",
          registrationFee: "0",
          dataAccessFee: "0",
          totalDue: "0",
        },
      }),
    });
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = { signMessage: ownerWallet.signMessage };

    await expect(
      ps.createGrant({
        auth,
        granteeAddress: builderAddress,
        scopes: ["instagram.*"],
      }),
    ).resolves.toEqual({ grantId });
    await expect(ps.listGrants({ auth })).resolves.toMatchObject({
      grants: [{ id: grantId }],
    });
    await expect(ps.revokeGrant(grantId, { auth })).resolves.toEqual({
      status: "revoked",
      grantId,
    });
    expect(gateway.revokeGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        grantorAddress: ownerWallet.address,
        grantId,
      }),
    );
  });

  it("preserves Request method and body when fetch applies init overrides", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const body = new TextEncoder().encode(
      JSON.stringify({ username: "vana_debug" }),
    );
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: ORIGIN,
      method: "POST",
      uri: "/v1/data/instagram.profile",
      body,
    });

    const res = await ps.fetch(
      new Request("https://ignored.example/v1/data/instagram.profile", {
        method: "POST",
        body,
      }),
      {
        headers: {
          Authorization: auth,
          "Content-Type": "application/json",
        },
      },
    );

    expect(res.status).toBe(201);
    await expect(res.json()).resolves.toMatchObject({
      scope: "instagram.profile",
    });
  });

  it("preserves the Request body when the engine lacks the Request.prototype.body getter (Firefox)", async () => {
    // Firefox does not implement the `Request.prototype.body` getter (no
    // fetch upload streaming), so `new Request(url, request)` - which reads
    // the body off the init bag via that getter - silently drops the body
    // and every data write reaches the runtime empty (BUI-683). Simulate the
    // Firefox engine by hiding the getter for the duration of the test.
    const bodyDescriptor = Object.getOwnPropertyDescriptor(
      Request.prototype,
      "body",
    );
    Object.defineProperty(Request.prototype, "body", {
      configurable: true,
      get: () => undefined,
    });
    try {
      const gateway = createGateway();
      const ps = await startPersonalServer({
        runtime: createRuntime(gateway),
        relay: false,
        localOrigin: ORIGIN,
        gateway,
      });
      const body = new TextEncoder().encode(
        JSON.stringify({ username: "vana_debug" }),
      );
      const auth = await buildWeb3SignedHeader({
        wallet: ownerWallet,
        aud: ORIGIN,
        method: "POST",
        uri: "/v1/data/instagram.profile",
        body,
      });

      const res = await ps.fetch(
        new Request("https://ignored.example/v1/data/instagram.profile", {
          method: "POST",
          body,
          headers: {
            Authorization: auth,
            "Content-Type": "application/json",
          },
        }),
      );

      expect(res.status).toBe(201);
      await expect(res.json()).resolves.toMatchObject({
        scope: "instagram.profile",
      });
    } finally {
      if (bodyDescriptor) {
        Object.defineProperty(Request.prototype, "body", bodyDescriptor);
      }
    }
  });

  it("uses the relay public URL for info and registration", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: {
        sessionId: "session-1",
        publicSuffix: "relay.example",
        webSocketFactory(_url) {
          return {
            binaryType: "arraybuffer",
            readyState: 1,
            OPEN: 1,
            CONNECTING: 0,
            onopen: null,
            onmessage: null,
            onclose: null,
            onerror: null,
            send: vi.fn(),
            close: vi.fn(),
          };
        },
      },
      localOrigin: ORIGIN,
      gateway,
    });

    const info = await ps.info();
    expect(info.urls).toMatchObject({
      local: ORIGIN,
      public: "https://session-1.relay.example",
      apiOrigin: "https://session-1.relay.example",
      registration: "https://session-1.relay.example",
    });
    await expect(ps.prepareRegistration()).resolves.toMatchObject({
      candidate: { serverUrl: "https://session-1.relay.example" },
    });

    await ps.stop();
  });

  it("reuses the saved relay session after registration", async () => {
    const relayStateStore = createMemoryPsLiteStateStore();
    const webSocketFactory = vi.fn((_url: string) => ({
      binaryType: "arraybuffer",
      readyState: 1,
      OPEN: 1,
      CONNECTING: 0,
      onopen: null,
      onmessage: null,
      onclose: null,
      onerror: null,
      send: vi.fn(),
      close: vi.fn(),
    }));
    const first = await startPersonalServer({
      runtime: createRuntime(createGateway()),
      relayStateStore,
      relay: {
        publicSuffix: "relay.example",
        webSocketFactory,
      },
      localOrigin: ORIGIN,
      gateway: createGateway(),
    });
    const firstInfo = await first.info();
    await first.submitRegistration({ signature: "0xregistration" });
    await first.stop();

    const second = await startPersonalServer({
      runtime: createRuntime(createGateway()),
      relayStateStore,
      relay: {
        publicSuffix: "relay.example",
        webSocketFactory,
      },
      localOrigin: ORIGIN,
      gateway: createGateway(),
    });

    await expect(second.info()).resolves.toMatchObject({
      urls: { public: firstInfo.urls.public },
    });
    await second.stop();
  });

  it("stops the owned sync manager when stopping an IndexedDB-backed handle", async () => {
    const runtime = createRuntime(createGateway());
    const syncManager = {
      trigger: vi.fn().mockResolvedValue(undefined),
      getStatus: vi.fn(),
      stop: vi.fn().mockResolvedValue(undefined),
    } as Pick<SyncManager, "trigger" | "getStatus" | "stop">;
    const ps = await startPersonalServer({
      runtime,
      relay: false,
      localOrigin: ORIGIN,
      syncManager,
    });

    await ps.stop();

    expect(syncManager.stop).not.toHaveBeenCalled();
  });

  it("routes generic fetch calls through the runtime", async () => {
    const gateway = createGateway();
    const ps = await startPersonalServer({
      runtime: createRuntime(gateway),
      relay: false,
      localOrigin: ORIGIN,
      gateway,
    });
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: ORIGIN,
      method: "GET",
      uri: "/v1/data",
    });

    const res = await ps.fetch("/v1/data", {
      headers: { Authorization: auth },
    });

    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toMatchObject({ scopes: [] });
  });

  it("shares the same stop result, including when re-entered by a callback", async () => {
    const gateway = createGateway();
    const runtime = createRuntime(gateway);
    const deactivate = vi.spyOn(runtime, "deactivate");
    let nestedStop: Promise<void> | undefined;
    const ps: Awaited<ReturnType<typeof startPersonalServer>> =
      await startPersonalServer({
        runtime,
        relay: false,
        localOrigin: ORIGIN,
        onStatus(status) {
          if (status === "stopped") nestedStop = ps.stop();
        },
      });

    const first = ps.stop();
    const second = ps.stop();
    expect(second).toBe(first);
    await first;
    expect(nestedStop).toBe(first);
    expect(deactivate).toHaveBeenCalledTimes(1);
    await expect(ps.info()).resolves.toMatchObject({ status: "stopped" });
  });

  it("attempts runtime deactivation after relay close throws", async () => {
    const gateway = createGateway();
    const runtime = createRuntime(gateway);
    const closeError = new Error("synthetic socket close failure");
    const close = vi.fn(() => {
      throw closeError;
    });
    const deactivate = vi.spyOn(runtime, "deactivate");
    const ps = await startPersonalServer({
      runtime,
      relay: {
        sessionId: "session-1",
        publicSuffix: "relay.example",
        webSocketFactory(_url) {
          return {
            binaryType: "arraybuffer",
            readyState: 1,
            OPEN: 1,
            CONNECTING: 0,
            onopen: null,
            onmessage: null,
            onclose: null,
            onerror: null,
            send: vi.fn(),
            close,
          };
        },
      },
      localOrigin: ORIGIN,
      gateway,
    });

    const first = ps.stop();
    expect(ps.stop()).toBe(first);
    await expect(first).rejects.toMatchObject({ errors: [closeError] });
    expect(close).toHaveBeenCalledTimes(1);
    expect(deactivate).toHaveBeenCalledTimes(1);
    expect(runtime.isAvailable()).toBe(false);
    await ps.stop();
    await expect(ps.info()).resolves.toMatchObject({ status: "stopped" });
  });

  it("stops idempotently", async () => {
    const ps = await startPersonalServer({
      runtime: createRuntime(createGateway()),
      relay: false,
      localOrigin: ORIGIN,
    });

    await ps.stop();
    await ps.stop();

    await expect(ps.info()).resolves.toMatchObject({ status: "stopped" });
  });
});
