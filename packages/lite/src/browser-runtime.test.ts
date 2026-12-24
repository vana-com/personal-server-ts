import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  replayedLogHead,
  retainedLogAttemptWriter,
} from "../../core/src/test-utils/retained-log-attempt.js";
import { testStampClock } from "../../core/src/test-utils/stamp-clock.js";
import { createOwnerKeyring } from "@opendatalabs/personal-server-ts-core/keys";
import type { LegacyWriteSeal } from "@opendatalabs/personal-server-ts-core/storage/legacy-write-seal";
import { createPersistentPsLiteStorage } from "./storage.js";
import {
  createMemoryPsLitePersistence,
  createMemoryPsLiteStagedFileStore,
} from "./test-support/memory.js";
import { createDataFileEnvelope } from "@opendatalabs/vana-sdk/browser";
import { openBetterSqlite3 } from "../../server/src/localdb/better-sqlite3-driver.js";
/**
 * Proves `createIndexedDbPsLiteRuntime` composes its identity/config/sync/auth
 * over INJECTED persistence ports (the Mobile native path) instead of the
 * browser IndexedDB defaults — without a browser storage dependency in the test
 * environment. Browser defaults remain exercised by the existing suite.
 */

import {
  createSwitchedIndexedDbPsLiteRuntime,
  createUnswitchedIndexedDbPsLiteRuntime,
} from "./test-support/unswitched-runtime.js";
import { IDBFactory } from "fake-indexeddb";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { signOwnerMasterKey } from "@opendatalabs/personal-server-ts-core/keys";
import { createIndexedDbPsLiteRuntime } from "./browser-runtime.js";
import { savePsLiteConfig } from "./state.js";
import {
  createMemoryStreamSyncRegistry,
  createMemoryStreamSyncBlobs,
  streamSyncHashes,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import {
  controlHashes,
  LOG_FORMAT,
  controlScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { startPersonalServer } from "./client.js";
import { createBearerTokenPsLiteAuth } from "./runtime.js";
import {
  createMemoryModeRecordStore,
  type ImportRunner,
  type ModeRecordStore,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import type { PsLitePersistenceBundle } from "./persistence.js";
import {
  createMemoryPsLiteAccessLogStore,
  createMemoryPsLiteStateStore,
  createMemoryPsLiteStorage,
  createMemoryPsLiteTokenStore,
} from "./test-support/memory.js";
import { createMockPsLiteGateway } from "./test-support/gateway.js";
import {
  buildWeb3SignedHeader,
  createTestWallet,
  endRequest,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import type { GatewayGrantResponse } from "@opendatalabs/vana-sdk/browser";
import {
  createInMemoryMcpConnectionStore,
  createInMemoryMcpOAuthAuthorizationStore,
} from "@opendatalabs/personal-server-ts-core/mcp";

let ownerAddress: `0x${string}`;
let ownerSignature: `0x${string}`;

afterEach(() => {
  vi.unstubAllGlobals();
});

beforeAll(async () => {
  const account = privateKeyToAccount(`0x${"11".repeat(32)}`);
  ownerAddress = account.address;
  ownerSignature = await signOwnerMasterKey(account);
});

function memoryBundle(): PsLitePersistenceBundle {
  const accessLog = createMemoryPsLiteAccessLogStore();
  return {
    storage: createMemoryPsLiteStorage(),
    state: createMemoryPsLiteStateStore(),
    tokens: createMemoryPsLiteTokenStore(),
    accessLog,
    mcpConnections: createInMemoryMcpConnectionStore(),
    mcpOAuthAuthorizations: createInMemoryMcpOAuthAuthorizationStore(),
    relayTlsIdentity: {
      read: () => null,
      write: () => {},
    },
  };
}

function build(bundle: PsLitePersistenceBundle) {
  return createUnswitchedIndexedDbPsLiteRuntime({
    ownerAddress,
    ownerSignature,
    persistence: bundle,
    gateway: createMockPsLiteGateway(),
    auth: createBearerTokenPsLiteAuth({
      ownerToken: "owner-token",
      builderToken: "builder-token",
    }),
    active: true,
    configDefaults: {
      gateway: { url: "https://gateway.local" },
      sync: { enabled: false },
    },
  });
}

describe("createIndexedDbPsLiteRuntime persistence injection", () => {
  it("seals host storage with the runtime account mode", async () => {
    const bundle = memoryBundle();
    const { storage: _storage, ...hostBundle } = bundle;
    const factory = vi.fn(async (seal: LegacyWriteSeal) =>
      createPersistentPsLiteStorage(
        { kind: "custom" },
        createMemoryPsLitePersistence(),
        createMemoryPsLiteStagedFileStore(),
        seal,
      ),
    );
    const built = await createIndexedDbPsLiteRuntime({
      ownerAddress,
      ownerSignature,
      persistence: hostBundle,
      storageFactory: factory,
      gateway: createMockPsLiteGateway(),
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
    });
    expect(factory).toHaveBeenCalledOnce();
    await built.accountModeAuthority.submitEvidence({
      owner: ownerAddress,
      state: "off",
    });
    await built.storage.writeEnvelope(
      createDataFileEnvelope("notes.entries", "2026-01-01T00:00:00.000Z", {
        entry: 1,
      }),
    );
    await built.accountModeAuthority.submitEvidence({
      owner: ownerAddress,
      state: "on",
    });
    await expect(
      built.storage.writeEnvelope(
        createDataFileEnvelope("notes.entries", "2026-01-02T00:00:00.000Z", {
          entry: 2,
        }),
      ),
    ).rejects.toThrow();
    await built.accountModeAuthority.close();
  });

  it("rejects a partial bundle instead of mixing native and IndexedDB stores", async () => {
    await expect(
      createIndexedDbPsLiteRuntime({
        ownerAddress,
        ownerSignature,
        persistence: {} as PsLitePersistenceBundle,
      }),
    ).rejects.toThrow(
      "PS Lite persistence bundle must be complete; missing storage, state, tokens, accessLog, mcpConnections, mcpOAuthAuthorizations, relayTlsIdentity",
    );
  });

  it("uses the injected ports and persists identity into the injected state store", async () => {
    const bundle = memoryBundle();
    const built = await build(bundle);

    // The factory returned the injected instances, not IndexedDB defaults.
    expect(built.stateStore).toBe(bundle.state);
    expect(built.storage).toBe(bundle.storage);
    expect(built.tokenStore).toBe(bundle.tokens);
    expect(built.accessLogStore).toBe(bundle.accessLog);

    // Identity was created + persisted through the injected state store, with
    // the existing AES-GCM record shape (byte-compatible, no app-level crypto).
    const persisted = await bundle.state.get<{
      encryptedPrivateKey: { algorithm: string };
      address: string;
    }>("server-identity-v1");
    expect(persisted?.encryptedPrivateKey.algorithm).toBe("AES-GCM");
    expect(persisted?.address).toBe(built.identity.account.address);
  });

  it("uses a complete bundle without touching browser persistence globals", async () => {
    const unavailable = new Proxy(
      {},
      {
        get() {
          throw new Error("browser persistence must not be accessed");
        },
      },
    );
    vi.stubGlobal("indexedDB", unavailable);
    vi.stubGlobal("localStorage", unavailable);
    vi.stubGlobal("navigator", { storage: unavailable });
    const bundle = memoryBundle();

    const server = await startPersonalServer({
      ownerAddress,
      ownerSignature,
      persistence: bundle,
      gateway: createMockPsLiteGateway(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
      relay: false,
    });

    await expect(server.ready()).resolves.toMatchObject({ status: "ready" });
    await server.stop();
  });

  it("serves data through the injected storage across a runtime restart", async () => {
    const bundle = memoryBundle();

    const first = await build(bundle);
    const write = await first.runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "native_user" }),
      }),
    );
    expect(write.status).toBe(201);

    // A second runtime over the SAME injected bundle sees the persisted data:
    // durability comes from the native store, not the runtime instance.
    const rebooted = await build(bundle);
    const list = await rebooted.runtime.fetch(
      new Request("https://ps.local/v1/data", {
        headers: { Authorization: "Bearer owner-token" },
      }),
    );
    expect(list.status).toBe(200);
    await expect(list.json()).resolves.toMatchObject({
      scopes: [{ scope: "instagram.profile" }],
      total: 1,
    });
  });
});

describe("createIndexedDbPsLiteRuntime browser defaults", () => {
  it("preserves data across restarts using the default IndexedDB stores", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const dbName = "ps-lite-browser-defaults";
    const options = {
      ownerAddress,
      ownerSignature,
      dbName,
      storageDbName: `${dbName}-storage`,
      gateway: createMockPsLiteGateway(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
    };

    const first = await createUnswitchedIndexedDbPsLiteRuntime(options);
    const write = await first.runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "browser_user" }),
      }),
    );
    expect(write.status).toBe(201);

    const restarted = await createUnswitchedIndexedDbPsLiteRuntime(options);
    const list = await restarted.runtime.fetch(
      new Request("https://ps.local/v1/data", {
        headers: { Authorization: "Bearer owner-token" },
      }),
    );
    expect(list.status).toBe(200);
    await expect(list.json()).resolves.toMatchObject({
      scopes: [{ scope: "instagram.profile" }],
      total: 1,
    });
  });
});

describe("createIndexedDbPsLiteRuntime run intake", () => {
  const options = (extra: Record<string, unknown>) => ({
    ownerAddress,
    ownerSignature,
    dbName: `ps-lite-intake-${Math.random()}`,
    storageDbName: `ps-lite-intake-storage-${Math.random()}`,
    gateway: createMockPsLiteGateway(),
    auth: createBearerTokenPsLiteAuth({
      ownerToken: "owner-token",
      builderToken: "builder-token",
    }),
    active: true,
    ...extra,
  });
  const digest = `sha256:${"ab".repeat(32)}`;
  const begin = (
    owner: string,
    intake: NonNullable<
      Awaited<
        ReturnType<typeof createIndexedDbPsLiteRuntime>
      >["streamSyncIntake"]
    >,
    artifactDigest: string,
  ) =>
    intake.begin("r1", {
      connector: "c",
      artifactDigest,
      owner: { address: owner, leaseId: null },
      observedAt: Date.now(),
    });

  it("exposes the sync manager's intake and resolves digests from the host table", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const resolve = vi.fn((d: string) =>
      d === digest ? { connector: "c", version: "1", streams: [] } : null,
    );
    const context = await createSwitchedIndexedDbPsLiteRuntime(
      options({
        streamSyncDeclarations: resolve,
        localDb: { openDriver: async () => openBetterSqlite3(":memory:") },
        configDefaults: {
          gateway: { url: "https://gateway.local" },
          sync: { enabled: true },
        },
      }),
    );
    const { streamSyncIntake } = context;
    expect(streamSyncIntake).not.toBeNull();
    const unknown = `sha256:${"cd".repeat(32)}`;
    await expect(
      begin(ownerAddress, streamSyncIntake!, unknown),
    ).rejects.toMatchObject({ code: "unknown_artifact" });
    expect(resolve).toHaveBeenCalledWith(unknown);
    await context.syncManager?.stop();
    await context.closeStreamSync?.();
  });

  it("subscribeSyncStatus hears a manager that has not started, through its first cycle", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const context = await createSwitchedIndexedDbPsLiteRuntime(
      options({
        localDb: { openDriver: async () => openBetterSqlite3(":memory:") },
        configDefaults: {
          gateway: { url: "https://gateway.local" },
          sync: { enabled: false },
        },
      }),
    );
    expect(context.syncManager).not.toBeNull();
    expect(context.syncManager?.getStatus().running).toBe(false);
    const events: { syncing: boolean; blocked: unknown }[] = [];
    const unsubscribe = context.subscribeSyncStatus((s) =>
      events.push({ syncing: s.syncing, blocked: s.blocked?.reason ?? null }),
    );
    expect(events).toEqual([]); // taking the subscription is not a change
    await context.syncManager?.trigger();
    const last = events.at(-1);
    // This runtime is not registered with the gateway, so the cycle is blocked:
    // the first cycle ends with no sync, and the subscriber still hears it.
    expect(last).toEqual({ syncing: false, blocked: "unregistered" });
    expect(events.some((e) => e.syncing)).toBe(true);
    unsubscribe();
    const delivered = events.length;
    await context.syncManager?.trigger();
    expect(events).toHaveLength(delivered);
    await context.syncManager?.stop();
    await context.closeStreamSync?.();
  });

  it("subscribeSyncStatus delivers nothing once closeStreamSync has begun", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const context = await createSwitchedIndexedDbPsLiteRuntime(
      options({
        localDb: { openDriver: async () => openBetterSqlite3(":memory:") },
        configDefaults: {
          gateway: { url: "https://gateway.local" },
          sync: { enabled: false },
        },
      }),
    );
    const listener = vi.fn();
    context.subscribeSyncStatus(listener); // never unsubscribed, on purpose
    await context.syncManager?.trigger();
    const before = listener.mock.calls.length;
    expect(before).toBeGreaterThan(0);

    await context.closeStreamSync?.();
    await context.syncManager?.trigger(); // a late cycle after the close began

    expect(listener).toHaveBeenCalledTimes(before);
    await context.syncManager?.stop();
  });

  /**
   * A manager that outlives the runtime, with a subscriber count to read. Its
   * delivery walks a snapshot, as a loop that a listener may change would.
   */
  function sharedManager() {
    const listeners = new Set<(s: unknown) => void>();
    let unsubscribeCalls = 0;
    const status = { syncing: false };
    return {
      manager: {
        trigger: async () => {},
        getStatus: () => status as never,
        subscribeStatus: (listener: (s: never) => void) => {
          listeners.add(listener as never);
          return () => {
            unsubscribeCalls += 1;
            listeners.delete(listener as never);
          };
        },
      },
      count: () => listeners.size,
      unsubscribeCalls: () => unsubscribeCalls,
      emit: () => {
        for (const listener of [...listeners]) listener(status);
      },
    };
  }
  async function runtimeOn(shared: ReturnType<typeof sharedManager>) {
    vi.stubGlobal("indexedDB", new IDBFactory());
    return createSwitchedIndexedDbPsLiteRuntime(
      options({
        syncManager: shared.manager,
        configDefaults: {
          gateway: { url: "https://gateway.local" },
          sync: { enabled: false },
        },
      }),
    );
  }

  it("closeStreamSync removes the subscriptions it was never told to, and only those", async () => {
    const shared = sharedManager();
    const context = await runtimeOn(shared);
    const other = vi.fn();
    shared.manager.subscribeStatus(other); // another user of the same manager
    const forgotten = vi.fn();
    const unsubscribed = vi.fn();
    context.subscribeSyncStatus(forgotten);
    context.subscribeSyncStatus(forgotten); // twice: two subscriptions
    const gone = context.subscribeSyncStatus(unsubscribed);
    gone();
    expect(shared.count()).toBe(3); // other, and the runtime's two
    shared.emit();
    expect(forgotten).toHaveBeenCalledTimes(2);

    const closing = context.closeStreamSync?.();
    expect(shared.count()).toBe(1); // drained before the close awaits anything
    await closing;
    shared.emit();
    expect(shared.count()).toBe(1);
    expect(other).toHaveBeenCalledTimes(2); // the other user still hears
    expect(forgotten).toHaveBeenCalledTimes(2);
    expect(unsubscribed).not.toHaveBeenCalled();
  });

  it("a subscription's unsubscribe releases it once, however often it is called, also after close", async () => {
    const shared = sharedManager();
    const context = await runtimeOn(shared);
    const first = context.subscribeSyncStatus(() => {});
    context.subscribeSyncStatus(() => {});
    first();
    first();
    expect(shared.unsubscribeCalls()).toBe(1);
    expect(shared.count()).toBe(1);
    await context.closeStreamSync?.();
    expect(shared.count()).toBe(0);
    expect(shared.unsubscribeCalls()).toBe(2);
    first();
    await context.closeStreamSync?.(); // a second close finds nothing to drain
    expect(shared.unsubscribeCalls()).toBe(2);
  });

  it("a subscribe after close registers nothing", async () => {
    const shared = sharedManager();
    const context = await runtimeOn(shared);
    await context.closeStreamSync?.();
    const late = vi.fn();
    const unsubscribe = context.subscribeSyncStatus(late);
    expect(shared.count()).toBe(0);
    shared.emit();
    expect(late).not.toHaveBeenCalled();
    expect(() => unsubscribe()).not.toThrow();
    expect(shared.unsubscribeCalls()).toBe(0);
  });

  it("no listener is called after close begins, including the rest of a delivery in progress", async () => {
    const shared = sharedManager();
    const context = await runtimeOn(shared);
    const calls: string[] = [];
    context.subscribeSyncStatus(() => {
      calls.push("first");
      void context.closeStreamSync?.(); // closes while the manager is delivering
    });
    context.subscribeSyncStatus(() => calls.push("second"));
    shared.emit();
    expect(calls).toEqual(["first"]); // the second was queued, and is not called
    shared.emit();
    expect(calls).toEqual(["first"]);
    expect(shared.count()).toBe(0);
  });

  it("refuses intake while Account is Off regardless of the old write flag", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const { streamSyncIntake } = await createUnswitchedIndexedDbPsLiteRuntime(
      options({
        configDefaults: {
          gateway: { url: "https://gateway.local" },
          sync: { enabled: true },
        },
      }),
    );
    expect(streamSyncIntake).not.toBeNull();
    await expect(
      begin(ownerAddress, streamSyncIntake!, digest),
    ).rejects.toMatchObject({
      code: 409,
      errorCode: "STREAM_SYNC_NOT_ENABLED",
    });
  });
});

describe("createIndexedDbPsLiteRuntime own-write reads", () => {
  it("reads back a run this device collected, through the runtime's data route", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    // An empty registry: listings are empty, single reads are 404, and every
    // POST commits. The run is then this device's own unpublished rows.
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if ((init?.method ?? "GET") === "POST")
          return new Response(null, { status: 201 });
        if (String(input).includes("/v1/data?"))
          return Response.json({
            data: { dataPoints: [] },
            pagination: { hasMore: false, nextCursor: null },
          });
        return new Response(null, { status: 404 });
      }),
    );
    const dbName = `ps-lite-own-reads-${Math.random()}`;
    const context = await createSwitchedIndexedDbPsLiteRuntime({
      ownerAddress,
      ownerSignature,
      dbName,
      storageDbName: `${dbName}-storage`,
      gateway: createMockPsLiteGateway(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      localDb: { openDriver: async () => openBetterSqlite3(":memory:") },
      streamSyncStampClock: testStampClock(() => Date.now()),
      streamSyncRegistry: createMemoryStreamSyncRegistry(),
      streamSyncBlobs: createMemoryStreamSyncBlobs(),
      streamSyncDeclarations: () => ({
        connector: "acme",
        version: "1.0.0",
        streams: [
          { name: "items", semantics: "mutable_state", primaryKey: ["id"] },
        ],
      }),
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: true },
      },
    });
    await context.streamSyncIntake!.begin("run-1", {
      connector: "acme",
      artifactDigest: "fixture",
      owner: { address: ownerAddress, leaseId: null },
      observedAt: Date.now(),
    });
    await context.streamSyncIntake!.batch("run-1", {
      batch: 0,
      records: [{ stream: "items", data: { id: "a", v: 1 } }],
    });
    await context.streamSyncIntake!.end(
      "run-1",
      endRequest({
        lastBatch: 0,
        live: ["items"],
        provenFullStreams: ["items"],
      }),
    );
    await context.localSync!.cycle();

    const read = await context.runtime.fetch(
      new Request("https://ps.local/v1/data/pdpp.acme.items", {
        headers: { Authorization: "Bearer owner-token" },
      }),
    );
    expect(read.status).toBe(200);
    await expect(read.json()).resolves.toMatchObject({
      data: { records: [{ id: "a", v: 1 }] },
    });
    await context.syncManager?.stop();
    await context.closeStreamSync?.();
  });
});

describe("createIndexedDbPsLiteRuntime write sessions", () => {
  it("mounts the write-session handshake by default and skips it for a caller-owned auth adapter", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const base = {
      ownerAddress,
      ownerSignature,
      gateway: createMockPsLiteGateway(),
      active: true,
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
    };
    const handshake = (runtime: {
      fetch: (req: Request) => Promise<Response>;
    }) =>
      runtime.fetch(
        new Request("https://ps.local/v1/write/session", { method: "POST" }),
      );

    // Default wiring: the route exists, and refuses an unauthenticated
    // handshake rather than 404ing as if delegated writes were unsupported.
    const withDefaults = await createUnswitchedIndexedDbPsLiteRuntime({
      ...base,
      dbName: "ps-lite-write-default",
      storageDbName: "ps-lite-write-default-storage",
    });
    expect((await handshake(withDefaults.runtime)).status).toBe(401);

    // A caller that brings its own auth adapter owns the wiring: we must not
    // mint tokens that adapter has never heard of.
    const withOwnAuth = await createUnswitchedIndexedDbPsLiteRuntime({
      ...base,
      dbName: "ps-lite-write-own-auth",
      storageDbName: "ps-lite-write-own-auth-storage",
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
    });
    expect((await handshake(withOwnAuth.runtime)).status).toBe(404);
  });
});

describe("createIndexedDbPsLiteRuntime data listings", () => {
  it("scopes a builder's listing via the default adapter's grantLister when no grantId is presented", async () => {
    const builder = createTestWallet(1);
    const grant = (overrides: Partial<GatewayGrantResponse>) =>
      ({
        id: "grant-1",
        grantorAddress: ownerAddress,
        granteeId: "builder-1",
        scopes: ["instagram.*"],
        status: "confirmed",
        addedAt: "2026-05-08T00:00:00.000Z",
        expiresAt: null,
        expired: false,
        revokedAt: null,
        revocationSignature: null,
        paymentStatus: "paid",
        paidAt: null,
        paidBy: null,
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
        ...overrides,
      }) as GatewayGrantResponse;
    const listGrantsByUser = vi.fn(async () => [
      grant({}),
      grant({ id: "grant-other", granteeId: "builder-2", scopes: ["*"] }),
    ]);
    const getGrant = vi.fn(async () => null);
    const { runtime } = await createUnswitchedIndexedDbPsLiteRuntime({
      ownerAddress,
      ownerSignature,
      persistence: memoryBundle(),
      gateway: {
        ...createMockPsLiteGateway(),
        listGrantsByUser,
        getGrant,
        async getBuilder(address: string) {
          return address.toLowerCase() === builder.address.toLowerCase()
            ? {
                id: "builder-1",
                ownerAddress: builder.address,
                granteeAddress: builder.address,
                publicKey: "0x04",
                appUrl: "https://builder.local",
                addedAt: "2026-05-08T00:00:00.000Z",
              }
            : null;
        },
      },
      // No `auth`: the factory's own Web3Signed adapter (with grantLister).
      accessToken: "control-plane-token",
      serverOrigin: "https://ps.local",
      active: true,
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
    });

    for (const scope of ["instagram.profile", "twitter.posts"]) {
      const write = await runtime.fetch(
        new Request(`https://ps.local/v1/data/${scope}`, {
          method: "POST",
          headers: {
            Authorization: "Bearer control-plane-token",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ scope }),
        }),
      );
      expect(write.status).toBe(201);
    }

    const builderList = await runtime.fetch(
      new Request("https://ps.local/v1/data", {
        headers: {
          Authorization: await buildWeb3SignedHeader({
            wallet: builder,
            aud: "https://ps.local",
            method: "GET",
            uri: "/v1/data",
          }),
        },
      }),
    );
    expect(builderList.status).toBe(200);
    await expect(builderList.json()).resolves.toMatchObject({
      scopes: [{ scope: "instagram.profile" }],
      total: 1,
    });
    expect(listGrantsByUser).toHaveBeenCalledWith(ownerAddress);
    expect(getGrant).not.toHaveBeenCalled();

    // The control-plane token is owner-equivalent: full listing, no lookup.
    listGrantsByUser.mockClear();
    const controlPlaneList = await runtime.fetch(
      new Request("https://ps.local/v1/data", {
        headers: { Authorization: "Bearer control-plane-token" },
      }),
    );
    expect(controlPlaneList.status).toBe(200);
    await expect(controlPlaneList.json()).resolves.toMatchObject({
      scopes: [{ scope: "instagram.profile" }, { scope: "twitter.posts" }],
      total: 2,
    });
    expect(listGrantsByUser).not.toHaveBeenCalled();
  });
});

describe("the account-mode records of a runtime over injected persistence", () => {
  const plain = (
    bundle: PsLitePersistenceBundle,
    accountModeStore?: ModeRecordStore,
  ) =>
    createIndexedDbPsLiteRuntime({
      ownerAddress,
      ownerSignature,
      persistence: bundle,
      accountModeStore,
      gateway: createMockPsLiteGateway(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
    });
  const answer = (
    runtime: Awaited<ReturnType<typeof plain>>,
    state: "on" | "off",
  ) =>
    runtime.accountModeAuthority.submitEvidence({
      owner: ownerAddress,
      state,
    });

  it("keeps the answer in memory when the host injects persistence but no mode store: the next launch's answer restores it", async () => {
    const bundle = memoryBundle();
    const first = await plain(bundle);
    expect((await answer(first, "on")).kind).toBe("streams");
    expect(first.accountModeAuthority.read(ownerAddress).kind).toBe("streams");
    const second = await plain(bundle);
    expect(second.accountModeAuthority.read(ownerAddress).kind).toBe("refuse");
  });

  it("keeps an On through a restart when the host injects a durable store, and a later Off is refused", async () => {
    const store = createMemoryModeRecordStore();
    const bundle = memoryBundle();
    const first = await plain(bundle, store);
    expect((await answer(first, "on")).kind).toBe("streams");
    await first.accountModeAuthority.close();
    const second = await plain(bundle, store);
    expect((await answer(second, "off")).kind).toBe("streams");
    expect(
      (await second.accountModeAuthority.commitLegacy(ownerAddress, () => 1))
        .ok,
    ).toBe(false);
  });
});

describe("the legacy import wake of a runtime", () => {
  const withImporter = async (store: ModeRecordStore, importer: ImportRunner) =>
    createIndexedDbPsLiteRuntime({
      ownerAddress,
      ownerSignature,
      persistence: memoryBundle(),
      accountModeStore: store,
      legacyImporter: importer,
      gateway: createMockPsLiteGateway(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
    });
  const runningImporter = () => {
    const runs: AbortSignal[] = [];
    const importer: ImportRunner = {
      run: (signal) =>
        new Promise<void>((resolve) => {
          runs.push(signal);
          signal.addEventListener("abort", () => resolve());
        }),
    };
    return { importer, runs };
  };
  const until = async (check: () => boolean) => {
    for (let i = 0; i < 200 && !check(); i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  };

  it("runs the importer when the Account says On, and stop aborts it", async () => {
    const store = createMemoryModeRecordStore();
    const { importer, runs } = runningImporter();
    const runtime = await withImporter(store, importer);
    await runtime.accountModeAuthority.submitEvidence({
      owner: ownerAddress,
      state: "off",
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(runs).toHaveLength(0);

    await runtime.accountModeAuthority.submitEvidence({
      owner: ownerAddress,
      state: "on",
    });
    await until(() => runs.length > 0);
    expect(runs).toHaveLength(1);

    await runtime.importWaker?.stop();
    expect(runs[0]?.aborted).toBe(true);
  });

  it("runs it at boot when the saved answer is already On", async () => {
    const store = createMemoryModeRecordStore();
    await store.save(ownerAddress.toLowerCase(), {
      answer: "on",
      generation: 0,
      receivedAt: 1,
    });
    const { importer, runs } = runningImporter();
    const runtime = await withImporter(store, importer);
    await until(() => runs.length > 0);
    expect(runs).toHaveLength(1);
    await runtime.importWaker?.stop();
  });

  it("startPersonalServer forwards the importer, and its stop aborts the run", async () => {
    const store = createMemoryModeRecordStore();
    await store.save(ownerAddress.toLowerCase(), {
      answer: "on",
      generation: 0,
      receivedAt: 1,
    });
    const { importer, runs } = runningImporter();
    const server = await startPersonalServer({
      ownerAddress,
      ownerSignature,
      persistence: memoryBundle(),
      accountModeStore: store,
      legacyImporter: importer,
      gateway: createMockPsLiteGateway(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
      relay: false,
    });
    await until(() => runs.length > 0);
    expect(runs).toHaveLength(1);
    // Would hang if stop did not abort the run and wait for it.
    await server.stop();
    expect(runs[0]?.aborted).toBe(true);
  });

  it("starts nothing when the host passes no importer and the runtime has no local database", async () => {
    const runtime = await createIndexedDbPsLiteRuntime({
      ownerAddress,
      ownerSignature,
      persistence: memoryBundle(),
      accountModeStore: createMemoryModeRecordStore(),
      gateway: createMockPsLiteGateway(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
    });
    expect(runtime.importWaker).toBeUndefined();
  });

  it("starts nothing for a sync-enabled runtime with no local database", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const store = createMemoryModeRecordStore();
      await store.save(ownerAddress.toLowerCase(), {
        answer: "on",
        generation: 0,
        receivedAt: 1,
      });
      const runtime = await createIndexedDbPsLiteRuntime({
        ownerAddress,
        ownerSignature,
        persistence: memoryBundle(),
        accountModeStore: store,
        gateway: createMockPsLiteGateway(),
        auth: createBearerTokenPsLiteAuth({
          ownerToken: "owner-token",
          builderToken: "builder-token",
        }),
        active: true,
        streamSyncStampClock: testStampClock(() => Date.now()),
        streamSyncRegistry: createMemoryStreamSyncRegistry(),
        streamSyncBlobs: createMemoryStreamSyncBlobs(),
        configDefaults: {
          gateway: { url: "https://gateway.local" },
          sync: { enabled: true },
        },
      });
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(runtime.importWaker).toBeUndefined();
      expect(
        warn.mock.calls.filter(([, detail]) =>
          JSON.stringify(detail ?? "").includes("STREAM_READ_UNAVAILABLE"),
        ),
      ).toEqual([]);
    } finally {
      warn.mockRestore();
    }
  });
});

describe("startPersonalServer publication receipts", () => {
  async function setup() {
    const store = createMemoryModeRecordStore();
    await store.save(ownerAddress.toLowerCase(), {
      answer: "on",
      generation: 0,
      receivedAt: 1,
    });
    const held = new Set<string>();
    const close = vi.fn();
    const options = {
      ownerAddress,
      ownerSignature,
      persistence: memoryBundle(),
      accountModeStore: store,
      gateway: createMockPsLiteGateway(),
      relay: false as const,
      localDb: {
        openDriver: async ({ name }: { name: string }) => {
          if (held.has(name)) throw new Error("database lock held");
          held.add(name);
          const db = openBetterSqlite3(":memory:");
          return {
            ...db,
            close: async () => {
              await db.close();
              held.delete(name);
              close();
            },
          };
        },
      },
      streamSyncStampClock: testStampClock(() => Date.now()),
      streamSyncRegistry: createMemoryStreamSyncRegistry(),
      streamSyncBlobs: createMemoryStreamSyncBlobs(),
      streamSyncDeclarations: (connector: string) => ({
        connector,
        version: "1",
        streams: [
          {
            name: "items",
            semantics: "mutable_state" as const,
            primaryKey: ["id"],
          },
        ],
      }),
      configDefaults: {
        gateway: { url: "https://gateway.local" },
        sync: { enabled: false },
      },
    };
    return { options, held, close };
  }
  async function write(
    server: Awaited<ReturnType<typeof startPersonalServer>>,
    connector: string,
    runId: string,
    id = "a",
  ) {
    await server.streamSyncIntake!.begin(runId, {
      connector,
      artifactDigest: connector,
      owner: { address: ownerAddress, leaseId: null },
      observedAt: Date.now(),
    });
    await server.streamSyncIntake!.batch(runId, {
      batch: 0,
      records: [{ stream: "items", data: { id } }],
    });
    await server.streamSyncIntake!.end(
      runId,
      endRequest({
        lastBatch: 0,
        live: ["items"],
        provenFullStreams: ["items"],
      }),
    );
  }
  it.each(["boot", "leader takeover"])(
    "replays a retained attempt on browser %s",
    async (entry) => {
      const { options } = await setup();
      const root = await mkdtemp(join(tmpdir(), "ps-lite-retained-"));
      const writer = retainedLogAttemptWriter();
      const runtimeOptions = {
        ...options,
        localDb: {
          openDriver: async () =>
            openBetterSqlite3(join(root, "records.sqlite")),
        },
        gateway: {
          ...options.gateway,
          getServer: vi.fn().mockResolvedValue({ id: "registered" }),
        },
        streamSyncReplicationFixture: writer.replication,
        gatewayReceiptSigner: `0x${"12".repeat(20)}` as const,
      };
      try {
        const first = await startPersonalServer(runtimeOptions);
        try {
          await write(first, "acme", "retained");
          await expect(first.publish()).rejects.toThrow(
            "Stream publication deferred: pdpp.acme~/items",
          );
          expect(writer.prepared).toHaveLength(1);
          expect(writer.submitted).toEqual([]);
        } finally {
          await first.stop();
        }
        if (entry === "boot") writer.allowSubmission();
        await savePsLiteConfig(options.persistence.state, {
          ...runtimeOptions.configDefaults,
          sync: { enabled: true },
        });
        const cold = await createIndexedDbPsLiteRuntime(runtimeOptions);
        try {
          if (entry === "leader takeover") {
            await cold.syncManager!.stop();
            expect(writer.submitted).toEqual([]);
            writer.allowSubmission();
            cold.syncManager!.start();
          }
          await vi.waitFor(() => expect(writer.submitted).toHaveLength(1), {
            timeout: 5_000,
          });
          expect(writer.prepared).toHaveLength(1);
          expect(writer.submitted[0]).toEqual({
            ...writer.prepared[0],
            wireBody: JSON.stringify(writer.prepared[0]!.request),
          });
          expect(
            await replayedLogHead(
              writer.submitted[0]!,
              options.streamSyncBlobs,
              createOwnerKeyring({ legacySignature: ownerSignature }),
            ),
          ).toMatchObject({
            kind: "ok",
            segment: { format: LOG_FORMAT },
          });
        } finally {
          await cold.syncManager!.stop();
          cold.importWaker?.stop();
          await cold.closeStreamSync();
          await cold.accountModeAuthority.close();
        }
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    },
  );
  it("returns both connections' confirmed heads and run coverage, then nothing new", async () => {
    const { options } = await setup();
    const server = await startPersonalServer(options);
    try {
      await write(server, "acme", "run-a");
      await write(server, "other", "run-b");
      const receipt = await server.publish();
      expect(receipt.outcome).toBe("published");
      expect(receipt.publications).toHaveLength(2);
      expect(receipt.publications).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            connector: "acme",
            stream: "items",
            runIds: ["run-a"],
          }),
          expect.objectContaining({
            connector: "other",
            stream: "items",
            runIds: ["run-b"],
          }),
        ]),
      );
      for (const publication of receipt.publications) {
        expect(publication.ns).toEqual(expect.any(String));
        expect(publication.head).toMatchObject({
          version: 1,
          dataHash: expect.any(String),
          generation: 1,
        });
        expect(publication.watermark).toBeGreaterThan(0);
      }
      await expect(server.publish()).resolves.toMatchObject({
        outcome: "noop",
        publications: [],
      });
    } finally {
      await server.stop();
    }
  });
  it("rejects a failed publication instead of returning a receipt", async () => {
    const { options } = await setup();
    const server = await startPersonalServer(options);
    try {
      await write(server, "acme", "run-a");
      vi.spyOn(options.streamSyncRegistry, "postBatch").mockRejectedValue(
        new Error("registry unavailable"),
      );
      await expect(server.publish()).rejects.toThrow("registry unavailable");
    } finally {
      await server.stop();
    }
  });

  it("settles another connection's publish when a connection deleted on another device is purged", async () => {
    const { options } = await setup();
    const server = await startPersonalServer(options);
    try {
      await write(server, "other", "run-b1");
      await write(server, "acme", "run-a1");
      const first = await server.publish();
      const ns = first.publications.find((p) => p.connector === "other")!.ns;
      // "other" holds an ended run that is not published yet when another
      // device's delete of it arrives in the registry.
      await write(server, "other", "run-b2", "b");
      const tombstone = await controlHashes(
        streamSyncHashes.keccak256,
        "0".repeat(16),
      );
      await expect(
        options.streamSyncRegistry.post({
          ownerAddress,
          scope: controlScope("other", ns),
          expectedVersion: "2",
          dataHash: tombstone.tombstoneData,
          metadataHash: tombstone.tombstoneMetadata,
          signature: "0x01",
        }),
      ).resolves.toEqual({ kind: "committed" });
      await write(server, "acme", "run-a2", "b");
      const receipt = await server.publish();
      expect(receipt.publications.map((p) => p.runIds)).toEqual([["run-a2"]]);
      // The deleted connection's run is settled, not owed: later publishes
      // are not held back by it.
      await expect(server.publish()).resolves.toMatchObject({
        outcome: "noop",
        publications: [],
      });
      expect(await server.publicationStatus("run-b2")).toMatchObject({
        streams: [{ name: "items", state: "superseded" }],
      });
    } finally {
      await server.stop();
    }
  });

  it("tells a client whose publish reply was lost that the run is saved", async () => {
    const { options } = await setup();
    const server = await startPersonalServer(options);
    try {
      await write(server, "acme", "run-a");
      await expect(server.publicationStatus("run-a")).resolves.toMatchObject({
        state: "pending",
        streams: [{ name: "items", state: "pending" }],
      });
      const post = vi
        .spyOn(options.streamSyncRegistry, "postBatch")
        .mockRejectedValueOnce(new Error("registry unavailable"));
      await expect(server.publish()).rejects.toThrow("registry unavailable");
      post.mockRestore();
      expect((await server.publicationStatus("run-a")).state).toBe("pending");

      await server.publish(); // the reply is dropped
      const saved = await server.publicationStatus("run-a");
      expect(saved).toMatchObject({
        state: "published",
        streams: [
          {
            name: "items",
            state: "published",
            publication: { generation: 1, version: 1 },
          },
        ],
      });
      // The same read through the intake door, and an unknown run.
      await expect(
        server.streamSyncIntake!.publicationStatus("run-a"),
      ).resolves.toEqual(saved);
      await expect(server.publicationStatus("nope")).rejects.toMatchObject({
        code: "gone",
      });
    } finally {
      await server.stop();
    }
    await expect(server.publicationStatus("run-a")).rejects.toThrow(
      "unavailable",
    );
  });

  it("waits for an active publication before releasing the database", async () => {
    const { options, close } = await setup();
    const server = await startPersonalServer(options);
    await write(server, "acme", "run-a");
    let release!: () => void;
    let entered!: () => void;
    const started = new Promise<void>((resolve) => {
      entered = resolve;
    });
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    const postBatch = options.streamSyncRegistry.postBatch!.bind(
      options.streamSyncRegistry,
    );
    vi.spyOn(options.streamSyncRegistry, "postBatch").mockImplementation(
      async (request) => {
        entered();
        await blocked;
        return postBatch(request);
      },
    );
    const publication = server.publish();
    await started;
    const stopped = server.stop();
    await expect(server.publish()).rejects.toThrow("unavailable");
    expect(close).not.toHaveBeenCalled();
    release();
    await expect(publication).resolves.toMatchObject({ outcome: "published" });
    await stopped;
    expect(close).toHaveBeenCalledTimes(1);
    await expect(server.publish()).rejects.toThrow("unavailable");
  });

  it("closes the database and releases the host lock before another start", async () => {
    const { options, held, close } = await setup();
    const first = await startPersonalServer(options);
    await write(first, "acme", "run-a");
    expect(held.size).toBe(1);
    await first.stop();
    expect(close).toHaveBeenCalledTimes(1);
    expect(held.size).toBe(0);
    const second = await startPersonalServer(options);
    try {
      await write(second, "acme", "run-b");
    } finally {
      await second.stop();
    }
    expect(close).toHaveBeenCalledTimes(2);
  });
});
