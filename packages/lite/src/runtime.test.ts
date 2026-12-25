import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createBearerTokenPsLiteAuth,
  createPsLiteRuntime,
  createWeb3SignedPsLiteAuth,
} from "./runtime.js";
import {
  createMemoryPsLiteAccessLogStore,
  createMemoryPsLiteStorage,
  createMemoryPsLiteTokenStore,
} from "./test-support/memory.js";
import { createMockPsLiteGateway } from "./test-support/gateway.js";
import { createScopeDeletionTracker } from "@opendatalabs/personal-server-ts-core/sync";
import {
  buildWeb3SignedHeader,
  createTestWallet,
  fixedModeAuthority,
  openLegacyWriteSealForTests,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import {
  createDataFileEnvelope,
  RECORD_DATA_ACCESS_TYPES,
} from "@opendatalabs/vana-sdk/browser";
import { recoverTypedDataAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";

type PsLiteRuntimeOptions = Parameters<typeof createPsLiteRuntime>[0];

function createTestRuntime(options: Partial<PsLiteRuntimeOptions> = {}) {
  const accessLogStore = createMemoryPsLiteAccessLogStore();
  const defaults: PsLiteRuntimeOptions = {
    storage: createMemoryPsLiteStorage(),
    gateway: createMockPsLiteGateway(),
    accessLogReader: accessLogStore,
    accessLogWriter: accessLogStore,
    tokenStore: createMemoryPsLiteTokenStore(),
    saveConfig: async () => {},
    stateCapabilities: { config: "memory" },
  };
  return createPsLiteRuntime({
    accountModeAuthority: fixedModeAuthority("unswitched"),
    ...defaults,
    ...options,
    storage: options.storage ?? defaults.storage,
    gateway: "gateway" in options ? options.gateway : defaults.gateway,
    accessLogReader: options.accessLogReader ?? defaults.accessLogReader,
    accessLogWriter: options.accessLogWriter ?? defaults.accessLogWriter,
    tokenStore: options.tokenStore ?? defaults.tokenStore,
    saveConfig: options.saveConfig ?? defaults.saveConfig,
    stateCapabilities: {
      ...defaults.stateCapabilities,
      ...options.stateCapabilities,
    },
  });
}

/**
 * x402 fixture: a paid-eligible grant, a synced entry carrying a dataPointId,
 * and a server signer bound — like the real `createServerSigner` — to the
 * STARTUP chainId/contracts. `payment.enabled` starts off so tests can flip it
 * through a live config write.
 */
async function setupX402Fixture() {
  const ORIGIN = "https://ps.local";
  const COLLECTED_AT = "2026-05-08T00:00:00.000Z";
  const owner = createTestWallet(0);
  const builder = createTestWallet(1);
  const serverAccount = privateKeyToAccount(
    ("0x" + "33".repeat(32)) as `0x${string}`,
  );
  const BUILDER_ID = ("0x" + "bb".repeat(32)) as `0x${string}`;
  const GRANT_ID = ("0x" + "11".repeat(32)) as `0x${string}`;
  const DATA_POINT_ID = ("0x" + "dd".repeat(32)) as `0x${string}`;
  const chainId = 14800;
  const contracts = {
    dataRegistry: "0x0000000000000000000000000000000000000001",
    dataPortabilityPermissions: "0x0000000000000000000000000000000000000002",
    dataPortabilityServer: "0x0000000000000000000000000000000000000003",
    dataPortabilityGrantees: "0x0000000000000000000000000000000000000004",
    dataPortabilityEscrow: "0x0000000000000000000000000000000000000005",
    feeRegistry: "0x0000000000000000000000000000000000000006",
  };

  // Paid-eligible grant whose granteeId matches the builder (data-read policy
  // cross-check) and which carries a fee (x402 charges).
  const grant = {
    id: GRANT_ID,
    grantorAddress: owner.address,
    granteeId: BUILDER_ID,
    scopes: ["instagram.*"],
    status: "confirmed",
    addedAt: COLLECTED_AT,
    expiresAt: null,
    expired: false,
    revokedAt: null,
    revocationSignature: null,
    paymentStatus: "pending",
    paidAt: null,
    paidBy: null,
    grantVersion: "1",
    fee: {
      asset: "0x0000000000000000000000000000000000000000",
      registrationFee: "10000000000000000",
      dataAccessFee: "1000000000000000",
      totalDue: "11000000000000000",
    },
  };
  const gateway = {
    ...createMockPsLiteGateway(),
    async getGrant() {
      return grant;
    },
    async getBuilder() {
      return {
        id: BUILDER_ID,
        ownerAddress: owner.address,
        granteeAddress: builder.address,
        publicKey: "0x04",
        appUrl: "https://app.test",
        addedAt: COLLECTED_AT,
      };
    },
    async isRegisteredBuilder() {
      return true;
    },
  } as unknown as Parameters<typeof createTestRuntime>[0]["gateway"];

  // Seed a synced entry (dataPointId set) so buildChallenge binds an
  // accessRecord to it.
  const storage = createMemoryPsLiteStorage();
  const envelope = createDataFileEnvelope("instagram.profile", COLLECTED_AT, {
    username: "x",
  });
  const write = await storage.writeEnvelope(envelope);
  await storage.insertEntry({
    fileId: null,
    schemaId: null,
    path: write.relativePath,
    scope: "instagram.profile",
    collectedAt: COLLECTED_AT,
    sizeBytes: write.sizeBytes,
    version: 1,
    dataPointId: DATA_POINT_ID,
  });

  const runtime = createTestRuntime({
    storage,
    gateway,
    active: true,
    serverOwner: owner.address,
    identity: { address: serverAccount.address, publicKey: "0x04" },
    config: {
      server: { origin: ORIGIN },
      gateway: { url: "https://gateway.test", chainId, contracts },
      payment: { enabled: false },
    },
    serverSigner: {
      async signGrantRegistration() {
        return ("0x" + "aa".repeat(65)) as `0x${string}`;
      },
      async signRecordDataAccess(msg) {
        return serverAccount.signTypedData({
          domain: {
            name: "Vana Data Portability",
            version: "1",
            chainId,
            verifyingContract: contracts.dataRegistry as `0x${string}`,
          },
          types: RECORD_DATA_ACCESS_TYPES,
          primaryType: "RecordDataAccess",
          message: msg,
        });
      },
    },
    auth: createWeb3SignedPsLiteAuth({
      origin: () => ORIGIN,
      ownerAddress: owner.address,
      dataReadPolicyPorts: {
        authSessionVerifier: gateway,
        grantVerifier: gateway,
      },
    }),
  });

  return {
    runtime,
    owner,
    builder,
    serverAccount,
    ORIGIN,
    GRANT_ID,
    DATA_POINT_ID,
    chainId,
    contracts,
  };
}

describe("createPsLiteRuntime", () => {
  it("rejects storage adapters instead of falling back to memory", () => {
    expect(() =>
      createPsLiteRuntime({
        accountModeAuthority: fixedModeAuthority("unswitched"),
        storage: { kind: "indexeddb" },
      }),
    ).toThrow(
      "PS Lite runtime requires a persistent DataStoragePort. Use createIndexedDbPsLiteRuntime() or createPersistentPsLiteStorage().",
    );
  });

  it("requires explicit stores instead of memory fallbacks without IndexedDB", () => {
    const accessLogStore = createMemoryPsLiteAccessLogStore();

    expect(() =>
      createPsLiteRuntime({
        accountModeAuthority: fixedModeAuthority("unswitched"),
        storage: createMemoryPsLiteStorage(),
      }),
    ).toThrow(
      "IndexedDB is required for default PS Lite access log persistence.",
    );

    expect(() =>
      createPsLiteRuntime({
        accountModeAuthority: fixedModeAuthority("unswitched"),
        storage: createMemoryPsLiteStorage(),
        accessLogReader: accessLogStore,
        accessLogWriter: accessLogStore,
      }),
    ).toThrow("IndexedDB is required for default PS Lite token storage.");

    expect(() =>
      createPsLiteRuntime({
        accountModeAuthority: fixedModeAuthority("unswitched"),
        storage: createMemoryPsLiteStorage(),
        accessLogReader: accessLogStore,
        accessLogWriter: accessLogStore,
        tokenStore: createMemoryPsLiteTokenStore(),
      }),
    ).toThrow("IndexedDB is required for default PS Lite config persistence.");
  });

  it("reports ps-lite availability through health", async () => {
    const runtime = createTestRuntime({
      active: true,
      now: () => new Date("2026-05-08T00:00:00.000Z"),
    });

    const res = await runtime.fetch(new Request("https://ps.local/health"));

    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({
      status: "healthy",
      runtime: "ps-lite",
      storage: "browser-indexeddb-opfs",
      capabilities: {
        metadata: "memory",
        files: "memory",
        opfsAvailable: false,
      },
      stateCapabilities: {
        tokens: "memory",
        accessLogs: "memory",
        config: "memory",
      },
      apiOrigin: "https://ps.local",
      gatewayUrl: null,
      gatewayConfig: null,
      identity: null,
      registration: null,
      active: true,
      checkedAt: "2026-05-08T00:00:00.000Z",
    });
  });

  it("retains owner only in the in-process handle", async () => {
    const owner = "0x1111111111111111111111111111111111111111";
    const runtime = createTestRuntime({
      active: true,
      serverOwner: owner,
      identity: {
        address: "0x2222222222222222222222222222222222222222",
        publicKey: "0x04public",
      },
    });
    const response = await runtime.fetch(
      new Request("https://synthetic.example/health"),
    );
    const body = await response.json();
    expect(response.status).toBe(200);
    expect(body).not.toHaveProperty("owner");
    expect(body.registration).not.toHaveProperty("ownerAddress");
    expect(body.registration.registered).toBe(false);
    expect(runtime.getOwnerAddress?.()).toBe(owner);
  });

  it("reports the request origin as the browser API origin", async () => {
    const runtime = createTestRuntime({
      active: true,
      config: { server: { origin: "https://configured.local" } },
    });

    const res = await runtime.fetch(new Request("https://relay.local/health"));

    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toMatchObject({
      apiOrigin: "https://relay.local",
    });
  });

  it("starts and stops the sync manager with runtime activation", () => {
    const syncManager = {
      start: vi.fn(),
      stop: vi.fn().mockResolvedValue(undefined),
      trigger: vi.fn().mockResolvedValue(undefined),
      getStatus: vi.fn(),
    };
    const runtime = createTestRuntime({
      active: false,
      syncManager,
    });

    runtime.activate();
    runtime.deactivate();

    expect(syncManager.start).toHaveBeenCalledTimes(1);
    expect(syncManager.stop).toHaveBeenCalledTimes(1);
  });

  describe("page signals start a pull", () => {
    function pageStub(visibilityState = "visible") {
      const doc = Object.assign(new EventTarget(), { visibilityState });
      const win = new EventTarget();
      vi.stubGlobal("document", doc);
      vi.stubGlobal("window", win);
      return { doc, win };
    }
    function managerStub() {
      return {
        start: vi.fn(),
        stop: vi.fn().mockResolvedValue(undefined),
        trigger: vi.fn().mockResolvedValue(undefined),
        requestPull: vi.fn().mockResolvedValue(undefined),
        pause: vi.fn(),
        resume: vi.fn(),
        getStatus: vi.fn(),
      };
    }
    afterEach(() => {
      vi.unstubAllGlobals();
    });

    it("uses host activity instead of a hidden document", () => {
      pageStub("hidden");
      const syncManager = managerStub();
      const activity = { isActive: () => true, subscribe: () => () => {} };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      runtime.activate();
      expect(syncManager.pause).not.toHaveBeenCalled();
      runtime.deactivate();
    });

    it("pauses for inactive host activity even when the document is visible", () => {
      pageStub();
      const syncManager = managerStub();
      const activity = { isActive: () => false, subscribe: () => () => {} };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      runtime.activate();
      expect(syncManager.pause).toHaveBeenCalledTimes(1);
      runtime.deactivate();
    });

    it("subscribes before reading and resumes before pulling on activity transitions", () => {
      pageStub();
      const syncManager = managerStub();
      let active = true;
      let notify = () => {};
      const activity = {
        isActive: () => active,
        subscribe: (callback: () => void) => {
          notify = callback;
          active = false;
          return () => {};
        },
      };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      runtime.activate();
      expect(syncManager.pause).toHaveBeenCalledTimes(1);
      active = true;
      notify();
      notify();
      expect(syncManager.resume).toHaveBeenCalledTimes(1);
      expect(syncManager.requestPull).toHaveBeenCalledTimes(1);
      expect(syncManager.resume.mock.invocationCallOrder[0]).toBeLessThan(
        syncManager.requestPull.mock.invocationCallOrder[0]!,
      );
      runtime.deactivate();
    });

    it("replaces subscriptions on reactivation and ignores late callbacks after deactivation", () => {
      pageStub();
      const syncManager = managerStub();
      let active = false;
      const callbacks: Array<() => void> = [];
      const unsubscribe = vi.fn();
      const activity = {
        isActive: () => active,
        subscribe: (callback: () => void) => {
          callbacks.push(callback);
          return unsubscribe;
        },
      };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      runtime.activate();
      runtime.activate();
      expect(unsubscribe).toHaveBeenCalledTimes(1);
      active = true;
      callbacks[0]!();
      expect(syncManager.resume).not.toHaveBeenCalled();
      callbacks[1]!();
      expect(syncManager.resume).toHaveBeenCalledTimes(1);
      runtime.deactivate();
      expect(unsubscribe).toHaveBeenCalledTimes(2);
      active = false;
      callbacks[1]!();
      active = true;
      callbacks[1]!();
      expect(syncManager.resume).toHaveBeenCalledTimes(1);
      expect(runtime.isAvailable()).toBe(false);
    });

    it("resumes a previously paused manager when reactivated with active host", () => {
      pageStub();
      const syncManager = managerStub();
      let active = false;
      const activity = { isActive: () => active, subscribe: () => () => {} };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      runtime.activate();
      active = true;
      runtime.activate();
      expect(syncManager.resume).toHaveBeenCalledTimes(1);
      runtime.deactivate();
    });

    it("pauses and retains cleanup when the initial activity read throws", () => {
      const { win } = pageStub();
      const syncManager = managerStub();
      const unsubscribe = vi.fn();
      let notify = () => {};
      const activity = {
        isActive: () => {
          throw new Error("read failed");
        },
        subscribe: (callback: () => void) => {
          notify = callback;
          return unsubscribe;
        },
      };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      expect(() => runtime.activate()).not.toThrow();
      expect(syncManager.pause).toHaveBeenCalledTimes(1);
      runtime.deactivate();
      expect(unsubscribe).toHaveBeenCalledTimes(1);
      expect(syncManager.stop).toHaveBeenCalledTimes(1);
      expect(() => notify()).not.toThrow();
      win.dispatchEvent(new Event("focus"));
      expect(syncManager.requestPull).not.toHaveBeenCalled();
    });

    it("treats a failed activity callback read as inactive and recovers", () => {
      pageStub();
      const syncManager = managerStub();
      let fail = false;
      let notify = () => {};
      const activity = {
        isActive: () => {
          if (fail) throw new Error("read failed");
          return true;
        },
        subscribe: (callback: () => void) => {
          notify = callback;
          return () => {};
        },
      };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      runtime.activate();
      syncManager.resume.mockClear();
      fail = true;
      expect(() => notify()).not.toThrow();
      expect(syncManager.pause).toHaveBeenCalledTimes(1);
      fail = false;
      notify();
      expect(syncManager.resume).toHaveBeenCalledTimes(1);
      expect(syncManager.requestPull).toHaveBeenCalledTimes(1);
      runtime.deactivate();
    });

    it("pauses and ignores callbacks when activity subscription throws", () => {
      pageStub();
      const syncManager = managerStub();
      let notify = () => {};
      const activity = {
        isActive: () => true,
        subscribe: (callback: () => void): (() => void) => {
          notify = callback;
          throw new Error("subscription failed");
        },
      };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      expect(() => runtime.activate()).not.toThrow();
      expect(syncManager.pause).toHaveBeenCalledTimes(1);
      notify();
      expect(syncManager.resume).not.toHaveBeenCalled();
      runtime.deactivate();
      expect(syncManager.stop).toHaveBeenCalledTimes(1);
    });

    it("cleans up on deactivate when activity unsubscribe throws", () => {
      const { win } = pageStub();
      const syncManager = managerStub();
      let notify = () => {};
      let active = false;
      const activity = {
        isActive: () => active,
        subscribe: (callback: () => void) => {
          notify = callback;
          return () => {
            throw new Error("unsubscribe failed");
          };
        },
      };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      runtime.activate();
      expect(() => runtime.deactivate()).not.toThrow();
      expect(runtime.isAvailable()).toBe(false);
      expect(syncManager.stop).toHaveBeenCalledTimes(1);
      active = true;
      notify();
      win.dispatchEvent(new Event("focus"));
      expect(syncManager.resume).not.toHaveBeenCalled();
      expect(syncManager.requestPull).not.toHaveBeenCalled();
    });

    it("replaces listeners on reactivate when activity unsubscribe throws", () => {
      const { win } = pageStub();
      const syncManager = managerStub();
      const callbacks: Array<() => void> = [];
      let active = false;
      const activity = {
        isActive: () => active,
        subscribe: (callback: () => void) => {
          callbacks.push(callback);
          return () => {
            throw new Error("unsubscribe failed");
          };
        },
      };
      const runtime = createTestRuntime({
        active: false,
        syncManager,
        activity,
      });
      runtime.activate();
      expect(() => runtime.activate()).not.toThrow();
      expect(callbacks).toHaveLength(2);
      active = true;
      callbacks[0]!();
      expect(syncManager.resume).not.toHaveBeenCalled();
      callbacks[1]!();
      expect(syncManager.resume).toHaveBeenCalledTimes(1);
      win.dispatchEvent(new Event("focus"));
      expect(syncManager.requestPull).toHaveBeenCalledTimes(2);
      expect(() => runtime.deactivate()).not.toThrow();
    });

    it("a visibility change to visible and a focus each ask the manager for one pull", () => {
      const { doc, win } = pageStub();
      const syncManager = managerStub();
      const runtime = createTestRuntime({ active: false, syncManager });
      runtime.activate();

      doc.dispatchEvent(new Event("visibilitychange"));
      expect(syncManager.requestPull).toHaveBeenCalledTimes(1);
      win.dispatchEvent(new Event("focus"));
      expect(syncManager.requestPull).toHaveBeenCalledTimes(2);
      // A pull is not a plain trigger: the manager decides whether a cycle runs.
      expect(syncManager.trigger).not.toHaveBeenCalled();
      runtime.deactivate();
    });

    it("a hide pauses the manager; the show resumes it before it asks for the pull", () => {
      const { doc } = pageStub();
      const syncManager = managerStub();
      const order: string[] = [];
      syncManager.resume.mockImplementation(() => order.push("resume"));
      syncManager.requestPull.mockImplementation(async () => {
        order.push("pull");
      });
      const runtime = createTestRuntime({ active: false, syncManager });
      runtime.activate();
      expect(syncManager.pause).not.toHaveBeenCalled();

      doc.visibilityState = "hidden";
      doc.dispatchEvent(new Event("visibilitychange"));
      expect(syncManager.pause).toHaveBeenCalledTimes(1);
      expect(syncManager.requestPull).not.toHaveBeenCalled();

      doc.visibilityState = "visible";
      doc.dispatchEvent(new Event("visibilitychange"));
      expect(order).toEqual(["resume", "pull"]);
      runtime.deactivate();
      doc.visibilityState = "hidden";
      doc.dispatchEvent(new Event("visibilitychange"));
      expect(syncManager.pause).toHaveBeenCalledTimes(1);
    });

    it("a page that starts hidden pauses the manager as soon as it starts", () => {
      pageStub("hidden");
      const syncManager = managerStub();
      const runtime = createTestRuntime({ active: false, syncManager });
      runtime.activate();
      expect(syncManager.start).toHaveBeenCalledTimes(1);
      expect(syncManager.pause).toHaveBeenCalledTimes(1);
      expect(syncManager.start.mock.invocationCallOrder[0]).toBeLessThan(
        syncManager.pause.mock.invocationCallOrder[0]!,
      );
      runtime.deactivate();
    });

    it("a hidden document asks for nothing", () => {
      const { doc } = pageStub("hidden");
      const syncManager = managerStub();
      const runtime = createTestRuntime({ active: false, syncManager });
      runtime.activate();
      doc.dispatchEvent(new Event("visibilitychange"));
      expect(syncManager.requestPull).not.toHaveBeenCalled();
      runtime.deactivate();
    });

    it("stops listening on deactivate, and activate twice listens once", () => {
      const { win } = pageStub();
      const syncManager = managerStub();
      const runtime = createTestRuntime({ active: false, syncManager });
      runtime.activate();
      runtime.activate();
      win.dispatchEvent(new Event("focus"));
      expect(syncManager.requestPull).toHaveBeenCalledTimes(1);

      runtime.deactivate();
      win.dispatchEvent(new Event("focus"));
      expect(syncManager.requestPull).toHaveBeenCalledTimes(1);
    });

    it("a manager that cannot pull on request adds no listeners", () => {
      const { win } = pageStub();
      const add = vi.spyOn(win, "addEventListener");
      const runtime = createTestRuntime({
        active: false,
        syncManager: {
          start: vi.fn(),
          stop: vi.fn().mockResolvedValue(undefined),
          trigger: vi.fn().mockResolvedValue(undefined),
          getStatus: vi.fn(),
        },
      });
      runtime.activate();
      expect(add).not.toHaveBeenCalled();
      runtime.deactivate();
    });
  });

  it("returns PS_UNAVAILABLE while the browser runtime is inactive", async () => {
    const runtime = createTestRuntime({
      active: false,
    });

    const res = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile"),
    );

    expect(res.status).toBe(503);
    const body = await res.json();
    expect(body.error.errorCode).toBe("PS_UNAVAILABLE");
  });

  it("does not allow unauthenticated writes while active", async () => {
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
    });

    const res = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "test_user" }),
      }),
    );

    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.error.errorCode).toBe("MISSING_AUTH");
  });

  it("bearer builder auth refuses sentinel grantIds that would claim the owner view", async () => {
    // The bearer adapter echoes the caller-supplied grantId into the auth
    // result; "owner" / "policy-bypass" are server-internal sentinels that
    // confer the unredacted owner view and payment exemption, so a builder
    // token must never be able to mint them.
    const auth = createBearerTokenPsLiteAuth({
      ownerToken: "owner-token",
      builderToken: "builder-token",
    });
    for (const sentinel of ["owner", "policy-bypass"]) {
      await expect(
        auth.authorizeBuilderRead({
          request: new Request("https://ps.local/v1/data/instagram.profile", {
            headers: { Authorization: "Bearer builder-token" },
          }),
          scope: "instagram.profile",
          grantId: sentinel,
        }),
      ).rejects.toMatchObject({ errorCode: "GRANT_REQUIRED" });
    }
  });

  it("ingests successfully even without a gateway schema resolver", async () => {
    // Schema is best-effort in the canary flow. When the runtime is wired
    // without a gateway (no resolver), ingestion proceeds with schemaId
    // unset rather than failing closed. Sync-worker registerFile (if
    // enabled) would surface its own error there.
    const storage = createMemoryPsLiteStorage();
    const runtime = createTestRuntime({
      storage,
      gateway: undefined,
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
    });

    const res = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "test_user" }),
      }),
    );

    expect(res.status).toBe(201);
    expect(storage.listScopes({ limit: 20, offset: 0 }).total).toBe(1);
  });

  it("accepts owner writes even when no schema is registered for the scope", async () => {
    // Schema is optional in the canary flow — registerDataPoint (DPv2)
    // doesn't take schemaId, and X402 reads don't consult it. The ingest
    // path proceeds with schemaId=undefined; only the sync worker's
    // legacy registerFile call would later need one (and surface its own
    // error there).
    const storage = createMemoryPsLiteStorage();
    const runtime = createTestRuntime({
      storage,
      gateway: {
        ...createMockPsLiteGateway(),
        async getSchemaForScope() {
          return null;
        },
      },
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
    });

    const res = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "test_user" }),
      }),
    );

    expect(res.status).toBe(201);
    expect(storage.listScopes({ limit: 20, offset: 0 }).total).toBe(1);
  });

  it("ingests binary uploads schemaless on DPv2 (no no-schema registration)", async () => {
    // DPv2 data points are scope-addressed and carry no schemaId, so binary
    // uploads to a novel scope must NOT register a "no schema" — the upload
    // worker no longer needs one.
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ data: { schemaId: "0xnoschema" } }), {
        headers: { "Content-Type": "application/json" },
        status: 200,
      }),
    );

    try {
      const runtime = createTestRuntime({
        active: true,
        auth: createBearerTokenPsLiteAuth({
          builderToken: "builder-token",
          ownerToken: "owner-token",
        }),
        config: { gateway: { url: "https://gw.test" } },
        gateway: {
          ...createMockPsLiteGateway(),
          async getSchemaForScope() {
            return null;
          },
        },
        serverSigner: {
          address: "0x1111111111111111111111111111111111111111",
          signGrantRegistration: vi.fn(),
        },
        storage: createMemoryPsLiteStorage(),
      });

      const res = await runtime.fetch(
        new Request("https://ps.local/v1/data/dexa.scan", {
          body: new Uint8Array([1, 2, 3]),
          headers: {
            Authorization: "Bearer owner-token",
            "Content-Type": "application/octet-stream",
            "X-Filename": "scan.bin",
          },
          method: "POST",
        }),
      );

      expect(res.status).toBe(201);
      expect(fetchMock).not.toHaveBeenCalledWith(
        "https://gw.test/v1/schemas",
        expect.anything(),
      );
    } finally {
      fetchMock.mockRestore();
    }
  });

  it("stores and reads data through the ps-lite data contract", async () => {
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      now: () => new Date("2026-05-08T00:00:00.000Z"),
    });

    const write = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "test_user" }),
      }),
    );
    expect(write.status).toBe(201);
    await expect(write.json()).resolves.toEqual({
      scope: "instagram.profile",
      collectedAt: "2026-05-08T00:00:00.000Z",
      status: "stored",
    });

    const read = await runtime.fetch(
      new Request(
        "https://ps.local/v1/data/instagram.profile?grantId=grant-1",
        {
          headers: { Authorization: "Bearer builder-token" },
        },
      ),
    );

    expect(read.status).toBe(200);
    await expect(read.json()).resolves.toMatchObject({
      version: "1.0",
      scope: "instagram.profile",
      collectedAt: "2026-05-08T00:00:00.000Z",
      data: { username: "test_user" },
    });
  });

  it("requires grantId for builder reads", async () => {
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
    });

    const res = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        headers: { Authorization: "Bearer builder-token" },
      }),
    );

    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.error.errorCode).toBe("GRANT_REQUIRED");
  });

  it("lists scopes and versions from browser-local storage", async () => {
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      now: () => new Date("2026-05-08T00:00:00.000Z"),
    });

    await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "test_user" }),
      }),
    );

    const scopes = await runtime.fetch(
      new Request("https://ps.local/v1/data", {
        headers: { Authorization: "Bearer builder-token" },
      }),
    );
    const ownerScopes = await runtime.fetch(
      new Request("https://ps.local/v1/data", {
        headers: { Authorization: "Bearer owner-token" },
      }),
    );
    const versions = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile/versions", {
        headers: { Authorization: "Bearer builder-token" },
      }),
    );

    expect(scopes.status).toBe(200);
    await expect(scopes.json()).resolves.toMatchObject({
      scopes: [
        {
          scope: "instagram.profile",
          latestCollectedAt: "2026-05-08T00:00:00.000Z",
          versionCount: 1,
        },
      ],
      total: 1,
    });
    expect(ownerScopes.status).toBe(200);
    await expect(ownerScopes.json()).resolves.toMatchObject({
      scopes: [{ scope: "instagram.profile" }],
      total: 1,
    });

    expect(versions.status).toBe(200);
    await expect(versions.json()).resolves.toMatchObject({
      scope: "instagram.profile",
      versions: [{ collectedAt: "2026-05-08T00:00:00.000Z" }],
      total: 1,
    });
  });

  it("reads a same-second write after a legacy second-precision row", async () => {
    const storage = createMemoryPsLiteStorage();
    const old = createDataFileEnvelope(
      "instagram.profile",
      "2026-05-08T00:00:00Z",
      { username: "old" },
    );
    const written = await storage.writeEnvelope(old);
    await storage.insertEntry({
      fileId: null,
      path: written.relativePath,
      scope: old.scope,
      collectedAt: old.collectedAt,
      sizeBytes: written.sizeBytes,
    });
    const runtime = createTestRuntime({
      storage,
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      now: () => new Date("2026-05-08T00:00:00.000Z"),
    });
    const write = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "new" }),
      }),
    );
    expect(write.status).toBe(201);
    expect(await write.json()).toMatchObject({
      collectedAt: "2026-05-08T00:00:00.001Z",
    });
    const read = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        headers: { Authorization: "Bearer owner-token" },
      }),
    );
    expect(read.status).toBe(200);
    expect((await read.json()).data).toEqual({ username: "new" });
    expect(storage.listScopes({}).scopes[0]?.latestCollectedAt).toBe(
      "2026-05-08T00:00:00.001Z",
    );
  });

  it("deletes a scope with owner auth", async () => {
    const runtime = createTestRuntime({
      // The delete route commits through the storage's seal.
      storage: createMemoryPsLiteStorage({
        legacyWriteSeal: openLegacyWriteSealForTests(),
      }),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      now: () => new Date("2026-05-08T00:00:00.000Z"),
    });

    await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "test_user" }),
      }),
    );

    const deleted = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "DELETE",
        headers: { Authorization: "Bearer owner-token" },
      }),
    );
    expect(deleted.status).toBe(200);
    expect(await deleted.json()).toMatchObject({
      durable: false,
      steps: { local: { status: "ok", deletedCount: 1 } },
    });

    const read = await runtime.fetch(
      new Request(
        "https://ps.local/v1/data/instagram.profile?grantId=grant-1",
        {
          headers: { Authorization: "Bearer builder-token" },
        },
      ),
    );
    expect(read.status).toBe(404);
  });

  it("refuses a stale local copy of a scope the gateway reports deleted (same gate as the node server)", async () => {
    const tracker = createScopeDeletionTracker({
      serverOwner: "0x0000000000000000000000000000000000000001",
    });
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      serverOwner: "0x0000000000000000000000000000000000000001",
      scopeDeletions: tracker,
    });
    await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "stale" }),
      }),
    );
    const readUrl =
      "https://ps.local/v1/data/instagram.profile?grantId=grant-1";
    const builderHeaders = { Authorization: "Bearer builder-token" };

    // The sync feed (or a delete on another replica) reports a tombstone
    // the local copy predates: the copy is refused, not served.
    tracker.markDeleted("instagram.profile", {
      deletedAt: "2099-01-01T00:00:00.000Z",
      version: "4",
    });
    const refused = await runtime.fetch(
      new Request(readUrl, { headers: builderHeaders }),
    );
    expect(refused.status).toBe(410);
    expect(await refused.json()).toMatchObject({
      error: {
        errorCode: "DATA_DELETED",
        details: {
          scope: "instagram.profile",
          deletedAt: "2099-01-01T00:00:00.000Z",
        },
      },
    });

    // Discovery is gated the same way: the scope is not listed.
    const listed = await runtime.fetch(
      new Request("https://ps.local/v1/data", { headers: builderHeaders }),
    );
    expect(await listed.json()).toMatchObject({ scopes: [], total: 0 });

    // A re-add ingested on top of the known tombstone is served.
    await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer owner-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "re-added" }),
      }),
    );
    const served = await runtime.fetch(
      new Request(readUrl, { headers: builderHeaders }),
    );
    expect(served.status).toBe(200);
    expect(await served.json()).toMatchObject({
      data: { username: "re-added" },
    });
  });

  it("exposes grants, sync, access logs, and config routes through ps-lite", async () => {
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      config: {
        server: { origin: "https://ps.local" },
        gateway: { url: "https://gateway.local" },
      },
      serverOwner: "0x0000000000000000000000000000000000000001",
      gateway: {
        async listGrantsByUser() {
          return [];
        },
        async getBuilder() {
          return null;
        },
        async createGrant() {
          return { grantId: "grant-1" };
        },
        async isRegisteredBuilder() {
          return false;
        },
        async getGrant() {
          return null;
        },
        async getSchemaForScope() {
          return null;
        },
        async getServer() {
          return null;
        },
        async getFile() {
          return null;
        },
        async listFilesSince() {
          return { files: [], nextCursor: null };
        },
        async getSchema() {
          return null;
        },
        async registerServer() {
          return { alreadyRegistered: false };
        },
        async registerFile() {
          return { fileId: "file-1" };
        },
        async revokeGrant() {},
      },
    });

    const ownerHeaders = { Authorization: "Bearer owner-token" };
    const grants = await runtime.fetch(
      new Request("https://ps.local/v1/grants", { headers: ownerHeaders }),
    );
    const syncStatus = await runtime.fetch(
      new Request("https://ps.local/v1/sync/status", {
        headers: ownerHeaders,
      }),
    );
    const syncTrigger = await runtime.fetch(
      new Request("https://ps.local/v1/sync/trigger", {
        method: "POST",
        headers: ownerHeaders,
      }),
    );
    const accessLogs = await runtime.fetch(
      new Request("https://ps.local/v1/access-logs", {
        headers: ownerHeaders,
      }),
    );
    const config = await runtime.fetch(
      new Request("https://ps.local/ui/api/config", {
        headers: ownerHeaders,
      }),
    );

    expect(grants.status).toBe(200);
    await expect(grants.json()).resolves.toEqual({ grants: [] });
    expect(syncStatus.status).toBe(200);
    await expect(syncStatus.json()).resolves.toMatchObject({
      enabled: false,
      running: false,
    });
    expect(syncTrigger.status).toBe(200);
    await expect(syncTrigger.json()).resolves.toMatchObject({
      status: "disabled",
    });
    expect(accessLogs.status).toBe(200);
    await expect(accessLogs.json()).resolves.toMatchObject({
      logs: [],
      total: 0,
    });
    expect(config.status).toBe(200);
    await expect(config.json()).resolves.toMatchObject({
      server: { origin: "https://ps.local" },
    });
  });

  it("supports browser-local device auth and oauth token routes", async () => {
    const tokenStore = {
      tokens: new Set<string>(),
      async getTokens() {
        return Array.from(this.tokens);
      },
      async isValid(token: string) {
        return this.tokens.has(token);
      },
      async addToken(token: string) {
        this.tokens.add(token);
      },
      async removeToken(token: string) {
        this.tokens.delete(token);
      },
    };
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      serverOwner: "0x0000000000000000000000000000000000000001",
      accessToken: "control-plane-secret",
      tokenStore,
      now: () => new Date("2026-05-08T00:00:00.000Z"),
    });

    const init = await runtime.fetch(
      new Request("https://ps.local/auth/device", { method: "POST" }),
    );
    expect(init.status).toBe(200);
    const initBody = (await init.json()) as {
      login: string;
      poll: { token: string };
    };

    const firstPoll = await runtime.fetch(
      new Request(
        `https://ps.local/auth/device/poll?token=${initBody.poll.token}`,
      ),
    );
    expect(firstPoll.status).toBe(404);
    await expect(firstPoll.json()).resolves.toEqual({ status: "pending" });

    const approve = await runtime.fetch(
      new Request(initBody.login, {
        method: "POST",
        headers: { Authorization: "Bearer owner-token" },
      }),
    );
    expect(approve.status).toBe(200);
    await expect(approve.json()).resolves.toEqual({ status: "approved" });

    const redeem = await runtime.fetch(
      new Request("https://ps.local/oauth/token", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: initBody.poll.token,
        }),
      }),
    );
    expect(redeem.status).toBe(200);
    const redeemBody = (await redeem.json()) as { access_token: string };
    expect(redeemBody.access_token).toMatch(/^vana_ps_/);
    expect(await tokenStore.isValid(redeemBody.access_token)).toBe(true);

    const clientCredentials = await runtime.fetch(
      new Request("https://ps.local/oauth/token", {
        method: "POST",
        headers: {
          Authorization: `Basic ${btoa("control-plane:control-plane-secret")}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "client_credentials",
        }),
      }),
    );
    expect(clientCredentials.status).toBe(200);
    const clientCredentialsBody = (await clientCredentials.json()) as {
      access_token: string;
    };
    expect(clientCredentialsBody.access_token).toMatch(/^vana_ps_/);
    expect(await tokenStore.isValid(clientCredentialsBody.access_token)).toBe(
      true,
    );

    const provision = await runtime.fetch(
      new Request("https://ps.local/auth/device/token", {
        method: "POST",
        headers: {
          Authorization: "Bearer control-plane-secret",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ token: "vana_ps_control_plane" }),
      }),
    );
    expect(provision.status).toBe(201);
    expect(await tokenStore.isValid("vana_ps_control_plane")).toBe(true);

    const revoke = await runtime.fetch(
      new Request("https://ps.local/auth/device/token", {
        method: "DELETE",
        headers: { Authorization: "Bearer vana_ps_control_plane" },
      }),
    );
    expect(revoke.status).toBe(200);
    expect(await tokenStore.isValid("vana_ps_control_plane")).toBe(false);
  });

  it("supports Web3Signed owner writes and builder grant reads", async () => {
    const owner = createTestWallet(0);
    const builder = createTestWallet(1);
    const grantId = "grant-1";
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createWeb3SignedPsLiteAuth({
        origin: "https://ps.local",
        ownerAddress: owner.address,
        dataReadPolicyPorts: {
          authSessionVerifier: {
            async getBuilder(address) {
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
          grantVerifier: {
            async getGrant(id) {
              return id === grantId
                ? {
                    id: grantId,
                    grantorAddress: owner.address,
                    granteeId: "builder-1",
                    scopes: ["instagram.*"],
                    status: "confirmed",
                    addedAt: "2026-05-08T00:00:00.000Z",
                    expiresAt: String(Math.floor(Date.now() / 1000) + 3600),
                    expired: false,
                    revokedAt: null,
                    revocationSignature: null,
                    paymentStatus: "paid",
                    paidAt: "2026-05-08T00:00:05.000Z",
                    paidBy: owner.address,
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
                  }
                : null;
            },
          },
        },
      }),
      active: true,
      now: () => new Date("2026-05-08T00:00:00.000Z"),
    });

    const writeBody = JSON.stringify({ username: "web3_user" });
    const writeAuth = await buildWeb3SignedHeader({
      wallet: owner,
      aud: "https://ps.local",
      method: "POST",
      uri: "/v1/data/instagram.profile",
      body: new TextEncoder().encode(writeBody),
    });
    const write = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: writeAuth,
          "Content-Type": "application/json",
        },
        body: writeBody,
      }),
    );
    expect(write.status).toBe(201);

    const readAuth = await buildWeb3SignedHeader({
      wallet: builder,
      aud: "https://ps.local",
      method: "GET",
      uri: "/v1/data/instagram.profile",
      grantId,
    });
    const read = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        headers: { Authorization: readAuth },
      }),
    );

    expect(read.status).toBe(200);
    await expect(read.json()).resolves.toMatchObject({
      data: { username: "web3_user" },
    });

    // Listings are scoped to the grant exactly like reads.
    const otherBody = JSON.stringify({ count: 1 });
    const other = await runtime.fetch(
      new Request("https://ps.local/v1/data/twitter.posts", {
        method: "POST",
        headers: {
          Authorization: await buildWeb3SignedHeader({
            wallet: owner,
            aud: "https://ps.local",
            method: "POST",
            uri: "/v1/data/twitter.posts",
            body: new TextEncoder().encode(otherBody),
          }),
          "Content-Type": "application/json",
        },
        body: otherBody,
      }),
    );
    expect(other.status).toBe(201);
    const builderGet = async (uri: string, withGrant: boolean) =>
      runtime.fetch(
        new Request(`https://ps.local${uri}`, {
          headers: {
            Authorization: await buildWeb3SignedHeader({
              wallet: builder,
              aud: "https://ps.local",
              method: "GET",
              uri,
              grantId: withGrant ? grantId : undefined,
            }),
          },
        }),
      );

    const granted = await builderGet("/v1/data", true);
    expect(granted.status).toBe(200);
    await expect(granted.json()).resolves.toMatchObject({
      scopes: [{ scope: "instagram.profile" }],
      total: 1,
    });
    const ungranted = await builderGet("/v1/data", false);
    await expect(ungranted.json()).resolves.toMatchObject({
      scopes: [],
      total: 0,
    });
    expect(
      (await builderGet("/v1/data/instagram.profile/versions", true)).status,
    ).toBe(200);
    expect(
      (await builderGet("/v1/data/twitter.posts/versions", true)).status,
    ).toBe(403);
  });

  it("returns SERVER_NOT_CONFIGURED when Web3Signed reads lack policy ports", async () => {
    const owner = createTestWallet(0);
    const builder = createTestWallet(1);
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createWeb3SignedPsLiteAuth({
        origin: "https://ps.local",
        ownerAddress: owner.address,
      }),
      active: true,
    });

    const readAuth = await buildWeb3SignedHeader({
      wallet: builder,
      aud: "https://ps.local",
      method: "GET",
      uri: "/v1/data/instagram.profile",
      grantId: "grant-1",
    });
    const res = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        headers: { Authorization: readAuth },
      }),
    );

    expect(res.status).toBe(500);
    const body = await res.json();
    expect(body.error.errorCode).toBe("SERVER_NOT_CONFIGURED");
  });

  it("returns SERVER_NOT_CONFIGURED when Web3Signed list auth lacks policy ports", async () => {
    const owner = createTestWallet(0);
    const builder = createTestWallet(1);
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createWeb3SignedPsLiteAuth({
        origin: "https://ps.local",
        ownerAddress: owner.address,
      }),
      active: true,
    });

    const listAuth = await buildWeb3SignedHeader({
      wallet: builder,
      aud: "https://ps.local",
      method: "GET",
      uri: "/v1/data",
    });
    const res = await runtime.fetch(
      new Request("https://ps.local/v1/data", {
        headers: { Authorization: listAuth },
      }),
    );

    expect(res.status).toBe(500);
    const body = await res.json();
    expect(body.error.errorCode).toBe("SERVER_NOT_CONFIGURED");
  });

  it("accepts Lite persisted session tokens through Web3Signed owner auth", async () => {
    const owner = createTestWallet(0);
    const tokenStore = createMemoryPsLiteTokenStore();
    await tokenStore.addToken("vana_ps_session");
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      tokenStore,
      auth: createWeb3SignedPsLiteAuth({
        origin: "https://ps.local",
        ownerAddress: owner.address,
        tokenStore,
      }),
      active: true,
    });

    const res = await runtime.fetch(
      new Request("https://ps.local/v1/data/instagram.profile", {
        method: "POST",
        headers: {
          Authorization: "Bearer vana_ps_session",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username: "session_user" }),
      }),
    );

    expect(res.status).toBe(201);
  });

  it("can be activated for foreground handling", async () => {
    const runtime = createTestRuntime({
      active: false,
    });

    expect(await runtime.isAvailable()).toBe(false);
    runtime.activate();
    expect(await runtime.isAvailable()).toBe(true);
  });

  it("x402: payment config takes effect without restarting the runtime", async () => {
    const {
      runtime,
      owner,
      builder,
      ORIGIN,
      GRANT_ID,
      DATA_POINT_ID,
      chainId,
      contracts,
    } = await setupX402Fixture();

    const freeAuthHeader = await buildWeb3SignedHeader({
      wallet: builder,
      aud: ORIGIN,
      method: "GET",
      uri: "/v1/data/instagram.profile",
      grantId: GRANT_ID,
    });
    const freeRead = await runtime.fetch(
      new Request("https://ignored.example/v1/data/instagram.profile", {
        headers: { Authorization: freeAuthHeader },
      }),
    );
    expect(freeRead.status).toBe(200);

    const configBody = JSON.stringify({
      server: { origin: ORIGIN },
      gateway: { url: "https://gateway.test", chainId, contracts },
      payment: { enabled: true },
    });
    const ownerAuthHeader = await buildWeb3SignedHeader({
      wallet: owner,
      aud: ORIGIN,
      method: "PUT",
      uri: "/ui/api/config",
      body: new TextEncoder().encode(configBody),
    });
    const update = await runtime.fetch(
      new Request(`${ORIGIN}/ui/api/config`, {
        method: "PUT",
        headers: {
          Authorization: ownerAuthHeader,
          "Content-Type": "application/json",
        },
        body: configBody,
      }),
    );
    expect(update.status).toBe(200);

    const paidAuthHeader = await buildWeb3SignedHeader({
      wallet: builder,
      aud: ORIGIN,
      method: "GET",
      uri: "/v1/data/instagram.profile",
      grantId: GRANT_ID,
    });
    const res = await runtime.fetch(
      new Request("https://ignored.example/v1/data/instagram.profile", {
        headers: { Authorization: paidAuthHeader },
      }),
    );

    expect(res.status).toBe(402);
    const body = await res.json();
    expect(body.error).toBe("PAYMENT_REQUIRED");
    expect(body.accepts).toHaveLength(1);
    const accessRecord = body.accepts[0].accessRecord;
    expect(accessRecord).toBeDefined();
    expect(accessRecord.dataPointId).toBe(DATA_POINT_ID);
    expect(accessRecord.accessor.toLowerCase()).toBe(
      builder.address.toLowerCase(),
    );
  });

  it("x402: a live gateway change never moves the challenge domain off the signer's domain", async () => {
    const {
      runtime,
      owner,
      builder,
      serverAccount,
      ORIGIN,
      GRANT_ID,
      chainId,
      contracts,
    } = await setupX402Fixture();

    // A config save that moves the gateway block: the UI PUTs a full config,
    // so an edit elsewhere (or an omitted gateway block, which the schema fills
    // with defaults) can silently redirect the EIP-712 domain. The gateway
    // client and the signer cannot be rebuilt inside a running runtime.
    const movedContracts = {
      ...contracts,
      dataRegistry: "0x00000000000000000000000000000000000000a1",
      dataPortabilityEscrow: "0x00000000000000000000000000000000000000a5",
    };
    const configBody = JSON.stringify({
      server: { origin: ORIGIN },
      gateway: {
        url: "https://moved-gateway.test",
        chainId: 1337,
        contracts: movedContracts,
      },
      payment: { enabled: true },
    });
    const ownerAuthHeader = await buildWeb3SignedHeader({
      wallet: owner,
      aud: ORIGIN,
      method: "PUT",
      uri: "/ui/api/config",
      body: new TextEncoder().encode(configBody),
    });
    const update = await runtime.fetch(
      new Request(`${ORIGIN}/ui/api/config`, {
        method: "PUT",
        headers: {
          Authorization: ownerAuthHeader,
          "Content-Type": "application/json",
        },
        body: configBody,
      }),
    );
    expect(update.status).toBe(200);

    const paidAuthHeader = await buildWeb3SignedHeader({
      wallet: builder,
      aud: ORIGIN,
      method: "GET",
      uri: "/v1/data/instagram.profile",
      grantId: GRANT_ID,
    });
    const res = await runtime.fetch(
      new Request("https://ignored.example/v1/data/instagram.profile", {
        headers: { Authorization: paidAuthHeader },
      }),
    );

    expect(res.status).toBe(402);
    const body = await res.json();
    const challenge = body.accepts[0];
    // The challenge still names the domain the runtime's signer and gateway
    // client are bound to — not the freshly persisted one.
    expect(challenge.domain.chainId).toBe(chainId);
    expect(challenge.domain.verifyingContract.toLowerCase()).toBe(
      contracts.dataPortabilityEscrow,
    );
    // ...and the accessRecord signature recovers under that same chain, so the
    // gateway can actually verify what it is handed.
    const accessRecord = challenge.accessRecord;
    await expect(
      recoverTypedDataAddress({
        domain: {
          name: "Vana Data Portability",
          version: "1",
          chainId: challenge.domain.chainId,
          verifyingContract: contracts.dataRegistry as `0x${string}`,
        },
        types: RECORD_DATA_ACCESS_TYPES,
        primaryType: "RecordDataAccess",
        message: {
          ownerAddress: owner.address,
          scope: "instagram.profile",
          version: BigInt(accessRecord.version),
          accessor: accessRecord.accessor,
          recordId: accessRecord.recordId,
        },
        signature: accessRecord.signature,
      }),
    ).resolves.toBe(serverAccount.address);

    // The write itself still persisted: the new gateway is reported back and
    // takes effect on the next restart, when both dependencies are rebuilt.
    const currentConfig = await runtime.fetch(
      new Request(`${ORIGIN}/ui/api/config`, {
        headers: {
          Authorization: await buildWeb3SignedHeader({
            wallet: owner,
            aud: ORIGIN,
            method: "GET",
            uri: "/ui/api/config",
          }),
        },
      }),
    );
    expect(currentConfig.status).toBe(200);
    await expect(currentConfig.json()).resolves.toMatchObject({
      gateway: { url: "https://moved-gateway.test", chainId: 1337 },
    });
  });

  it("x402: throws when payment is enabled but the gateway config is incomplete", () => {
    expect(() =>
      createTestRuntime({
        active: true,
        config: {
          // url only — missing chainId + contracts. Must NOT enter x402 with a
          // partial config (which would yield malformed challenges).
          gateway: { url: "https://gateway.test" },
          payment: { enabled: true },
        },
      }),
    ).toThrow(/gateway config is incomplete/);
  });

  it("x402: a partial gateway config is fine when payment is disabled", () => {
    expect(() =>
      createTestRuntime({
        active: true,
        config: { gateway: { url: "https://gateway.test" } },
      }),
    ).not.toThrow();
  });
});

describe("portable additions capability", () => {
  it("reports unavailable coverage when the owner inventory signer is absent", async () => {
    const runtime = createTestRuntime({
      active: true,
      auth: createBearerTokenPsLiteAuth({ ownerToken: "owner-token" }),
    });
    const response = await runtime.fetch(
      new Request("https://ps.local/v1/data/additions", {
        headers: { Authorization: "Bearer owner-token" },
      }),
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      coverage: "unavailable",
      total: 0,
    });
  });
});
