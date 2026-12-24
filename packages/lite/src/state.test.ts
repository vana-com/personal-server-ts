import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import type { Hex } from "viem";
import {
  createIndexedDbPsLiteAccessLogStore,
  createIndexedDbPsLiteTokenStore,
  loadPsLiteRelayState,
  loadOrCreatePsLiteConfig,
  loadOrCreatePsLiteServerIdentity,
  savePsLiteRelayState,
  savePsLiteConfig,
} from "./state.js";
import { createMemoryPsLiteStateStore } from "./test-support/memory.js";
import {
  DEFAULTS,
  SUPERSEDED_INFERENCE_MODELS,
} from "@opendatalabs/personal-server-ts-core/schemas";
import {
  createKeyring,
  deriveMasterKey,
  deriveScopeKey,
} from "@opendatalabs/vana-sdk/browser";

/** High-s signature (v = 0x1c). Its legacy key is the raw bytes. */
const HIGH_S_SIGNATURE =
  "0x1f5c9b3bafc291e8ea7aa4e0c5700a109e68aa2431fdbea08b49f9bf91b5c7dbd555e6d21a3207991a060a0c6afd5992e4183bad14f5218f2fd6dc20cf515f6c1c" as const;

const OWNER_SIGNATURE =
  "0xedbb7743cce459345238442dcfb291f234a321d253485eaa58251aa0f28ea8f1410ab988bae2657b689cd24417b41e315efc22ba333024f4a6269c424ded8d361b" as const;

type FakeStoreRecord = {
  keyPath?: string;
  records: Map<IDBValidKey, unknown>;
  indexes: Set<string>;
};

type FakeDbRecord = {
  version: number;
  stores: Map<string, FakeStoreRecord>;
};

class FakeDomStringList {
  constructor(private readonly values: () => Iterable<string>) {}

  contains(value: string): boolean {
    return Array.from(this.values()).includes(value);
  }
}

class FakeIdbRequest<T = unknown> {
  result!: T;
  error: Error | null = null;
  onsuccess: (() => void) | null = null;
  onerror: (() => void) | null = null;
}

class FakeIdbOpenRequest extends FakeIdbRequest<FakeIdbDatabase> {
  transaction: FakeIdbTransaction | null = null;
  onupgradeneeded: (() => void) | null = null;
}

class FakeIdbTransaction {
  oncomplete: (() => void) | null = null;
  onerror: (() => void) | null = null;

  constructor(
    private readonly db: FakeDbRecord,
    private readonly storeNames: string[],
  ) {}

  objectStore(name: string): FakeIdbObjectStore {
    if (!this.storeNames.includes(name)) {
      throw new Error(`Object store ${name} is not in this transaction`);
    }
    const store = this.db.stores.get(name);
    if (!store) throw new Error(`Missing object store ${name}`);
    return new FakeIdbObjectStore(store, this);
  }

  complete(): void {
    this.oncomplete?.();
  }
}

class FakeIdbObjectStore {
  readonly indexNames: FakeDomStringList;

  constructor(
    private readonly store: FakeStoreRecord,
    private readonly transaction?: FakeIdbTransaction,
  ) {
    this.indexNames = new FakeDomStringList(() => this.store.indexes.values());
  }

  createIndex(name: string): void {
    this.store.indexes.add(name);
  }

  get(key: IDBValidKey): FakeIdbRequest<unknown> {
    return this.request(() => this.store.records.get(key));
  }

  getAll(): FakeIdbRequest<unknown[]> {
    return this.request(() => Array.from(this.store.records.values()));
  }

  put(value: unknown, key?: IDBValidKey): FakeIdbRequest<IDBValidKey> {
    return this.request(() => {
      const recordKey =
        key ?? (value as Record<string, IDBValidKey>)[this.store.keyPath ?? ""];
      this.store.records.set(recordKey, JSON.parse(JSON.stringify(value)));
      return recordKey;
    });
  }

  delete(key: IDBValidKey): FakeIdbRequest<undefined> {
    return this.request(() => {
      this.store.records.delete(key);
      return undefined;
    });
  }

  private request<T>(run: () => T): FakeIdbRequest<T> {
    const request = new FakeIdbRequest<T>();
    queueMicrotask(() => {
      request.result = run();
      request.onsuccess?.();
      queueMicrotask(() => this.transaction?.complete());
    });
    return request;
  }
}

class FakeIdbDatabase {
  readonly objectStoreNames: FakeDomStringList;

  constructor(private readonly record: FakeDbRecord) {
    this.objectStoreNames = new FakeDomStringList(() =>
      this.record.stores.keys(),
    );
  }

  createObjectStore(
    name: string,
    options?: { keyPath?: string },
  ): FakeIdbObjectStore {
    const store = {
      keyPath: options?.keyPath,
      records: new Map<IDBValidKey, unknown>(),
      indexes: new Set<string>(),
    };
    this.record.stores.set(name, store);
    return new FakeIdbObjectStore(store);
  }

  transaction(name: string, _mode: IDBTransactionMode): FakeIdbTransaction {
    return new FakeIdbTransaction(this.record, [name]);
  }

  close(): void {}
}

function installFakeIndexedDb(): void {
  const dbs = new Map<string, FakeDbRecord>();

  vi.stubGlobal("indexedDB", {
    open(name: string, version?: number): FakeIdbOpenRequest {
      const request = new FakeIdbOpenRequest();
      queueMicrotask(() => {
        let record = dbs.get(name);
        const needsUpgrade = !record || (version ?? 1) > record.version;
        if (!record) {
          record = { version: version ?? 1, stores: new Map() };
          dbs.set(name, record);
        }
        const database = new FakeIdbDatabase(record);
        request.result = database;
        if (needsUpgrade) {
          record.version = version ?? record.version;
          request.transaction = new FakeIdbTransaction(record, []);
          request.transaction.objectStore = (storeName: string) => {
            const store = record.stores.get(storeName);
            if (!store) throw new Error(`Missing object store ${storeName}`);
            return new FakeIdbObjectStore(store);
          };
          request.onupgradeneeded?.();
        }
        request.onsuccess?.();
      });
      return request;
    },
  });
}

describe("PS Lite browser state", () => {
  beforeEach(() => {
    installFakeIndexedDb();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("loads default config and persists edits", async () => {
    const store = createMemoryPsLiteStateStore();

    const config = await loadOrCreatePsLiteConfig(store);
    expect(config.server.port).toBe(8080);

    const saved = await savePsLiteConfig(store, {
      ...config,
      server: { ...config.server, origin: "https://lite.example" },
    });

    expect(saved.server.origin).toBe("https://lite.example");
    await expect(loadOrCreatePsLiteConfig(store)).resolves.toMatchObject({
      server: { origin: "https://lite.example" },
    });
  });

  it("reconciles stored gateway config when defaults move and re-persists it", async () => {
    const store = createMemoryPsLiteStateStore();

    // Boot once with the old deployment config, mutating instance state.
    await loadOrCreatePsLiteConfig(store, {
      gateway: {
        url: "https://gateway.old.example",
        chainId: 14800,
        contracts: { dataPortabilityServer: "0xOLD" },
      },
    });
    const withInstanceState = await loadOrCreatePsLiteConfig(store);
    await savePsLiteConfig(store, {
      ...withInstanceState,
      server: { ...withInstanceState.server, origin: "https://lite.example" },
    });

    // Boot again with new defaults (contract redeploy).
    const reconciled = await loadOrCreatePsLiteConfig(store, {
      gateway: {
        url: "https://gateway.new.example",
        chainId: 14800,
        contracts: { dataPortabilityServer: "0xNEW" },
      },
    });

    expect(reconciled.gateway.url).toBe("https://gateway.new.example");
    expect(reconciled.gateway.contracts.dataPortabilityServer).toBe("0xNEW");
    // Instance state survives the reconcile.
    expect(reconciled.server.origin).toBe("https://lite.example");
    // Non-overridden contracts keep their stored values.
    expect(reconciled.gateway.contracts.dataRegistry).toBe(
      withInstanceState.gateway.contracts.dataRegistry,
    );

    // The reconciled gateway is persisted, not recomputed each boot.
    await expect(loadOrCreatePsLiteConfig(store)).resolves.toMatchObject({
      gateway: { contracts: { dataPortabilityServer: "0xNEW" } },
    });
  });

  it("reconciles the stored payment toggle when defaults flip it", async () => {
    const store = createMemoryPsLiteStateStore();
    const gateway = {
      url: "https://gateway.example",
      chainId: 14800,
      contracts: { dataPortabilityServer: "0xSERVER" },
    };

    // Boot with payment off.
    await loadOrCreatePsLiteConfig(store, {
      gateway,
      payment: { enabled: false },
    });

    // Flip payment on via defaults (e.g. an env toggle on next boot).
    const on = await loadOrCreatePsLiteConfig(store, {
      gateway,
      payment: { enabled: true },
    });
    expect(on.payment.enabled).toBe(true);
    // Persisted, not recomputed each boot.
    await expect(loadOrCreatePsLiteConfig(store)).resolves.toMatchObject({
      payment: { enabled: true },
    });

    // Flips back off too — payment-only defaults (no gateway) still reconcile.
    const off = await loadOrCreatePsLiteConfig(store, {
      payment: { enabled: false },
    });
    expect(off.payment.enabled).toBe(false);
  });

  it("moves a stored superseded inference model forward and persists it", async () => {
    const store = createMemoryPsLiteStateStore();

    // A browser that first booted on the previous default: the parsed config,
    // model included, is what got stored.
    const first = await loadOrCreatePsLiteConfig(store);
    await savePsLiteConfig(store, {
      ...first,
      inference: { ...first.inference, model: SUPERSEDED_INFERENCE_MODELS[0] },
    });

    const migrated = await loadOrCreatePsLiteConfig(store);
    expect(migrated.inference.model).toBe(DEFAULTS.inference.model);

    // Persisted, not recomputed on each boot: a read with no defaults at all
    // (the early-return path) still sees the moved value.
    await expect(loadOrCreatePsLiteConfig(store)).resolves.toMatchObject({
      inference: { model: DEFAULTS.inference.model },
    });
  });

  it("leaves a chosen inference model alone", async () => {
    const store = createMemoryPsLiteStateStore();
    const first = await loadOrCreatePsLiteConfig(store);
    await savePsLiteConfig(store, {
      ...first,
      inference: { ...first.inference, model: "openai/gpt-4o-mini" },
    });

    await expect(loadOrCreatePsLiteConfig(store)).resolves.toMatchObject({
      inference: { model: "openai/gpt-4o-mini" },
    });
  });

  it("leaves stored config untouched when no gateway defaults are given", async () => {
    const store = createMemoryPsLiteStateStore();
    await loadOrCreatePsLiteConfig(store, {
      gateway: {
        url: "https://gateway.old.example",
        chainId: 14800,
        contracts: { dataPortabilityServer: "0xOLD" },
      },
    });

    const reloaded = await loadOrCreatePsLiteConfig(store);
    expect(reloaded.gateway.contracts.dataPortabilityServer).toBe("0xOLD");
    expect(reloaded.gateway.url).toBe("https://gateway.old.example");
  });

  it("creates an encrypted browser server identity and unlocks it after reload", async () => {
    const store = createMemoryPsLiteStateStore();
    const first = await loadOrCreatePsLiteServerIdentity({
      store,
      ownerSignature: OWNER_SIGNATURE,
      now: () => new Date("2026-05-08T00:00:00.000Z"),
    });

    expect(first.persisted.encryptedPrivateKey.ciphertext).toMatch(
      /^[A-Za-z0-9+/]+=*$/,
    );
    const persisted = await store.get("server-identity-v1");
    expect(persisted).toMatchObject({
      address: first.account.address,
      publicKey: first.account.publicKey,
      createdAt: "2026-05-08T00:00:00.000Z",
    });

    const second = await loadOrCreatePsLiteServerIdentity({
      store,
      ownerSignature: OWNER_SIGNATURE,
    });

    expect(second.account.address).toBe(first.account.address);
    await expect(second.account.signMessage("hello")).resolves.toMatch(/^0x/);
  });

  it("rejects unlock with the wrong owner-derived key", async () => {
    const store = createMemoryPsLiteStateStore();
    await loadOrCreatePsLiteServerIdentity({
      store,
      ownerSignature: OWNER_SIGNATURE,
    });

    await expect(
      loadOrCreatePsLiteServerIdentity({
        store,
        ownerSignature: `0x${"11".repeat(65)}`,
      }),
    ).rejects.toThrow();
  });

  it("encrypts the identity under the raw signature bytes, not the normal form", async () => {
    // High-s signature: its raw bytes and its normal form give different keys.
    // The oracle is the SDK's key derivation, independent of the owner module.
    const signature = HIGH_S_SIGNATURE;
    const store = createMemoryPsLiteStateStore();
    const created = await loadOrCreatePsLiteServerIdentity({
      store,
      ownerSignature: signature,
    });

    const oracleKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(
        deriveScopeKey(deriveMasterKey(signature), "ps-lite.server-identity"),
      ),
      "AES-GCM",
      false,
      ["decrypt"],
    );
    const { iv, ciphertext } = created.persisted.encryptedPrivateKey;
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(iv, "base64") },
      oracleKey,
      Buffer.from(ciphertext, "base64"),
    );
    const privateKey = new TextDecoder().decode(plaintext) as Hex;
    expect(privateKeyToAccount(privateKey).address).toBe(
      created.account.address,
    );

    const reloaded = await loadOrCreatePsLiteServerIdentity({
      store,
      ownerSignature: signature,
    });
    expect(reloaded.account.address).toBe(created.account.address);
  });

  it("keeps a migrated owner's identity readable through the keyring's capsule signature", async () => {
    // Spec 7: the identity wrap keeps deriving from the legacy signature for a
    // migrated owner, so a record written on the signature path still opens.
    const store = createMemoryPsLiteStateStore();
    const created = await loadOrCreatePsLiteServerIdentity({
      store,
      ownerSignature: HIGH_S_SIGNATURE,
    });

    const reloaded = await loadOrCreatePsLiteServerIdentity({
      store,
      keyring: createKeyring({
        drk: new Uint8Array(32).fill(9),
        legacyMasterSig: HIGH_S_SIGNATURE,
      }),
    });

    expect(reloaded.account.address).toBe(created.account.address);
    expect(reloaded.persisted).toEqual(created.persisted);
  });

  it("wraps a new owner's identity under the DRK with the same label", async () => {
    const drk = new Uint8Array(32).fill(9);
    const store = createMemoryPsLiteStateStore();
    const created = await loadOrCreatePsLiteServerIdentity({
      store,
      keyring: createKeyring({ drk }),
    });

    const oracleKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(deriveScopeKey(drk, "ps-lite.server-identity")),
      "AES-GCM",
      false,
      ["decrypt"],
    );
    const { iv, ciphertext } = created.persisted.encryptedPrivateKey;
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(iv, "base64") },
      oracleKey,
      Buffer.from(ciphertext, "base64"),
    );
    expect(
      privateKeyToAccount(new TextDecoder().decode(plaintext) as Hex).address,
    ).toBe(created.account.address);
    await expect(
      loadOrCreatePsLiteServerIdentity({
        store,
        keyring: createKeyring({ drk: new Uint8Array(32).fill(8) }),
      }),
    ).rejects.toThrow();
  });

  it("persists PS Lite relay state", async () => {
    const store = createMemoryPsLiteStateStore();

    await expect(loadPsLiteRelayState(store)).resolves.toBeNull();

    await expect(
      savePsLiteRelayState(store, {
        sessionId: "session-1",
        controlUrl: "wss://relay.example",
        publicSuffix: "relay.example",
        publicUrl: "https://session-1.relay.example",
        updatedAt: "2026-05-08T00:00:00.000Z",
      }),
    ).resolves.toMatchObject({
      sessionId: "session-1",
      publicUrl: "https://session-1.relay.example",
    });

    await expect(loadPsLiteRelayState(store)).resolves.toMatchObject({
      sessionId: "session-1",
      controlUrl: "wss://relay.example",
      publicSuffix: "relay.example",
    });
  });

  it("persists PS Lite tokens in IndexedDB and purges expired entries", async () => {
    const first = createIndexedDbPsLiteTokenStore({ dbName: "tokens-test" });
    await first.addToken("vana_ps_valid", {
      expiresAt: "2999-01-01T00:00:00.000Z",
    });
    await first.addToken("vana_ps_expired", {
      expiresAt: "2000-01-01T00:00:00.000Z",
    });

    const second = createIndexedDbPsLiteTokenStore({ dbName: "tokens-test" });

    await expect(second.isValid("vana_ps_valid")).resolves.toBe(true);
    await expect(second.isValid("vana_ps_expired")).resolves.toBe(false);
    await expect(second.getTokens()).resolves.toEqual(["vana_ps_valid"]);

    await second.removeToken("vana_ps_valid");
    await expect(first.getTokens()).resolves.toEqual([]);
  });

  it("persists PS Lite access logs in a separate IndexedDB store", async () => {
    const dbName = "access-logs-test";
    const tokenStore = createIndexedDbPsLiteTokenStore({ dbName });
    const logs = createIndexedDbPsLiteAccessLogStore({ dbName });

    await tokenStore.addToken("vana_ps_session");
    await logs.write({
      logId: "log-older",
      grantId: "grant-1",
      builder: "0xbuilder",
      action: "read",
      scope: "photos",
      timestamp: "2026-05-08T00:00:00.000Z",
      ipAddress: "127.0.0.1",
      userAgent: "vitest",
    });
    await logs.write({
      logId: "log-newer",
      grantId: "grant-2",
      builder: "0xbuilder",
      action: "read",
      scope: "messages",
      timestamp: "2026-05-08T01:00:00.000Z",
      ipAddress: "127.0.0.1",
      userAgent: "vitest",
    });

    await expect(logs.read({ limit: 1, offset: 0 })).resolves.toMatchObject({
      logs: [{ logId: "log-newer" }],
      total: 2,
      limit: 1,
      offset: 0,
    });
    await expect(logs.read({ limit: 1, offset: 1 })).resolves.toMatchObject({
      logs: [{ logId: "log-older" }],
    });
    await expect(tokenStore.getTokens()).resolves.toEqual(["vana_ps_session"]);
  });
});
