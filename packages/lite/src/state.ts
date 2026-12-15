import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { ServerConfig } from "@opendatalabs/personal-server-ts-core/schemas";
import {
  ServerConfigSchema,
  withCurrentInferenceModel,
} from "@opendatalabs/personal-server-ts-core/schemas";
import type { Keyring } from "@opendatalabs/vana-sdk/browser";
import { createOwnerKeyring } from "@opendatalabs/personal-server-ts-core/keys";
import { nonBlobKey } from "./owner-keyring.js";
import type {
  ServerAccount,
  SignTypedDataParams,
} from "@opendatalabs/personal-server-ts-core/keys";
import type {
  AccessLogEntry,
  AccessLogWriter,
} from "@opendatalabs/personal-server-ts-core/logging/access-log";
import type { AccessLogReader } from "@opendatalabs/personal-server-ts-core/logging/access-reader";
import type { PsLiteTokenStore } from "./runtime.js";

export type PsLiteStateKey =
  | "config-v1"
  | "server-identity-v1"
  | "relay-v1"
  | "sync-cursor-v1"
  | "pending-blob-deletions-v1"
  | "upload-attempts-v1"
  | `upload-attempts-v1.corrupt-${string}`
  | `additions-publication-v1:${string}`
  | `additions-deletion-v1:${string}`
  | "derivative-questions-v1"
  | "replication-door-v1"
  | `seed-v1:${string}`
  /** Grant version floor per (owner, grantee); see core grants/owner-signed-grant. */
  | `grant-version-floor-v2:${string}`;

/** Implementations must settle on abort and prevent late mutations. */
export interface PsLiteBoundedStateStore {
  get<T>(key: PsLiteStateKey, signal?: AbortSignal): Promise<T | null>;
  set<T>(key: PsLiteStateKey, value: T, signal?: AbortSignal): Promise<void>;
  delete(key: PsLiteStateKey, signal?: AbortSignal): Promise<void>;
}

export interface PsLiteStateStore {
  /**
   * Stable name of the backing store (IndexedDB: database and object store).
   * The same store has the same name whatever wrapper object holds it, and
   * different stores differ. Upload crash protection is keyed by it; without
   * one, it stays in memory.
   */
  readonly namespace?: string;
  bounded?: PsLiteBoundedStateStore;
  get<T>(key: PsLiteStateKey): Promise<T | null>;
  /** A rejection after storing must be an UploadAttemptWriteUncertainError. */
  set<T>(key: PsLiteStateKey, value: T): Promise<void>;
  delete(key: PsLiteStateKey): Promise<void>;
}

export interface IndexedDbPsLiteStateStoreOptions {
  dbName?: string;
  storeName?: string;
}

export interface IndexedDbPsLiteTokenStoreOptions {
  dbName?: string;
  storeName?: string;
}

export interface IndexedDbPsLiteAccessLogStoreOptions {
  dbName?: string;
  storeName?: string;
}

export interface PsLiteEncryptedPrivateKey {
  algorithm: "AES-GCM";
  iv: string;
  ciphertext: string;
}

export interface PsLiteEncryptedServerIdentity {
  version: 1;
  address: `0x${string}`;
  publicKey: `0x${string}`;
  encryptedPrivateKey: PsLiteEncryptedPrivateKey;
  createdAt: string;
  updatedAt: string;
}

export interface PsLiteUnlockedServerIdentity {
  persisted: PsLiteEncryptedServerIdentity;
  account: ServerAccount;
}

export interface PsLiteRelayState {
  sessionId?: string;
  controlUrl?: string;
  publicSuffix?: string;
  publicUrl?: string;
  updatedAt: string;
}

const DEFAULT_STATE_DB_NAME = "personal-server-lite";
const DEFAULT_STATE_STORE = "state";
const DEFAULT_TOKEN_STORE = "tokens";
const DEFAULT_ACCESS_LOG_STORE = "accessLogs";
const STATE_DB_VERSION = 2;
const CONFIG_KEY = "config-v1";
const SERVER_IDENTITY_KEY = "server-identity-v1";
const RELAY_KEY = "relay-v1";
const ACCESS_LOG_TIMESTAMP_INDEX = "timestamp";

interface PsLiteTokenRecord {
  token: string;
  expiresAt: string | null;
}

type PsLiteAccessLogRecord = AccessLogEntry;

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function importAesKey(keyring: Keyring): Promise<CryptoKey> {
  // Spec 7: the legacy signature of a migrated owner, else the DRK; same label.
  const identityKey = nonBlobKey(keyring, "ps-lite.server-identity");
  // deriveScopeKey returns a bare Uint8Array (ArrayBufferLike-backed under
  // vana-sdk 3.14.0's types), which no longer satisfies importKey's
  // BufferSource. Copy into a fresh ArrayBuffer-backed view.
  return crypto.subtle.importKey(
    "raw",
    toArrayBuffer(identityKey),
    "AES-GCM",
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptPrivateKey(
  privateKey: `0x${string}`,
  keyring: Keyring,
): Promise<PsLiteEncryptedPrivateKey> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await importAesKey(keyring);
  const plaintext = new TextEncoder().encode(privateKey);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext),
  );
  return {
    algorithm: "AES-GCM",
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ciphertext),
  };
}

async function decryptPrivateKey(
  encrypted: PsLiteEncryptedPrivateKey,
  keyring: Keyring,
): Promise<`0x${string}`> {
  const key = await importAesKey(keyring);
  const iv = base64ToBytes(encrypted.iv);
  const ciphertext = base64ToBytes(encrypted.ciphertext);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(ciphertext),
  );
  return new TextDecoder().decode(plaintext) as `0x${string}`;
}

function accountFromPrivateKey(privateKey: `0x${string}`): ServerAccount {
  const account = privateKeyToAccount(privateKey);
  return {
    address: account.address,
    publicKey: account.publicKey,
    async signTypedData(params: SignTypedDataParams): Promise<`0x${string}`> {
      return account.signTypedData({
        domain: params.domain as Parameters<
          typeof account.signTypedData
        >[0]["domain"],
        types: params.types as Parameters<
          typeof account.signTypedData
        >[0]["types"],
        primaryType: params.primaryType,
        message: params.message,
      });
    },
    async signMessage(message: string): Promise<`0x${string}`> {
      return account.signMessage({ message });
    },
  };
}

function createPsLiteStateSchema(
  db: IDBDatabase,
  transaction: IDBTransaction | null,
  stores: {
    stateStoreName: string;
    tokenStoreName: string;
    accessLogStoreName: string;
  },
): void {
  if (!db.objectStoreNames.contains(stores.stateStoreName)) {
    db.createObjectStore(stores.stateStoreName);
  }
  if (!db.objectStoreNames.contains(stores.tokenStoreName)) {
    db.createObjectStore(stores.tokenStoreName, { keyPath: "token" });
  }
  if (!db.objectStoreNames.contains(stores.accessLogStoreName)) {
    const accessLogs = db.createObjectStore(stores.accessLogStoreName, {
      keyPath: "logId",
    });
    accessLogs.createIndex(ACCESS_LOG_TIMESTAMP_INDEX, "timestamp");
  } else {
    const accessLogs = transaction?.objectStore(stores.accessLogStoreName);
    if (
      accessLogs &&
      !accessLogs.indexNames.contains(ACCESS_LOG_TIMESTAMP_INDEX)
    ) {
      accessLogs.createIndex(ACCESS_LOG_TIMESTAMP_INDEX, "timestamp");
    }
  }
}

function openStateDb(options: {
  dbName: string;
  stateStoreName?: string;
  tokenStoreName?: string;
  accessLogStoreName?: string;
  signal?: AbortSignal;
}): Promise<IDBDatabase> {
  if (typeof indexedDB === "undefined") {
    throw new Error("IndexedDB is not available in this runtime");
  }

  return new Promise((resolve, reject) => {
    options.signal?.throwIfAborted();
    let abandoned = false;
    const request = indexedDB.open(options.dbName, STATE_DB_VERSION);
    const cleanup = () => options.signal?.removeEventListener("abort", abort);
    const fail = (error: unknown) => {
      abandoned = true;
      cleanup();
      reject(error);
    };
    const abort = () =>
      fail(options.signal?.reason ?? new Error("IndexedDB open aborted"));
    options.signal?.addEventListener("abort", abort, { once: true });
    request.onblocked = () =>
      fail(new Error("IndexedDB upgrade is blocked by another connection"));
    request.onupgradeneeded = () => {
      if (abandoned || options.signal?.aborted) {
        request.transaction?.abort();
        return;
      }
      createPsLiteStateSchema(request.result, request.transaction, {
        stateStoreName: options.stateStoreName ?? DEFAULT_STATE_STORE,
        tokenStoreName: options.tokenStoreName ?? DEFAULT_TOKEN_STORE,
        accessLogStoreName:
          options.accessLogStoreName ?? DEFAULT_ACCESS_LOG_STORE,
      });
    };
    request.onsuccess = () => {
      cleanup();
      if (abandoned || options.signal?.aborted) {
        request.result.close();
        return;
      }
      request.result.onversionchange = () => request.result.close();
      resolve(request.result);
    };
    request.onerror = () => fail(request.error);
  });
}

async function runStateTransaction<T>(
  options: Required<IndexedDbPsLiteStateStoreOptions>,
  mode: IDBTransactionMode,
  callback: (store: IDBObjectStore) => IDBRequest<T>,
  signal?: AbortSignal,
): Promise<T> {
  const db = await openStateDb({
    dbName: options.dbName,
    stateStoreName: options.storeName,
    signal,
  });
  return new Promise<T>((resolve, reject) => {
    if (signal?.aborted) {
      db.close();
      reject(signal.reason);
      return;
    }
    let result: T;
    let request: IDBRequest<T>;
    const transaction = db.transaction(options.storeName, mode);
    const cleanup = () => {
      signal?.removeEventListener("abort", abort);
      db.close();
    };
    const abort = () => {
      try {
        transaction.abort();
      } catch {
        /* Already settled; oncomplete reports the receipt. */
      }
    };
    signal?.addEventListener("abort", abort, { once: true });
    transaction.oncomplete = () => {
      cleanup();
      if (signal?.aborted) reject(signal.reason);
      else resolve(result);
    };
    transaction.onabort = () => {
      cleanup();
      reject(
        signal?.aborted
          ? signal.reason
          : (transaction.error ?? new Error("IndexedDB transaction aborted")),
      );
    };
    transaction.onerror = () => {
      /* Default IndexedDB error handling aborts the transaction. */
    };
    try {
      request = callback(transaction.objectStore(options.storeName));
      request.onsuccess = () => {
        result = request.result;
      };
    } catch (error) {
      transaction.abort();
      cleanup();
      reject(error);
    }
  });
}

function runStoreTransaction<T>(
  options: {
    dbName: string;
    storeName: string;
    schemaStore: "token" | "accessLog";
  },
  mode: IDBTransactionMode,
  callback: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  return openStateDb({
    dbName: options.dbName,
    tokenStoreName:
      options.schemaStore === "token" ? options.storeName : undefined,
    accessLogStoreName:
      options.schemaStore === "accessLog" ? options.storeName : undefined,
  }).then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const transaction = db.transaction(options.storeName, mode);
        const store = transaction.objectStore(options.storeName);
        const request = callback(store);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
        transaction.oncomplete = () => db.close();
        transaction.onerror = () => {
          db.close();
          reject(transaction.error);
        };
      }),
  );
}

function normalizeTokenExpiresAt(
  value: string | Date | null | undefined,
): string | null {
  if (value == null) return null;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error("Invalid token expiry");
  }
  return date.toISOString();
}

function tokenIsExpired(expiresAt: string | null | undefined): boolean {
  return expiresAt ? new Date(expiresAt).getTime() <= Date.now() : false;
}

async function purgeExpiredTokens(options: {
  dbName: string;
  storeName: string;
  schemaStore: "token";
}): Promise<void> {
  const tokens = await runStoreTransaction<PsLiteTokenRecord[]>(
    options,
    "readonly",
    (store) => store.getAll(),
  );
  const expired = tokens.filter((entry) => tokenIsExpired(entry.expiresAt));
  if (expired.length === 0) return;

  await Promise.all(
    expired.map((entry) =>
      runStoreTransaction<undefined>(options, "readwrite", (store) =>
        store.delete(entry.token),
      ),
    ),
  );
}

export function createIndexedDbPsLiteStateStore(
  options: IndexedDbPsLiteStateStoreOptions = {},
): PsLiteStateStore {
  const resolved = {
    dbName: options.dbName ?? DEFAULT_STATE_DB_NAME,
    storeName: options.storeName ?? DEFAULT_STATE_STORE,
  };
  const bounded: PsLiteBoundedStateStore = {
    async get<T>(key: PsLiteStateKey, signal?: AbortSignal) {
      const value = await runStateTransaction<T | undefined>(
        resolved,
        "readonly",
        (store) => store.get(key),
        signal,
      );
      return value ?? null;
    },
    async set<T>(key: PsLiteStateKey, value: T, signal?: AbortSignal) {
      await runStateTransaction<IDBValidKey>(
        resolved,
        "readwrite",
        (store) => store.put(value, key),
        signal,
      );
    },
    async delete(key: PsLiteStateKey, signal?: AbortSignal) {
      await runStateTransaction<undefined>(
        resolved,
        "readwrite",
        (store) => store.delete(key),
        signal,
      );
    },
  };
  return {
    ...bounded,
    bounded,
    // Injective: "a/b" + "c" and "a" + "b/c" must not name one store.
    namespace: `indexeddb:${JSON.stringify([resolved.dbName, resolved.storeName])}`,
  };
}

export function createIndexedDbPsLiteTokenStore(
  options: IndexedDbPsLiteTokenStoreOptions = {},
): PsLiteTokenStore {
  const resolved = {
    dbName: options.dbName ?? DEFAULT_STATE_DB_NAME,
    storeName: options.storeName ?? DEFAULT_TOKEN_STORE,
    schemaStore: "token" as const,
  };

  return {
    capabilities: { tokens: "indexeddb" },
    async getTokens() {
      await purgeExpiredTokens(resolved);
      const tokens = await runStoreTransaction<PsLiteTokenRecord[]>(
        resolved,
        "readonly",
        (store) => store.getAll(),
      );
      return tokens.map((entry) => entry.token);
    },
    async isValid(token) {
      const entry = await runStoreTransaction<PsLiteTokenRecord | undefined>(
        resolved,
        "readonly",
        (store) => store.get(token),
      );
      if (!entry) return false;
      if (tokenIsExpired(entry.expiresAt)) {
        await runStoreTransaction<undefined>(resolved, "readwrite", (store) =>
          store.delete(token),
        );
        return false;
      }
      return true;
    },
    async addToken(token, options) {
      await runStoreTransaction<IDBValidKey>(resolved, "readwrite", (store) =>
        store.put({
          token,
          expiresAt: normalizeTokenExpiresAt(options?.expiresAt),
        } satisfies PsLiteTokenRecord),
      );
    },
    async removeToken(token) {
      await runStoreTransaction<undefined>(resolved, "readwrite", (store) =>
        store.delete(token),
      );
    },
  } as PsLiteTokenStore & { capabilities: { tokens: "indexeddb" } };
}

export function createIndexedDbPsLiteAccessLogStore(
  options: IndexedDbPsLiteAccessLogStoreOptions = {},
): AccessLogReader & AccessLogWriter {
  const resolved = {
    dbName: options.dbName ?? DEFAULT_STATE_DB_NAME,
    storeName: options.storeName ?? DEFAULT_ACCESS_LOG_STORE,
    schemaStore: "accessLog" as const,
  };

  return {
    capabilities: { accessLogs: "indexeddb" },
    async write(entry) {
      await runStoreTransaction<IDBValidKey>(resolved, "readwrite", (store) =>
        store.put({ ...entry } satisfies PsLiteAccessLogRecord),
      );
    },
    async read(options) {
      const limit = options?.limit ?? 50;
      const offset = options?.offset ?? 0;
      const logs = await runStoreTransaction<PsLiteAccessLogRecord[]>(
        resolved,
        "readonly",
        (store) => store.getAll(),
      );
      logs.sort(
        (a, b) =>
          new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime(),
      );
      return {
        logs: logs.slice(offset, offset + limit),
        total: logs.length,
        limit,
        offset,
      };
    },
  } as AccessLogReader &
    AccessLogWriter & { capabilities: { accessLogs: "indexeddb" } };
}

function indexedDbAvailable(): boolean {
  return typeof indexedDB !== "undefined";
}

/**
 * Browser default access-log store for `createPsLiteRuntime`. Lives in this
 * adapter module (not the runtime) so runtime code stays free of direct
 * IndexedDB access; a non-browser host injects its own store instead.
 */
export function createDefaultPsLiteAccessLogStore(): AccessLogReader &
  AccessLogWriter {
  if (!indexedDbAvailable()) {
    throw new Error(
      "IndexedDB is required for default PS Lite access log persistence.",
    );
  }
  return createIndexedDbPsLiteAccessLogStore();
}

/** Browser default token store for `createPsLiteRuntime`. */
export function createDefaultPsLiteTokenStore(): PsLiteTokenStore {
  if (!indexedDbAvailable()) {
    throw new Error("IndexedDB is required for default PS Lite token storage.");
  }
  return createIndexedDbPsLiteTokenStore();
}

/** Browser default `saveConfig` for `createPsLiteRuntime`. */
export function createDefaultPsLiteSaveConfig(): (
  config: unknown,
) => Promise<void> {
  if (!indexedDbAvailable()) {
    throw new Error(
      "IndexedDB is required for default PS Lite config persistence.",
    );
  }
  const stateStore = createIndexedDbPsLiteStateStore();
  return async (nextConfig: unknown) => {
    await savePsLiteConfig(stateStore, nextConfig);
  };
}

export async function loadOrCreatePsLiteConfig(
  store: PsLiteStateStore,
  defaults?: Partial<ServerConfig>,
): Promise<ServerConfig> {
  const existing = await store.get<unknown>(CONFIG_KEY);
  if (!existing) {
    const config = ServerConfigSchema.parse(defaults ?? {});
    await store.set(CONFIG_KEY, config);
    return config;
  }
  // A persisted config exists. The branch above stored the parsed config,
  // defaults and all, so the model this browser first booted is pinned in
  // IndexedDB from then on. Move a superseded default forward before anything
  // else reads the config.
  const parsed = ServerConfigSchema.parse(existing);
  const stored = withCurrentInferenceModel(parsed);
  if (stored !== parsed) await store.set(CONFIG_KEY, stored);
  // The gateway block (url, chainId, contracts), payment toggle, and storage
  // backend choice are environment/account-authoritative config, not sticky
  // instance state — when the caller's defaults move them, the stored snapshot
  // must follow. Instance state (server.origin, sync cursor, etc.) stays
  // persisted.
  if (!(defaults?.gateway || defaults?.payment || defaults?.storage))
    return stored;
  const reconciled = ServerConfigSchema.parse({
    ...stored,
    ...(defaults.gateway
      ? {
          gateway: {
            ...stored.gateway,
            ...defaults.gateway,
            contracts: {
              ...stored.gateway.contracts,
              ...defaults.gateway.contracts,
            },
          },
        }
      : {}),
    ...(defaults.payment
      ? { payment: { ...stored.payment, ...defaults.payment } }
      : {}),
    ...(defaults.storage
      ? {
          storage: {
            ...stored.storage,
            ...defaults.storage,
            config: {
              ...stored.storage.config,
              ...defaults.storage.config,
            },
          },
        }
      : {}),
  });
  if (
    JSON.stringify(reconciled.gateway) !== JSON.stringify(stored.gateway) ||
    JSON.stringify(reconciled.payment) !== JSON.stringify(stored.payment) ||
    JSON.stringify(reconciled.storage) !== JSON.stringify(stored.storage)
  ) {
    await store.set(CONFIG_KEY, reconciled);
  }
  return reconciled;
}

export async function savePsLiteConfig(
  store: PsLiteStateStore,
  value: unknown,
): Promise<ServerConfig> {
  const config = ServerConfigSchema.parse(value);
  await store.set(CONFIG_KEY, config);
  return config;
}

export async function loadPsLiteRelayState(
  store: PsLiteStateStore,
): Promise<PsLiteRelayState | null> {
  const state = await store.get<PsLiteRelayState>(RELAY_KEY);
  if (!state?.sessionId || !state.updatedAt) return null;
  return state;
}

export async function savePsLiteRelayState(
  store: PsLiteStateStore,
  value: Omit<PsLiteRelayState, "updatedAt"> & { updatedAt?: string },
): Promise<PsLiteRelayState> {
  const state: PsLiteRelayState = {
    ...value,
    updatedAt: value.updatedAt ?? new Date().toISOString(),
  };
  await store.set(RELAY_KEY, state);
  return state;
}

export async function loadOrCreatePsLiteServerIdentity(params: {
  store: PsLiteStateStore;
  /** Legacy input; turned into a keyring with `createOwnerKeyring`. */
  ownerSignature?: `0x${string}`;
  /** The owner's keyring; takes precedence over `ownerSignature`. */
  keyring?: Keyring;
  now?: () => Date;
}): Promise<PsLiteUnlockedServerIdentity> {
  const keyring =
    params.keyring ??
    createOwnerKeyring({ legacySignature: params.ownerSignature });
  const now = (params.now ?? (() => new Date()))().toISOString();
  const existing =
    await params.store.get<PsLiteEncryptedServerIdentity>(SERVER_IDENTITY_KEY);

  if (existing) {
    const privateKey = await decryptPrivateKey(
      existing.encryptedPrivateKey,
      keyring,
    );
    const account = accountFromPrivateKey(privateKey);
    if (account.address.toLowerCase() !== existing.address.toLowerCase()) {
      throw new Error("Encrypted PS Lite server identity is corrupt");
    }
    return { persisted: existing, account };
  }

  const privateKey = generatePrivateKey();
  const account = accountFromPrivateKey(privateKey);
  const persisted: PsLiteEncryptedServerIdentity = {
    version: 1,
    address: account.address,
    publicKey: account.publicKey,
    encryptedPrivateKey: await encryptPrivateKey(privateKey, keyring),
    createdAt: now,
    updatedAt: now,
  };
  await params.store.set(SERVER_IDENTITY_KEY, persisted);
  return { persisted, account };
}
