import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm, readFile, readdir } from "node:fs/promises";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { pino } from "pino";
import { initializeDatabase } from "../storage/index-schema.js";
import { createIndexManager } from "../storage/index-manager.js";
import { createSqliteRecordStore } from "../storage/pdpp-records-sqlite-store.js";
import { createLegacyScopeAuthority } from "../storage/legacy-scope-authority.js";
import { createLegacyScopeView } from "@opendatalabs/personal-server-ts-core/storage/legacy-scope-view";
import Database from "better-sqlite3";
import type { IndexManager } from "@opendatalabs/personal-server-ts-core/storage/index";
import type { HierarchyManagerOptions } from "@opendatalabs/personal-server-ts-core/storage/hierarchy";
import {
  buildDataFilePath,
  buildScopeDir,
} from "@opendatalabs/personal-server-ts-core/storage/hierarchy";
import type { GatewayClient, Builder } from "@opendatalabs/vana-sdk/node";
import type { GatewayGrantResponse } from "@opendatalabs/vana-sdk/node";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import {
  fixedLegacyWriteSeal,
  createTestWallet,
  buildWeb3SignedHeader,
  fixedOwnedAccountStorageMode,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import {
  createScopeDeletionTracker,
  type SyncManager,
} from "@opendatalabs/personal-server-ts-core/sync";
import { dataRoutes } from "./data.js";
import type { DataRouteDeps } from "./data.js";
import type { TokenStore } from "../token-store.js";
import {
  encodePaymentHeader,
  nextPaymentNonce,
} from "@opendatalabs/personal-server-ts-core/payment";
import {
  GENERIC_PAYMENT_TYPES,
  RECORD_DATA_ACCESS_TYPES,
  escrowPaymentDomain,
  type DataPortabilityGatewayConfig,
} from "@opendatalabs/vana-sdk/node";
import { privateKeyToAccount } from "viem/accounts";
import { encodeAbiParameters, keccak256 } from "viem";
import type { StreamSyncReadPort } from "@opendatalabs/personal-server-ts-core/api";
import { request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { listenHttpServer } from "../listen.js";

const SERVER_ORIGIN = "http://localhost:8080";
const wallet = createTestWallet(0);
const ownerWallet = createTestWallet(9);

const BUILDER_ID = "0xbuilder1";

function createMockGateway(
  overrides: Partial<GatewayClient> = {},
): GatewayClient {
  return {
    isRegisteredBuilder: vi.fn().mockResolvedValue(true),
    getBuilder: vi.fn().mockResolvedValue({
      id: BUILDER_ID,
      ownerAddress: "0xOwner",
      granteeAddress: wallet.address,
      publicKey: "0x04key",
      appUrl: "https://app.example.com",
      addedAt: "2026-01-21T10:00:00.000Z",
    } satisfies Builder),
    getGrant: vi.fn().mockResolvedValue(null),
    listGrantsByUser: vi.fn().mockResolvedValue([]),
    getSchemaForScope: vi.fn().mockResolvedValue({
      id: "0xschema1",
      ownerAddress: "0xOwner",
      name: "instagram.profile",
      definitionUrl: "https://ipfs.io/ipfs/QmTestSchema",
      scope: "instagram.profile",
      addedAt: "2026-01-21T10:00:00.000Z",
    }),
    getServer: vi.fn().mockResolvedValue(null),
    getFile: vi.fn().mockResolvedValue(null),
    listFilesSince: vi.fn().mockResolvedValue({ files: [], cursor: null }),
    getSchema: vi.fn().mockResolvedValue(null),
    registerServer: vi.fn().mockResolvedValue({ alreadyRegistered: false }),
    registerFile: vi.fn().mockResolvedValue({}),
    createGrant: vi.fn().mockResolvedValue({}),
    revokeGrant: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  };
}

function makeGrant(
  overrides: Partial<GatewayGrantResponse> = {},
): GatewayGrantResponse {
  return {
    id: "grant-123",
    grantorAddress: ownerWallet.address,
    granteeId: BUILDER_ID,
    scopes: ["instagram.*"],
    status: "confirmed",
    addedAt: "2026-01-21T10:00:00.000Z",
    expiresAt: String(Math.floor(Date.now() / 1000) + 3600),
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
    ...overrides,
  };
}

function createMockAccessLogWriter(): AccessLogWriter {
  return {
    write: vi.fn().mockResolvedValue(undefined),
  };
}

function createMockTokenStore(tokens: string[] = []): TokenStore {
  const storedTokens = new Set(tokens);
  return {
    getTokens: vi.fn(async () => Array.from(storedTokens)),
    isValid: vi.fn(async (token: string) => storedTokens.has(token)),
    addToken: vi.fn(async (token: string) => {
      storedTokens.add(token);
    }),
    removeToken: vi.fn(async (token: string) => {
      storedTokens.delete(token);
    }),
  };
}

async function postWithOwnerAuth(
  app: ReturnType<typeof dataRoutes>,
  scope: string,
  body?: unknown,
  options: {
    contentType?: string;
    rawBody?: string;
    wallet?: typeof ownerWallet;
    headers?: Record<string, string>;
  } = {},
) {
  const {
    contentType = "application/json",
    rawBody,
    wallet: signingWallet = ownerWallet,
    headers = {},
  } = options;
  const requestBody =
    rawBody !== undefined
      ? rawBody
      : body !== undefined
        ? JSON.stringify(body)
        : undefined;
  const auth = await buildWeb3SignedHeader({
    wallet: signingWallet,
    aud: SERVER_ORIGIN,
    method: "POST",
    uri: `/${scope}`,
    body:
      requestBody !== undefined
        ? new TextEncoder().encode(requestBody)
        : undefined,
  });
  const init: RequestInit = {
    method: "POST",
    headers: {
      "Content-Type": contentType,
      Authorization: auth,
      ...headers,
    },
  };
  if (requestBody !== undefined) init.body = requestBody;
  return app.request(`/${scope}`, init);
}

const logger = pino({ level: "silent" });

describe("POST /v1/data/:scope", () => {
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let app: ReturnType<typeof dataRoutes>;
  let cleanup: () => void;

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "data-route-test-"));
    hierarchyOptions = { dataDir };

    const db = initializeDatabase(":memory:");
    const indexManager = createIndexManager(db);

    app = dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
    });
    cleanup = () => {
      indexManager.close();
    };
  });

  afterEach(async () => {
    cleanup();
    await rm(dataDir, { recursive: true, force: true });
  });

  function post(
    scope: string,
    body?: unknown,
    contentType = "application/json",
  ) {
    return postWithOwnerAuth(app, scope, body, { contentType });
  }

  it("returns 201 with scope, collectedAt, status for valid request", async () => {
    const res = await post("instagram.profile", { username: "test" });
    expect(res.status).toBe(201);

    const json = await res.json();
    expect(json.scope).toBe("instagram.profile");
    expect(json.collectedAt).toBeDefined();
    expect(json.status).toBe("stored");
  });

  it("returns 401 without owner authorization", async () => {
    const res = await app.request("/instagram.profile", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "test" }),
    });

    expect(res.status).toBe(401);
    const json = await res.json();
    expect(json.error.errorCode).toBe("MISSING_AUTH");
  });

  it("allows owner session tokens to ingest data without enabling policy bypass", async () => {
    const sessionToken = "vana_ps_owner_session_token";
    const localIndexManager = createIndexManager(
      initializeDatabase(":memory:"),
    );
    const localApp = dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager: localIndexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      tokenStore: createMockTokenStore([sessionToken]),
    });

    const res = await localApp.request("/instagram.profile", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${sessionToken}`,
      },
      body: JSON.stringify({ username: "test" }),
    });

    expect(res.status).toBe(201);
    localIndexManager.close();
  });

  it("rejects a PDPP owner token on legacy scope ingest without writing", async () => {
    const localIndexManager = createIndexManager(
      initializeDatabase(":memory:"),
    );
    const localApp = dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager: localIndexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
    });

    const res = await localApp.request("/instagram.profile", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer pdpp_owner_token",
      },
      body: JSON.stringify({ username: "pdpp-owner" }),
    });

    expect(res.status).toBe(401);
    expect(localIndexManager.countByScope("instagram.profile")).toBe(0);
    localIndexManager.close();
  });

  it("response collectedAt is valid ISO 8601", async () => {
    const res = await post("instagram.profile", { username: "test" });
    const json = await res.json();
    const date = new Date(json.collectedAt);
    expect(date.toISOString()).toContain(json.collectedAt.slice(0, 19));
    expect(json.collectedAt).toMatch(/Z$/);
  });

  it("writes file to correct path on disk", async () => {
    const res = await post("instagram.profile", { username: "test" });
    const json = await res.json();

    const filePath = buildDataFilePath(
      dataDir,
      "instagram.profile",
      json.collectedAt,
    );
    const content = await readFile(filePath, "utf-8");
    expect(content).toBeTruthy();
  });

  it("file content is valid DataFileEnvelope with version 1.0", async () => {
    const res = await post("instagram.profile", { username: "test" });
    const json = await res.json();

    const filePath = buildDataFilePath(
      dataDir,
      "instagram.profile",
      json.collectedAt,
    );
    const content = JSON.parse(await readFile(filePath, "utf-8"));
    expect(content.version).toBe("1.0");
    expect(content.scope).toBe("instagram.profile");
    expect(content.collectedAt).toBe(json.collectedAt);
    expect(content.data).toEqual({ username: "test" });
  });

  it("SQLite index has matching row", async () => {
    const db = initializeDatabase(":memory:");
    const indexManager = createIndexManager(db);
    const localApp = dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
    });

    const res = await postWithOwnerAuth(localApp, "instagram.profile", {
      username: "test",
    });
    const json = await res.json();

    const entry = indexManager.findLatestByScope("instagram.profile");
    expect(entry).toBeDefined();
    expect(entry!.scope).toBe("instagram.profile");
    expect(entry!.collectedAt).toBe(json.collectedAt);
    expect(entry!.fileId).toBeNull();
    expect(entry!.sizeBytes).toBeGreaterThan(0);

    indexManager.close();
  });

  it("returns 400 for invalid scope", async () => {
    const res = await post("bad", { data: "test" });
    expect(res.status).toBe(400);

    const json = await res.json();
    expect(json.error).toBe("INVALID_SCOPE");
  });

  it("returns 400 for non-JSON body", async () => {
    const res = await app.request("/instagram.profile", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: await buildWeb3SignedHeader({
          wallet: ownerWallet,
          aud: SERVER_ORIGIN,
          method: "POST",
          uri: "/instagram.profile",
          body: new TextEncoder().encode("not json"),
        }),
      },
      body: "not json",
    });
    expect(res.status).toBe(400);

    const json = await res.json();
    expect(json.error).toBe("INVALID_BODY");
  });

  it("returns 400 for array body", async () => {
    const res = await post("instagram.profile", [1, 2, 3]);
    expect(res.status).toBe(400);

    const json = await res.json();
    expect(json.error).toBe("INVALID_BODY");
  });

  it("ingests schemaless: envelope carries no $schema/schemaId", async () => {
    const res = await post("instagram.profile", { username: "test" });
    expect(res.status).toBe(201);

    const json = await res.json();
    const filePath = buildDataFilePath(
      dataDir,
      "instagram.profile",
      json.collectedAt,
    );
    const content = JSON.parse(await readFile(filePath, "utf-8"));
    expect(content.$schema).toBeUndefined();
    expect(content.schemaId).toBeUndefined();
  });

  it("ingests successfully when no schema is registered for the scope", async () => {
    // DPv2 is scope-addressed: ingest never looks up a schema, so a scope
    // with no registered schema ingests fine and the entry's schemaId is null.
    const db2 = initializeDatabase(":memory:");
    const indexManager2 = createIndexManager(db2);
    const gateway = createMockGateway({
      getSchemaForScope: vi.fn().mockResolvedValue(null),
    });
    const localApp = dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager: indexManager2,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway,
      accessLogWriter: createMockAccessLogWriter(),
    });

    const res = await postWithOwnerAuth(localApp, "instagram.profile", {
      username: "test",
    });
    expect(res.status).toBe(201);

    const json = await res.json();
    expect(json.scope).toBe("instagram.profile");
    expect(json.status).toBe("stored");

    // The on-disk index entry should have schemaId === null since the
    // gateway returned no schema and we proceeded gracefully.
    const entry = indexManager2.findLatestByScope("instagram.profile");
    expect(entry).toBeDefined();
    expect(entry!.schemaId).toBeNull();

    indexManager2.close();
  });

  it("returns status 'syncing' when syncManager is provided", async () => {
    const db2 = initializeDatabase(":memory:");
    const indexManager2 = createIndexManager(db2);
    const mockSyncManager = {
      start: vi.fn(),
      stop: vi.fn(),
      trigger: vi.fn(),
      getStatus: vi.fn(),
      notifyNewData: vi.fn(),
      running: false,
    } satisfies SyncManager;

    const localApp = dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager: indexManager2,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      syncManager: mockSyncManager,
    });

    const res = await postWithOwnerAuth(localApp, "instagram.profile", {
      username: "test",
    });
    expect(res.status).toBe(201);

    const json = await res.json();
    expect(json.status).toBe("syncing");

    indexManager2.close();
  });

  it("returns status 'stored' when syncManager is null", async () => {
    const db2 = initializeDatabase(":memory:");
    const indexManager2 = createIndexManager(db2);

    const localApp = dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager: indexManager2,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      syncManager: null,
    });

    const res = await postWithOwnerAuth(localApp, "instagram.profile", {
      username: "test",
    });
    expect(res.status).toBe(201);

    const json = await res.json();
    expect(json.status).toBe("stored");

    indexManager2.close();
  });

  it("calls notifyNewData on syncManager when provided", async () => {
    const db2 = initializeDatabase(":memory:");
    const indexManager2 = createIndexManager(db2);
    const mockSyncManager = {
      start: vi.fn(),
      stop: vi.fn(),
      trigger: vi.fn(),
      getStatus: vi.fn(),
      notifyNewData: vi.fn(),
      running: false,
    } satisfies SyncManager;

    const localApp = dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager: indexManager2,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      syncManager: mockSyncManager,
    });

    await postWithOwnerAuth(localApp, "instagram.profile", {
      username: "test",
    });

    expect(mockSyncManager.notifyNewData).toHaveBeenCalledOnce();

    indexManager2.close();
  });

  it("creates two separate versions for same scope", async () => {
    const res1 = await post("instagram.profile", { version: 1 });
    expect(res1.status).toBe(201);
    const json1 = await res1.json();

    // Ensure timestamps differ
    await new Promise((resolve) => setTimeout(resolve, 1100));

    const res2 = await post("instagram.profile", { version: 2 });
    expect(res2.status).toBe(201);
    const json2 = await res2.json();

    expect(json1.collectedAt).not.toBe(json2.collectedAt);

    // Both files should exist
    const path1 = buildDataFilePath(
      dataDir,
      "instagram.profile",
      json1.collectedAt,
    );
    const path2 = buildDataFilePath(
      dataDir,
      "instagram.profile",
      json2.collectedAt,
    );
    const content1 = JSON.parse(await readFile(path1, "utf-8"));
    const content2 = JSON.parse(await readFile(path2, "utf-8"));
    expect(content1.data).toEqual({ version: 1 });
    expect(content2.data).toEqual({ version: 2 });
  });
});

describe("GET /v1/data (list scopes)", () => {
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let indexManager: IndexManager;
  let cleanup: () => void;

  function createApp(overrides: Partial<DataRouteDeps> = {}) {
    return dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      ...overrides,
    });
  }

  async function ingestData(
    scope: string,
    data: Record<string, unknown>,
    app: ReturnType<typeof dataRoutes>,
  ) {
    const res = await postWithOwnerAuth(app, scope, data);
    return res.json();
  }

  async function getListWithAuth(
    app: ReturnType<typeof dataRoutes>,
    query = "",
  ) {
    const uri = "/";
    const header = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri,
    });
    const url = query ? `/${query}` : "/";
    return app.request(url, {
      headers: { Authorization: header },
    });
  }

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "data-route-list-test-"));
    hierarchyOptions = { dataDir };

    const db = initializeDatabase(":memory:");
    indexManager = createIndexManager(db);

    cleanup = () => {
      indexManager.close();
    };
  });

  afterEach(async () => {
    cleanup();
    await rm(dataDir, { recursive: true, force: true });
  });

  it("returns 200 with scopes array for valid auth", async () => {
    const app = createApp();
    await ingestData("instagram.profile", { username: "test" }, app);
    await ingestData("twitter.posts", { count: 10 }, app);

    const res = await getListWithAuth(app);

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.scopes).toHaveLength(2);
    expect(json.scopes.map((s: { scope: string }) => s.scope)).toEqual([
      "instagram.profile",
      "twitter.posts",
    ]);
    expect(json.total).toBe(2);
  });

  it("filters by scopePrefix query param", async () => {
    const app = createApp();
    await ingestData("instagram.profile", { username: "test" }, app);
    await ingestData("instagram.likes", { count: 5 }, app);
    await ingestData("twitter.posts", { count: 10 }, app);

    const res = await getListWithAuth(app, "?scopePrefix=instagram");

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.scopes).toHaveLength(2);
    expect(json.scopes.map((s: { scope: string }) => s.scope)).toEqual([
      "instagram.likes",
      "instagram.profile",
    ]);
    expect(json.total).toBe(2);
  });

  it("supports limit and offset pagination", async () => {
    const app = createApp();
    await ingestData("a.scope1", { a: 1 }, app);
    await ingestData("b.scope2", { b: 2 }, app);
    await ingestData("c.scope3", { c: 3 }, app);

    const res = await getListWithAuth(app, "?limit=1&offset=1");

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.scopes).toHaveLength(1);
    expect(json.scopes[0].scope).toBe("b.scope2");
    expect(json.total).toBe(3);
    expect(json.limit).toBe(1);
    expect(json.offset).toBe(1);
  });

  it("returns 401 without authorization header", async () => {
    const app = createApp();

    const res = await app.request("/");

    expect(res.status).toBe(401);
    const json = await res.json();
    expect(json.error.errorCode).toBe("MISSING_AUTH");
  });

  it("returns 401 for unregistered builder after a single builder lookup", async () => {
    const isRegisteredBuilder = vi.fn().mockResolvedValue(false);
    const getBuilder = vi.fn().mockResolvedValue(null);
    const gateway = createMockGateway({ isRegisteredBuilder, getBuilder });
    const app = createApp({ gateway });

    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/",
    });
    const res = await app.request("/", { headers: { Authorization: header } });

    expect(res.status).toBe(401);
    const json = await res.json();
    expect(json.error.errorCode).toBe("UNREGISTERED_BUILDER");
    // One gateway round-trip decides registration; no duplicate lookup.
    expect(getBuilder).toHaveBeenCalledTimes(1);
    expect(isRegisteredBuilder).not.toHaveBeenCalled();
  });

  it("allows owner session tokens to list scopes without builder registration", async () => {
    const sessionToken = "vana_ps_owner_session_token";
    const gateway = createMockGateway({
      isRegisteredBuilder: vi.fn().mockResolvedValue(false),
    });
    const app = createApp({
      gateway,
      tokenStore: createMockTokenStore([sessionToken]),
    });
    await ingestData("instagram.profile", { username: "test" }, app);

    const res = await app.request("/", {
      headers: { Authorization: `Bearer ${sessionToken}` },
    });

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.scopes).toHaveLength(1);
    expect(json.scopes[0].scope).toBe("instagram.profile");
  });
});

describe("GET /v1/data listings are scoped to the builder's grants", () => {
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let indexManager: IndexManager;

  function createApp(
    gatewayOverrides: Partial<GatewayClient> = {},
    depsOverrides: Partial<DataRouteDeps> = {},
  ) {
    return dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(gatewayOverrides),
      accessLogWriter: createMockAccessLogWriter(),
      ...depsOverrides,
    });
  }

  async function signedGet(
    app: ReturnType<typeof dataRoutes>,
    uri: string,
    options: { signer?: typeof wallet; grantId?: string } = {},
  ) {
    const header = await buildWeb3SignedHeader({
      wallet: options.signer ?? wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri,
      grantId: options.grantId,
    });
    return app.request(uri, { headers: { Authorization: header } });
  }

  async function listedScopes(res: Response): Promise<string[]> {
    const json = await res.json();
    return json.scopes.map((s: { scope: string }) => s.scope);
  }

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "data-route-list-grant-test-"));
    hierarchyOptions = { dataDir };
    indexManager = createIndexManager(initializeDatabase(":memory:"));
    const app = createApp();
    await postWithOwnerAuth(app, "instagram.profile", { username: "test" });
    await postWithOwnerAuth(app, "twitter.posts", { count: 10 });
  });

  afterEach(async () => {
    indexManager.close();
    await rm(dataDir, { recursive: true, force: true });
  });

  it("lists every scope for the owner", async () => {
    const res = await signedGet(createApp(), "/", { signer: ownerWallet });

    expect(res.status).toBe(200);
    expect(await listedScopes(res)).toEqual([
      "instagram.profile",
      "twitter.posts",
    ]);
  });

  it("lists no scopes for a builder holding no grant", async () => {
    const res = await signedGet(createApp(), "/");

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.scopes).toEqual([]);
    expect(json.total).toBe(0);
  });

  it("lists only the scopes the signed grant covers", async () => {
    const getGrant = vi
      .fn()
      .mockResolvedValue(makeGrant({ scopes: ["instagram.profile"] }));
    const res = await signedGet(createApp({ getGrant }), "/", {
      grantId: "grant-123",
    });

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.scopes.map((s: { scope: string }) => s.scope)).toEqual([
      "instagram.profile",
    ]);
    expect(json.total).toBe(1);
    expect(getGrant).toHaveBeenCalledWith("grant-123");
  });

  it("honours the grantId query parameter like a read", async () => {
    const app = createApp({
      getGrant: vi
        .fn()
        .mockResolvedValue(makeGrant({ scopes: ["twitter.posts"] })),
    });
    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/",
    });
    const res = await app.request("/?grantId=grant-123", {
      headers: { Authorization: header },
    });

    expect(res.status).toBe(200);
    expect(await listedScopes(res)).toEqual(["twitter.posts"]);
  });

  it("without a grantId, lists the scopes of the owner's live grants to this builder", async () => {
    const listGrantsByUser = vi.fn().mockResolvedValue([
      makeGrant({ id: "g-ig", scopes: ["instagram.*"] }),
      makeGrant({ id: "g-other", granteeId: "0xotherbuilder", scopes: ["*"] }),
      makeGrant({
        id: "g-revoked",
        scopes: ["twitter.posts"],
        revokedAt: "2026-01-22T10:00:00.000Z",
      }),
      makeGrant({
        id: "g-expired",
        scopes: ["twitter.posts"],
        expiresAt: String(Math.floor(Date.now() / 1000) - 60),
      }),
      makeGrant({
        id: "g-foreign",
        grantorAddress: wallet.address,
        scopes: ["twitter.posts"],
      }),
    ]);
    const res = await signedGet(createApp({ listGrantsByUser }), "/");

    expect(res.status).toBe(200);
    expect(await listedScopes(res)).toEqual(["instagram.profile"]);
    expect(listGrantsByUser).toHaveBeenCalledWith(ownerWallet.address);
  });

  it("does not count a grant issued by a different owner", async () => {
    const app = createApp({
      getGrant: vi
        .fn()
        .mockResolvedValue(makeGrant({ grantorAddress: wallet.address })),
    });

    const list = await signedGet(app, "/", { grantId: "grant-123" });
    expect(list.status).toBe(403);
    expect((await list.json()).error.errorCode).toBe("GRANT_OWNER_MISMATCH");

    const versions = await signedGet(app, "/instagram.profile/versions", {
      grantId: "grant-123",
    });
    expect(versions.status).toBe(403);
  });

  it("does not count a revoked or expired grant", async () => {
    for (const grant of [
      makeGrant({ revokedAt: "2026-01-22T10:00:00.000Z" }),
      makeGrant({ expiresAt: String(Math.floor(Date.now() / 1000) - 60) }),
    ]) {
      const app = createApp({ getGrant: vi.fn().mockResolvedValue(grant) });

      const list = await signedGet(app, "/", { grantId: "grant-123" });
      expect(list.status).toBe(403);

      const versions = await signedGet(app, "/instagram.profile/versions", {
        grantId: "grant-123",
      });
      expect(versions.status).toBe(403);
    }
  });

  it("refuses versions with 403 GRANT_REQUIRED to a builder holding no grant", async () => {
    const res = await signedGet(createApp(), "/instagram.profile/versions");

    expect(res.status).toBe(403);
    expect((await res.json()).error.errorCode).toBe("GRANT_REQUIRED");
  });

  it("serves versions of a scope the grant covers, and refuses one it does not", async () => {
    const app = createApp({
      getGrant: vi
        .fn()
        .mockResolvedValue(makeGrant({ scopes: ["instagram.profile"] })),
    });

    const covered = await signedGet(app, "/instagram.profile/versions", {
      grantId: "grant-123",
    });
    expect(covered.status).toBe(200);
    expect((await covered.json()).total).toBe(1);

    const uncovered = await signedGet(app, "/twitter.posts/versions", {
      grantId: "grant-123",
    });
    expect(uncovered.status).toBe(403);
    expect((await uncovered.json()).error.errorCode).toBe("GRANT_REQUIRED");
  });

  it("serves versions to the owner without a grant", async () => {
    const res = await signedGet(createApp(), "/twitter.posts/versions", {
      signer: ownerWallet,
    });

    expect(res.status).toBe(200);
    expect((await res.json()).total).toBe(1);
  });

  it("fails closed when the grant lookup fails, never listing an empty page", async () => {
    const listGrantsByUser = vi
      .fn()
      .mockRejectedValue(new Error("Gateway error: 503 Service Unavailable"));
    const app = createApp({ listGrantsByUser });

    const list = await signedGet(app, "/");
    expect(list.status).toBe(500);
    expect((await list.json()).scopes).toBeUndefined();

    const versions = await signedGet(app, "/instagram.profile/versions");
    expect(versions.status).toBe(500);
  });

  it("fails closed when a presented grant cannot be fetched", async () => {
    const getGrant = vi
      .fn()
      .mockRejectedValue(new Error("Gateway error: 502 Bad Gateway"));
    const listGrantsByUser = vi.fn();
    const res = await signedGet(
      createApp({ getGrant, listGrantsByUser }),
      "/",
      {
        grantId: "grant-123",
      },
    );

    expect(res.status).toBe(500);
    expect(listGrantsByUser).not.toHaveBeenCalled();
  });

  it("skips malformed gateway grant rows instead of aborting the listing", async () => {
    const valid = makeGrant({ id: "g-ig", scopes: ["instagram.profile"] });
    const { granteeId: _omitted, ...missingGrantee } = makeGrant({
      id: "g-no-grantee",
      scopes: ["twitter.posts"],
    });
    const listGrantsByUser = vi
      .fn()
      .mockResolvedValue([
        missingGrantee,
        { ...makeGrant({ id: "g-string-scopes" }), scopes: "twitter.posts" },
        { ...makeGrant({ id: "g-bad-grantor" }), grantorAddress: 42 },
        null,
        valid,
      ]);
    const res = await signedGet(createApp({ listGrantsByUser }), "/");

    expect(res.status).toBe(200);
    expect(await listedScopes(res)).toEqual(["instagram.profile"]);
  });

  it("applies scopePrefix and pagination to the grant-filtered set", async () => {
    const owner = createApp();
    await postWithOwnerAuth(owner, "instagram.likes", { count: 5 });
    await postWithOwnerAuth(owner, "instagram.stories", { count: 2 });
    const listGrantsByUser = vi.fn().mockResolvedValue([
      makeGrant({
        id: "g-ig",
        scopes: ["instagram.profile", "instagram.stories", "twitter.posts"],
      }),
    ]);
    const app = createApp({ listGrantsByUser });

    // instagram.likes is stored and matches the prefix, but is not granted.
    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/",
    });
    const first = await app.request("/?scopePrefix=instagram&limit=1", {
      headers: { Authorization: header },
    });
    expect(first.status).toBe(200);
    const firstJson = await first.json();
    expect(firstJson.scopes.map((s: { scope: string }) => s.scope)).toEqual([
      "instagram.profile",
    ]);
    expect(firstJson.total).toBe(2);

    const second = await app.request(
      "/?scopePrefix=instagram&limit=1&offset=1",
      { headers: { Authorization: header } },
    );
    const secondJson = await second.json();
    expect(secondJson.scopes.map((s: { scope: string }) => s.scope)).toEqual([
      "instagram.stories",
    ]);
    expect(secondJson.total).toBe(2);
    expect(secondJson.offset).toBe(1);
  });

  it("lists every scope for the dev token and the control-plane token without a grant lookup", async () => {
    for (const [deps, token] of [
      [{ devToken: "dev-secret" }, "dev-secret"],
      [{ accessToken: "vana_ps_control_plane" }, "vana_ps_control_plane"],
    ] as const) {
      const getBuilder = vi.fn();
      const listGrantsByUser = vi.fn();
      const app = createApp({ getBuilder, listGrantsByUser }, deps);

      const res = await app.request("/", {
        headers: { Authorization: `Bearer ${token}` },
      });

      expect(res.status).toBe(200);
      expect(await listedScopes(res)).toEqual([
        "instagram.profile",
        "twitter.posts",
      ]);
      expect(getBuilder).not.toHaveBeenCalled();
      expect(listGrantsByUser).not.toHaveBeenCalled();
    }
  });
});

describe("GET /v1/data/additions", () => {
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let indexManager: IndexManager;
  let cleanup: () => void;

  function createApp(overrides: Partial<DataRouteDeps> = {}) {
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(makeGrant({ scopes: ["notes.*"] })),
    });
    return dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway,
      accessLogWriter: createMockAccessLogWriter(),
      ...overrides,
    });
  }

  async function getAdditions(
    app: ReturnType<typeof dataRoutes>,
    query = "",
    signer: typeof ownerWallet | null = ownerWallet,
  ) {
    const headers: Record<string, string> = {};
    if (signer) {
      headers.Authorization = await buildWeb3SignedHeader({
        wallet: signer,
        aud: SERVER_ORIGIN,
        method: "GET",
        uri: "/additions",
      });
    }
    return app.request(`/additions${query}`, { headers });
  }

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "data-route-additions-test-"));
    hierarchyOptions = { dataDir };

    const db = initializeDatabase(":memory:");
    indexManager = createIndexManager(db);

    cleanup = () => {
      indexManager.close();
    };
  });

  afterEach(async () => {
    cleanup();
    await rm(dataDir, { recursive: true, force: true });
  });

  it("counts the first import and the record the second write adds, from the sidecar", async () => {
    const app = createApp();
    await postWithOwnerAuth(app, "notes.entries", { items: [{ id: "a" }] });
    // collectedAt has one-second resolution.
    await new Promise((resolve) => setTimeout(resolve, 1100));
    await postWithOwnerAuth(app, "notes.entries", {
      items: [{ id: "a" }, { id: "b" }],
    });

    const res = await getAdditions(app);

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json).toMatchObject({
      timezone: "UTC",
      total: 2,
      trackedSince: expect.any(String),
      partial: false,
      scopes: [
        {
          scope: "notes.entries",
          total: 2,
          trackedSince: json.trackedSince,
          partial: false,
        },
      ],
    });
    expect(json.days).toHaveLength(7);
    // "a" arrived with the first import and "b" with the second: both today.
    expect(
      json.days.reduce(
        (sum: number, day: { added: number }) => sum + day.added,
        0,
      ),
    ).toBe(2);
  });

  it("reports a brand-new scope's records as added on the day they were imported", async () => {
    const app = createApp();
    await postWithOwnerAuth(app, "notes.entries", {
      items: [{ id: "a" }, { id: "b" }, { id: "c" }],
    });
    const json = await (await getAdditions(app)).json();
    expect(json.total).toBe(3);
    expect(json.days.at(-1).added).toBe(3);
    expect(json.partial).toBe(false);
  });

  it("reports partial when the scope's first version is numbered above 1, and counts nothing at its baseline", async () => {
    const app = createApp();
    await postWithOwnerAuth(app, "notes.entries", {
      items: [{ id: "a" }, { id: "b" }],
    });
    // An upload rebase (or a second device) leaves the oldest version at #7.
    const entry = indexManager.findLatestByScope("notes.entries")!;
    indexManager.updateVersion(entry.path, 7);

    const json = await (await getAdditions(app)).json();
    expect(json.partial).toBe(true);
    expect(json.scopes[0]).toMatchObject({
      scope: "notes.entries",
      total: 2,
      partial: true,
    });
    expect(
      json.days.reduce(
        (sum: number, day: { added: number }) => sum + day.added,
        0,
      ),
    ).toBe(0);
  });

  it("honours the tz parameter", async () => {
    const app = createApp();
    await postWithOwnerAuth(app, "notes.entries", { items: [{ id: "a" }] });
    const res = await getAdditions(app, "?tz=America/Toronto&days=3");
    const json = await res.json();
    expect(json.timezone).toBe("America/Toronto");
    expect(json.days).toHaveLength(3);
  });

  it("refuses a non-owner or unauthenticated caller", async () => {
    const app = createApp();

    const unauth = await getAdditions(app, "", null);
    expect(unauth.status).toBe(401);
    expect((await unauth.json()).error.errorCode).toBe("MISSING_AUTH");

    const nonOwner = await getAdditions(app, "", wallet);
    expect(nonOwner.status).toBe(401);
    expect((await nonOwner.json()).error.errorCode).toBe("NOT_OWNER");
  });

  it.each([
    ["days=0"],
    ["days=32"],
    ["days="],
    ["days=1e1"],
    ["days=0x7"],
    ["days=%207"],
    ["days=7.5"],
    ["days=abc"],
    ["tz=Not/AZone"],
  ])("rejects ?%s before any storage access", async (query) => {
    const app = createApp();
    await postWithOwnerAuth(app, "notes.entries", { items: [{ id: "a" }] });
    const listScopes = vi.spyOn(indexManager, "listDistinctScopes");

    const res = await getAdditions(app, `?${query}`);

    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("INVALID_QUERY");
    expect(listScopes).not.toHaveBeenCalled();
  });

  it("never serves ledger content on a grantee read of the scope", async () => {
    const app = createApp();
    await postWithOwnerAuth(app, "notes.entries", { items: [{ id: "a" }] });
    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/notes.entries",
      grantId: "grant-123",
    });
    const res = await app.request("/notes.entries", {
      headers: { Authorization: header },
    });
    expect(res.status).toBe(200);
    expect((await res.json()).data).toEqual({ items: [{ id: "a" }] });
  });

  it("does not offer the sidecar as a scope", async () => {
    const app = createApp();
    await postWithOwnerAuth(app, "notes.entries", { items: [{ id: "a" }] });
    const header = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/",
    });
    const res = await app.request("/", { headers: { Authorization: header } });
    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.scopes.map((s: { scope: string }) => s.scope)).toEqual([
      "notes.entries",
    ]);
  });
});

describe("GET /v1/data/:scope/versions", () => {
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let indexManager: IndexManager;
  let cleanup: () => void;

  function createApp(overrides: Partial<DataRouteDeps> = {}) {
    return dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      ...overrides,
    });
  }

  async function ingestData(
    scope: string,
    data: Record<string, unknown>,
    app: ReturnType<typeof dataRoutes>,
  ) {
    const res = await postWithOwnerAuth(app, scope, data);
    return res.json();
  }

  async function getVersionsWithAuth(
    app: ReturnType<typeof dataRoutes>,
    scope: string,
    query = "",
  ) {
    const uri = `/${scope}/versions`;
    const header = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri,
    });
    const url = query ? `/${scope}/versions${query}` : `/${scope}/versions`;
    return app.request(url, {
      headers: { Authorization: header },
    });
  }

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "data-route-versions-test-"));
    hierarchyOptions = { dataDir };

    const db = initializeDatabase(":memory:");
    indexManager = createIndexManager(db);

    cleanup = () => {
      indexManager.close();
    };
  });

  afterEach(async () => {
    cleanup();
    await rm(dataDir, { recursive: true, force: true });
  });

  it("returns 200 with versions array for valid auth", async () => {
    const app = createApp();
    await ingestData("instagram.profile", { version: 1 }, app);

    const res = await getVersionsWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.scope).toBe("instagram.profile");
    expect(json.versions).toHaveLength(1);
    expect(json.versions[0]).toHaveProperty("fileId");
    expect(json.versions[0]).toHaveProperty("collectedAt");
    expect(json.total).toBe(1);
  });

  it("returns versions ordered by collectedAt DESC", async () => {
    const app = createApp();
    const json1 = await ingestData("instagram.profile", { version: 1 }, app);

    // Wait to ensure different timestamps
    await new Promise((resolve) => setTimeout(resolve, 1100));

    const json2 = await ingestData("instagram.profile", { version: 2 }, app);

    const res = await getVersionsWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.versions).toHaveLength(2);
    expect(json.total).toBe(2);
    // Most recent first
    expect(json.versions[0].collectedAt).toBe(json2.collectedAt);
    expect(json.versions[1].collectedAt).toBe(json1.collectedAt);
  });

  it("supports limit and offset pagination", async () => {
    const app = createApp();
    await ingestData("instagram.profile", { version: 1 }, app);
    await new Promise((resolve) => setTimeout(resolve, 1100));
    const json2 = await ingestData("instagram.profile", { version: 2 }, app);
    await new Promise((resolve) => setTimeout(resolve, 1100));
    await ingestData("instagram.profile", { version: 3 }, app);

    // Get middle item: offset=1, limit=1 (skip latest, get second)
    const res = await getVersionsWithAuth(
      app,
      "instagram.profile",
      "?limit=1&offset=1",
    );

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.versions).toHaveLength(1);
    expect(json.versions[0].collectedAt).toBe(json2.collectedAt);
    expect(json.total).toBe(3);
    expect(json.limit).toBe(1);
    expect(json.offset).toBe(1);
  });

  it("returns 400 for invalid scope", async () => {
    const app = createApp();

    const uri = "/bad/versions";
    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri,
    });
    const res = await app.request("/bad/versions", {
      headers: { Authorization: header },
    });

    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.error).toBe("INVALID_SCOPE");
  });

  it("returns 401 without authorization header", async () => {
    const app = createApp();

    const res = await app.request("/instagram.profile/versions");

    expect(res.status).toBe(401);
    const json = await res.json();
    expect(json.error.errorCode).toBe("MISSING_AUTH");
  });
});

describe("GET /v1/data/:scope", () => {
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let indexManager: IndexManager;
  let cleanup: () => void;

  function createApp(overrides: Partial<DataRouteDeps> = {}) {
    const grant = makeGrant();
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(grant),
    });

    return dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway,
      accessLogWriter: createMockAccessLogWriter(),
      ...overrides,
    });
  }

  async function ingestData(
    scope: string,
    data: Record<string, unknown>,
    app: ReturnType<typeof dataRoutes>,
  ) {
    const res = await postWithOwnerAuth(app, scope, data);
    return res.json();
  }

  async function getWithAuth(
    app: ReturnType<typeof dataRoutes>,
    scope: string,
    options: { grantId?: string; query?: string; signal?: AbortSignal } = {},
  ) {
    const { grantId = "grant-123", query = "", signal } = options;
    // When testing the sub-app directly (not mounted at /v1/data),
    // the middleware sees the path as /${scope}
    const uri = `/${scope}`;
    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri,
      grantId,
    });
    const url = query ? `/${scope}${query}` : `/${scope}`;
    return app.request(url, {
      headers: { Authorization: header },
      ...(signal ? { signal } : {}),
    });
  }

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "data-route-get-test-"));
    hierarchyOptions = { dataDir };

    const db = initializeDatabase(":memory:");
    indexManager = createIndexManager(db);

    cleanup = () => {
      indexManager.close();
    };
  });

  afterEach(async () => {
    cleanup();
    await rm(dataDir, { recursive: true, force: true });
    vi.unstubAllGlobals();
  });

  it("serves persisted missing raw blob diagnostics in a signed owner takeover GET", async () => {
    const path = join(dataDir, "parity-index.db");
    const db = initializeDatabase(path);
    const store = createSqliteRecordStore(db);
    store.registerConnection({
      instance: "conn_claude",
      sourceId: "https://registry.pdpp.dev/sources/claude",
      method: "anthropic",
      label: "Claude",
    });
    const collectedAt = "2026-09-10T07:00:00.000Z";
    for (const [stream, rows] of [
      ["account_profile", [{ id: "org", organization_id: "org" }]],
      [
        "conversations",
        [
          { id: "conversation-1", title: "First", message_count: 0 },
          { id: "conversation-2", title: "Second", message_count: 0 },
        ],
      ],
    ] as const) {
      store.replaceStream({
        instance: "conn_claude",
        stream,
        method: "anthropic",
        generation: 1,
        primaryKey: ["id"],
        emittedAt: collectedAt,
        sourceCollectedAt: collectedAt,
        envelopes: rows.map((data) => ({
          instance: "conn_claude",
          stream,
          key: data.id,
          data,
          emitted_at: collectedAt,
        })),
      });
    }
    db.prepare(
      "INSERT INTO data_files (path, scope, collected_at, size_bytes) VALUES (?, ?, ?, ?)",
    ).run(
      "claude/conversations/old.json",
      "claude.conversations",
      "2026-09-01T00:00:00.000Z",
      100,
    );
    const readLegacyHead = async () => ({
      version: "1.0",
      scope: "claude.conversations",
      collectedAt: "2026-09-01T00:00:00.000Z",
      data: { conversations: [{ id: "conversation-1", messages: [] }] },
    });
    let legacyScopeView = createLegacyScopeView({
      authority: createLegacyScopeAuthority(db),
      records: store,
      configuredMethods: (sourceId) =>
        sourceId === "https://registry.pdpp.dev/sources/claude"
          ? ["anthropic"]
          : [],
      readLegacyHead,
    });
    expect(await legacyScopeView.readLatest("claude.conversations")).toEqual({
      kind: "file",
      deletion: "canonical",
    });
    expect(legacyScopeView.verdictFor("claude.conversations")[0]).toMatchObject(
      {
        verdict: "not_covered",
        reason: { reason: "missing_raw_blob" },
        reasonCounts: { missing_raw_blob: 2 },
      },
    );
    store.close();

    const reopenedDb = new Database(path);
    const reopenedStore = createSqliteRecordStore(reopenedDb);
    legacyScopeView = createLegacyScopeView({
      authority: createLegacyScopeAuthority(reopenedDb),
      records: reopenedStore,
      configuredMethods: (sourceId) =>
        sourceId === "https://registry.pdpp.dev/sources/claude"
          ? ["anthropic"]
          : [],
      readLegacyHead,
    });
    const app = createApp({ legacyScopeView });
    const uri = "/claude.conversations/takeover";
    const header = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri,
    });

    const response = await app.request(uri, {
      headers: { Authorization: header },
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      scope: "claude.conversations",
      verdicts: [
        {
          verdict: "not_covered",
          reason: { reason: "missing_raw_blob" },
          reasonCounts: { missing_raw_blob: 2 },
        },
      ],
    });
    reopenedStore.close();
  });

  it("returns 200 with DataFileEnvelope for valid auth + grant", async () => {
    const app = createApp();

    // Ingest a data file first
    await ingestData("instagram.profile", { username: "test_user" }, app);

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.version).toBe("1.0");
    expect(json.scope).toBe("instagram.profile");
    expect(json.collectedAt).toBeDefined();
    expect(json.data).toEqual({ username: "test_user" });
  });

  it("never emits a grantee label, whatever headers the requester sends", async () => {
    const app = createApp();
    await ingestData("instagram.profile", { username: "test_user" }, app);
    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/instagram.profile",
      grantId: "grant-123",
    });

    const res = await app.request("/instagram.profile", {
      headers: {
        Authorization: header,
        "x-ps-lite-relay-read": "1",
        "x-ps-grantee-ref": "spoofed",
      },
    });

    expect(res.status).toBe(200);
    expect(res.headers.get("x-ps-grantee-ref")).toBeNull();
    expect([...res.headers.keys()].join(",")).not.toContain("grantee");
  });

  it("serves an attributed projection to a grantee without changing data bytes", async () => {
    const app = createApp();
    const data = { username: "test_user" };
    const provenance = {
      projector_version: "1",
      declaration_digest: "sha256:fixture",
      inputs: [{ stream: "profile", changes_since_token: "opaque" }],
      payload_sha256: createHash("sha256")
        .update(JSON.stringify(data))
        .digest("hex"),
    };
    const ingest = await postWithOwnerAuth(app, "instagram.profile", data, {
      headers: {
        "Vana-Producer": "pdpp-projector",
        "Vana-Producer-Provenance": Buffer.from(
          JSON.stringify(provenance),
        ).toString("base64url"),
      },
    });
    expect(ingest.status).toBe(201);

    const response = await getWithAuth(app, "instagram.profile");
    expect(response.status).toBe(200);
    const envelope = await response.json();
    expect(JSON.stringify(envelope.data)).toBe(JSON.stringify(data));
    expect(envelope.producer).toBe("pdpp-projector");
    expect(envelope.producer_provenance).toEqual(provenance);
  });

  it("reports read fulfillment for successful grant-backed reads", async () => {
    const readFulfillmentReporter = {
      report: vi.fn().mockResolvedValue(undefined),
    };
    const app = createApp({ readFulfillmentReporter });

    await ingestData("instagram.profile", { username: "test_user" }, app);

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    expect(readFulfillmentReporter.report).toHaveBeenCalledWith(
      expect.objectContaining({
        builder: wallet.address,
        grantId: "grant-123",
        ipAddress: "unknown",
        logId: expect.any(String),
        scope: "instagram.profile",
        servedAt: expect.any(String),
        userAgent: "unknown",
      }),
    );
  });

  it("does not wait for fulfillment reporting before returning successful reads", async () => {
    const readFulfillmentReporter = {
      report: vi.fn().mockImplementation(() => new Promise(() => undefined)),
    };
    const app = createApp({ readFulfillmentReporter });

    await ingestData("instagram.profile", { username: "test_user" }, app);

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    expect(readFulfillmentReporter.report).toHaveBeenCalledTimes(1);
  });

  it("does not fail successful reads when fulfillment reporting fails", async () => {
    const readFulfillmentReporter = {
      report: vi.fn().mockRejectedValue(new Error("receipt sink down")),
    };
    const app = createApp({ readFulfillmentReporter });

    await ingestData("instagram.profile", { username: "test_user" }, app);

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    expect(readFulfillmentReporter.report).toHaveBeenCalledTimes(1);
  });

  it("does not fail successful reads when fulfillment reporting throws synchronously", async () => {
    const readFulfillmentReporter = {
      report: vi.fn().mockImplementation(() => {
        throw new Error("receipt sink down");
      }),
    };
    const app = createApp({ readFulfillmentReporter });

    await ingestData("instagram.profile", { username: "test_user" }, app);

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    expect(readFulfillmentReporter.report).toHaveBeenCalledTimes(1);
  });

  it("does not report read fulfillment when raw binary response cannot be decoded", async () => {
    const readFulfillmentReporter = {
      report: vi.fn().mockResolvedValue(undefined),
    };
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(
        makeGrant({
          scopes: ["manual.document"],
        }),
      ),
    });
    const app = createApp({ gateway, readFulfillmentReporter });

    await ingestData(
      "manual.document",
      {
        $binary: true,
        content: "%",
        contentHash: "0x00",
        encoding: "base64",
        mimeType: "application/pdf",
        sizeBytes: 1,
      },
      app,
    );

    const res = await getWithAuth(app, "manual.document", {
      query: "?content=raw",
    });

    expect(res.status).toBe(500);
    expect(readFulfillmentReporter.report).not.toHaveBeenCalled();
  });

  it("does not report read fulfillment for raw binary responses", async () => {
    const readFulfillmentReporter = {
      report: vi.fn().mockResolvedValue(undefined),
    };
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(
        makeGrant({
          scopes: ["manual.document"],
        }),
      ),
    });
    const app = createApp({ gateway, readFulfillmentReporter });

    await ingestData(
      "manual.document",
      {
        $binary: true,
        content: "JVBERg==",
        contentHash: "0x00",
        encoding: "base64",
        mimeType: "application/pdf",
        sizeBytes: 4,
      },
      app,
    );

    const res = await getWithAuth(app, "manual.document", {
      query: "?content=raw",
    });

    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/pdf");
    expect(readFulfillmentReporter.report).not.toHaveBeenCalled();
  });

  it("does not report read fulfillment for raw reads of non-binary scopes", async () => {
    const readFulfillmentReporter = {
      report: vi.fn().mockResolvedValue(undefined),
    };
    const app = createApp({ readFulfillmentReporter });

    await ingestData("instagram.profile", { username: "test_user" }, app);

    const res = await getWithAuth(app, "instagram.profile", {
      query: "?content=raw",
    });

    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.error).toBe("NOT_BINARY_SCOPE");
    expect(readFulfillmentReporter.report).not.toHaveBeenCalled();
  });

  // A dangling index row — the row survived, the file behind it did not.
  // Batch 17 spent most of a diagnosis on this because it answered a bare
  // INTERNAL_ERROR 500 and logged nothing anywhere.
  async function orphanTheBackingFile(scope: string) {
    const entry = indexManager.findLatestByScope(scope);
    expect(entry).toBeDefined();
    await rm(buildDataFilePath(dataDir, scope, entry!.collectedAt), {
      force: true,
    });
    return entry!;
  }

  it("returns 404 DATA_FILE_MISSING when the indexed file is gone", async () => {
    const app = createApp();
    await ingestData("instagram.profile", { username: "test_user" }, app);
    await orphanTheBackingFile("instagram.profile");

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(404);
    const json = await res.json();
    expect(json.error).toBe("DATA_FILE_MISSING");
  });

  it("logs the missing-file read with route and request id", async () => {
    const records: Record<string, unknown>[] = [];
    const app = createApp({
      logger: {
        ...logger,
        error: ((obj: Record<string, unknown>) => {
          records.push(obj);
        }) as never,
      } as never,
    });
    await ingestData("instagram.profile", { username: "test_user" }, app);
    await orphanTheBackingFile("instagram.profile");

    let finishBodyRead!: () => void;
    let bodyReadStarted!: () => void;
    const bodyReadGate = new Promise<void>((resolve) => {
      finishBodyRead = resolve;
    });
    const bodyReadStartedPromise = new Promise<void>((resolve) => {
      bodyReadStarted = resolve;
    });
    const clone = Response.prototype.clone;
    const cloneSpy = vi
      .spyOn(Response.prototype, "clone")
      .mockImplementation(function (this: Response) {
        const cloned = clone.call(this);
        if (this.status !== 404) return cloned;
        return {
          json: async () => {
            bodyReadStarted();
            await bodyReadGate;
            return cloned.json();
          },
        } as Response;
      });

    try {
      let requestSettled = false;
      const responsePromise = getWithAuth(app, "instagram.profile").then(
        (response) => {
          requestSettled = true;
          return response;
        },
      );
      await bodyReadStartedPromise;
      expect(requestSettled).toBe(false);

      finishBodyRead();
      await responsePromise;

      const logged = records.find((r) => r.errorCode === "DATA_FILE_MISSING");
      expect(logged).toMatchObject({
        route: "GET /v1/data/:scope",
        scope: "instagram.profile",
        errorCode: "DATA_FILE_MISSING",
        requestId: expect.any(String),
      });
    } finally {
      finishBodyRead();
      cloneSpy.mockRestore();
    }
  });

  it("logs unexpected 500s on the data route with route and request id", async () => {
    const records: Record<string, unknown>[] = [];
    const app = createApp({
      logger: {
        ...logger,
        error: ((obj: Record<string, unknown>) => {
          records.push(obj);
        }) as never,
      } as never,
      // A storage fault that is not a missing file: the read must still
      // answer 500, but it must no longer do so silently.
      dataStorage: {
        findEntry: () => {
          throw new Error("index exploded");
        },
      } as never,
    });

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(500);
    const logged = records.find((r) => r.errorCode === "INTERNAL_ERROR");
    expect(logged).toMatchObject({
      route: "GET /v1/data/:scope",
      errorCode: "INTERNAL_ERROR",
      requestId: expect.any(String),
    });
    // Structured, and the message must survive for diagnosis.
    expect(JSON.stringify(logged)).toContain("index exploded");
  });

  it("returns 401 MISSING_AUTH without authorization header", async () => {
    const app = createApp();

    const res = await app.request("/instagram.profile");

    expect(res.status).toBe(401);
    const json = await res.json();
    expect(json.error.errorCode).toBe("MISSING_AUTH");
  });

  it("returns 401 UNREGISTERED_BUILDER for unregistered builder", async () => {
    const gateway = createMockGateway({
      isRegisteredBuilder: vi.fn().mockResolvedValue(false),
      getBuilder: vi.fn().mockResolvedValue(null),
    });
    const app = createApp({ gateway });

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(401);
    const json = await res.json();
    expect(json.error.errorCode).toBe("UNREGISTERED_BUILDER");
  });

  it("returns 403 GRANT_REQUIRED without grantId", async () => {
    const app = createApp();

    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/instagram.profile",
      // no grantId
    });
    const res = await app.request("/instagram.profile", {
      headers: { Authorization: header },
    });

    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.error.errorCode).toBe("GRANT_REQUIRED");
  });

  it("returns 403 GRANT_EXPIRED for expired grant", async () => {
    const grant = makeGrant({
      expiresAt: String(Math.floor(Date.now() / 1000) - 3600),
    });
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(grant),
    });
    const app = createApp({ gateway });

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.error.errorCode).toBe("GRANT_EXPIRED");
  });

  it("returns 403 SCOPE_MISMATCH when grant does not cover scope", async () => {
    const grant = makeGrant({ scopes: ["twitter.*"] });
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(grant),
    });
    const app = createApp({ gateway });

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.error.errorCode).toBe("SCOPE_MISMATCH");
  });

  // Canary GatewayGrantResponse has no `fileIds` — per-grant file pinning
  // is gone. The previous "fileId not authorized" + "fileId-restricted
  // latest reads" tests no longer have a corresponding code path to
  // exercise. Reads now resolve by (scope, optional ?at=) without grant-
  // level fileId allow-lists; the canary protocol relies on dataPointId +
  // version commitments instead.

  it("authorizes default latest reads when grant covers the scope", async () => {
    const grant = makeGrant();
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(grant),
    });
    const app = createApp({ gateway });

    await ingestData("instagram.profile", { username: "test_user" }, app);

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.data).toEqual({ username: "test_user" });
  });

  // The legacy fee verifier (which gated reads on paymentStatus by polling
  // the gateway) has been replaced by the X402 dance on every builder read.
  // Coverage for the new dispatch lives in the "X402 payment" block below.

  it("returns 503 PS_UNAVAILABLE when runtime availability fails", async () => {
    const app = createApp({
      runtimeAvailability: { isAvailable: vi.fn().mockReturnValue(false) },
    });

    await ingestData("instagram.profile", { username: "test_user" }, app);

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(503);
    const json = await res.json();
    expect(json.error.errorCode).toBe("PS_UNAVAILABLE");
  });

  it("reads a stream-sync stream by a connector key the SDK scope rule rejects", async () => {
    const app = createApp({
      accountStorageMode: fixedOwnedAccountStorageMode("switched"),
      streamSyncRead: { resolve: async () => ({ kind: "pass" }) },
    });
    // `pdpp.github-browser~.repositories` is the identity-less physical
    // scope (R23); `pdpp.github-browser.repositories` is its logical name.
    for (const name of [
      "pdpp.github-browser.repositories",
      "pdpp.github-browser~.repositories",
    ]) {
      const res = await getWithAuth(app, name);
      const json = (await res.json()) as { error?: unknown };
      expect(json.error, name).not.toBe("INVALID_SCOPE");
      expect(res.status, name).not.toBe(400);
    }
    // With stream-sync reads off, every read answers as before.
    const off = await getWithAuth(
      createApp(),
      "pdpp.github-browser.repositories",
    );
    expect(off.status).toBe(400);
    // Physical names with a namespace, and control scopes, stay internal (Q7).
    for (const name of [
      "pdpp.github-browser~0123456789abcdef.repositories",
      "pdpp.github-browser~",
      "pdpp.github-browser~0123456789abcdef",
    ]) {
      const res = await getWithAuth(app, name);
      expect(res.status, name).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe(
        "INVALID_SCOPE",
      );
    }
  });

  it("returns 404 for nonexistent scope", async () => {
    const app = createApp();

    const res = await getWithAuth(app, "instagram.profile");

    expect(res.status).toBe(404);
    const json = await res.json();
    expect(json.error).toBe("NOT_FOUND");
  });

  it("does not let CLI session tokens bypass grant checks on raw reads", async () => {
    // CLI session tokens are interactive bearers issued via /auth/device.
    // They flow through terminals / copy-paste / shell history, so they
    // stay on the grant path even when they authenticate as the owner.
    // (Other owner-identified mechanisms — web3-signed and the parent-host
    // control-plane token — are exempted, see api-auth.ts.)
    const sessionToken = "vana_ps_owner_session_token";
    const app = createApp({
      tokenStore: createMockTokenStore([sessionToken]),
    });

    await ingestData("instagram.profile", { username: "test_user" }, app);

    const res = await app.request("/instagram.profile", {
      headers: { Authorization: `Bearer ${sessionToken}` },
    });

    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.error.errorCode).toBe("GRANT_REQUIRED");
  });

  it("returns correct version when at query param is provided", async () => {
    const app = createApp();

    // Ingest first version
    const json1 = await ingestData("instagram.profile", { version: 1 }, app);

    // Wait to ensure different timestamps
    await new Promise((resolve) => setTimeout(resolve, 1100));

    // Ingest second version
    await ingestData("instagram.profile", { version: 2 }, app);

    // Request with at= the first version's timestamp
    const res = await getWithAuth(app, "instagram.profile", {
      query: `?at=${json1.collectedAt}`,
    });

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.data).toEqual({ version: 1 });
    expect(json.collectedAt).toBe(json1.collectedAt);
  });

  describe("a stream view that fails after the 200 status", () => {
    // The envelope prefix a projection writes before it fails. No proper
    // prefix of the envelope is valid JSON; the client must also see the
    // connection abort, never a complete response.
    const prefix = JSON.stringify({
      version: "1.0",
      scope: "instagram.posts",
      collectedAt: "2026-11-01T00:00:00.000Z",
      data: { posts: [{ id: "a" }, { id: "b" }] },
    }).slice(0, -3);

    function failingView(failAfterMs: number | null): StreamSyncReadPort {
      return {
        async resolve() {
          let pulls = 0;
          return {
            kind: "view",
            connector: "meta",
            ns: "0123456789abcdef",
            cursor: "pinned",
            served: { scope: "pdpp.meta~0123456789abcdef.posts", version: 1 },
            body: new ReadableStream<Uint8Array>({
              async pull(controller) {
                if (pulls++ === 0) {
                  controller.enqueue(new TextEncoder().encode(prefix));
                  return;
                }
                if (failAfterMs !== null) {
                  await new Promise((r) => setTimeout(r, failAfterMs));
                }
                controller.error(new Error("projection failed"));
              },
            }),
          };
        },
      };
    }

    async function readOverHttp(
      app: ReturnType<typeof dataRoutes>,
      scope: string,
    ): Promise<{
      status: number;
      headers: Record<string, unknown>;
      complete: boolean;
      body: string;
    }> {
      const server = await listenHttpServer({
        fetch: app.fetch,
        port: 0,
        hostname: "127.0.0.1",
      });
      try {
        const { port } = server.address() as AddressInfo;
        const uri = `/${scope}`;
        const authorization = await buildWeb3SignedHeader({
          wallet,
          aud: SERVER_ORIGIN,
          method: "GET",
          uri,
          grantId: "grant-123",
        });
        return await new Promise((resolve, reject) => {
          const req = httpRequest(
            {
              hostname: "127.0.0.1",
              port,
              method: "GET",
              path: uri,
              headers: { authorization },
            },
            (res) => {
              const chunks: Buffer[] = [];
              res.on("data", (chunk: Buffer) => chunks.push(chunk));
              res.on("error", () => {});
              res.on("close", () =>
                resolve({
                  status: res.statusCode ?? 0,
                  headers: res.headers,
                  complete: res.complete,
                  body: Buffer.concat(chunks).toString("utf8"),
                }),
              );
            },
          );
          req.on("error", reject);
          req.end();
        });
      } finally {
        await new Promise((r) => server.close(r));
      }
    }

    it("cancels the body of a stream view when the request is aborted", async () => {
      // A stream view holds what its source holds until its body ends or is
      // cancelled, so a client that goes away must reach the source.
      let cancelled: unknown;
      const view: StreamSyncReadPort = {
        async resolve() {
          return {
            kind: "view",
            connector: "meta",
            ns: "0123456789abcdef",
            cursor: "pinned",
            served: { scope: "pdpp.meta~0123456789abcdef.posts", version: 1 },
            body: new ReadableStream<Uint8Array>({
              pull(controller) {
                controller.enqueue(new TextEncoder().encode("x"));
              },
              cancel(reason) {
                cancelled = reason ?? "cancelled";
              },
            }),
          };
        },
      };
      const app = createApp({
        accountStorageMode: fixedOwnedAccountStorageMode("switched"),
        streamSyncRead: view,
      });
      const request = new AbortController();
      const res = await getWithAuth(app, "instagram.posts", {
        signal: request.signal,
      });
      expect(res.status).toBe(200);
      const reader = res.body!.getReader();
      await reader.read();
      expect(cancelled).toBeUndefined();
      request.abort(new Error("the client went away"));
      await vi.waitFor(() => expect(cancelled).toBeDefined());
      await reader.cancel().catch(() => undefined);
    });

    for (const [label, failAfterMs] of [
      ["at once", null],
      ["after a delay", 20],
    ] as const) {
      it(`aborts the connection when the body fails ${label}`, async () => {
        const app = createApp({
          accountStorageMode: fixedOwnedAccountStorageMode("switched"),
          streamSyncRead: failingView(failAfterMs),
        });
        const quiet = vi.spyOn(console, "error").mockImplementation(() => {});
        try {
          const res = await readOverHttp(app, "instagram.posts");
          expect(res.status).toBe(200);
          // Bytes written before the abort may or may not reach the client.
          expect(prefix.startsWith(res.body)).toBe(true);
          expect(res.headers["transfer-encoding"]).toBe("chunked");
          expect(res.complete).toBe(false);
          expect(() => JSON.parse(res.body)).toThrow();
        } finally {
          quiet.mockRestore();
        }
      });
    }
  });
});

describe("DELETE /v1/data/:scope", () => {
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let indexManager: IndexManager;
  let cleanup: () => void;

  const deleteOwnerWallet = createTestWallet(2);

  function createApp(overrides: Partial<DataRouteDeps> = {}) {
    return dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: deleteOwnerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      ...overrides,
    });
  }

  async function deleteWithAuth(
    app: ReturnType<typeof dataRoutes>,
    scope: string,
  ) {
    const auth = await buildWeb3SignedHeader({
      wallet: deleteOwnerWallet,
      aud: SERVER_ORIGIN,
      method: "DELETE",
      uri: `/${scope}`,
    });
    return app.request(`/${scope}`, {
      method: "DELETE",
      headers: { authorization: auth },
    });
  }

  async function ingestData(
    scope: string,
    data: Record<string, unknown>,
    app: ReturnType<typeof dataRoutes>,
  ) {
    const res = await postWithOwnerAuth(app, scope, data, {
      wallet: deleteOwnerWallet,
    });
    return res.json();
  }

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "data-route-delete-test-"));
    hierarchyOptions = { dataDir };

    const db = initializeDatabase(":memory:");
    indexManager = createIndexManager(db);

    cleanup = () => {
      indexManager.close();
    };
  });

  afterEach(async () => {
    cleanup();
    await rm(dataDir, { recursive: true, force: true });
  });

  it("returns 200 with a per-step result and removes files + index for existing scope", async () => {
    const app = createApp();

    // Ingest 2 versions
    await ingestData("instagram.profile", { version: 1 }, app);
    await new Promise((resolve) => setTimeout(resolve, 1100));
    await ingestData("instagram.profile", { version: 2 }, app);

    // Verify data exists
    expect(indexManager.countByScope("instagram.profile")).toBe(2);

    // DELETE with owner auth. No sync manager here, so the route deletes the
    // local copy only and says so (durable: false) instead of pretending.
    const res = await deleteWithAuth(app, "instagram.profile");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      scope: "instagram.profile",
      dataPointId: expect.stringMatching(/^0x[0-9a-f]{64}$/),
      durable: false,
      steps: {
        gateway: { status: "skipped", reason: "sync-disabled" },
        storage: { status: "skipped", reason: "sync-disabled" },
        local: { status: "ok", deletedCount: 2 },
      },
      pendingBlobDeletion: false,
    });

    // Index should be empty
    expect(indexManager.countByScope("instagram.profile")).toBe(0);

    // Scope directory should not exist
    const scopeDir = buildScopeDir(dataDir, "instagram.profile");
    await expect(readdir(scopeDir)).rejects.toThrow();
  });

  it("returns 200 for nonexistent scope (idempotent)", async () => {
    const app = createApp();

    const res = await deleteWithAuth(app, "instagram.profile");
    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.steps.local).toEqual({ status: "ok", deletedCount: 0 });
  });

  it("runs the durable delete through the sync manager and writes a delete access-log entry", async () => {
    const accessLogWriter = createMockAccessLogWriter();
    const deleteScope = vi.fn(async (scope: string) => ({
      scope,
      dataPointId: "0xdp",
      durable: true,
      steps: {
        gateway: {
          status: "ok" as const,
          version: "3",
          deletedAt: "2026-08-25T10:00:00.000Z",
        },
        storage: { status: "ok" as const, blobsDeleted: 2 },
        local: { status: "ok" as const, deletedCount: 2 },
      },
      pendingBlobDeletion: false,
    }));
    const app = createApp({
      accessLogWriter,
      syncManager: { deleteScope } as unknown as SyncManager,
    });

    const res = await deleteWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    // The route hands the sync manager the seal's commit, so the mode decision
    // and the local delete happen under one lock.
    expect(deleteScope).toHaveBeenCalledWith(
      "instagram.profile",
      expect.any(Function),
    );
    expect(await res.json()).toMatchObject({
      durable: true,
      steps: { gateway: { status: "ok", version: "3" } },
    });
    expect(accessLogWriter.write).toHaveBeenCalledWith(
      expect.objectContaining({
        action: "delete",
        scope: "instagram.profile",
        grantId: "owner",
        builder: deleteOwnerWallet.address,
      }),
    );
  });

  it("still reports the deletion when the access-log write fails (the data is already gone)", async () => {
    const accessLogWriter = createMockAccessLogWriter();
    (accessLogWriter.write as ReturnType<typeof vi.fn>).mockRejectedValue(
      new Error("audit db locked"),
    );
    const app = createApp({ accessLogWriter });
    await ingestData("instagram.profile", { username: "gone" }, app);

    const res = await deleteWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({
      steps: { local: { status: "ok", deletedCount: 1 } },
    });
    expect(
      indexManager.findClosestByScope(
        "instagram.profile",
        "2099-01-01T00:00:00.000Z",
      ),
    ).toBeUndefined();
  });

  it("reports a storage failure after a gateway success instead of hiding it", async () => {
    const app = createApp({
      syncManager: {
        deleteScope: vi.fn(async (scope: string) => ({
          scope,
          dataPointId: "0xdp",
          durable: true,
          steps: {
            gateway: { status: "ok" as const, version: "3", deletedAt: null },
            storage: {
              status: "failed" as const,
              error: "vana-storage delete failed: 502",
            },
            local: { status: "ok" as const, deletedCount: 1 },
          },
          pendingBlobDeletion: true,
        })),
      } as unknown as SyncManager,
    });

    const res = await deleteWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({
      durable: true,
      pendingBlobDeletion: true,
      steps: {
        storage: {
          status: "failed",
          error: "vana-storage delete failed: 502",
        },
      },
    });
  });

  it("refuses a DELETE of a stream-sync control scope with 409: connection delete goes through the stream-sync writer (review item 2)", async () => {
    const app = createApp();
    const res = await deleteWithAuth(app, "pdpp.acme~0123456789abcdef");
    expect(res.status).toBe(409);
  });

  it("refuses a data-set DELETE with 409 USE_CONNECTOR_DELETE once the account is switched, and deletes nothing", async () => {
    let switchedNow = false;
    const app = createApp({
      accountStorageMode: {
        owner: "",
        read: () => (switchedNow ? "switched" : "unswitched"),
      },
    });
    await ingestData("instagram.profile", { version: 1 }, app);
    switchedNow = true;
    const res = await deleteWithAuth(app, "instagram.profile");
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({
      error: { code: 409, errorCode: "USE_CONNECTOR_DELETE" },
    });
    expect(indexManager.countByScope("instagram.profile")).toBe(1);
  });

  it("refuses a switched account's data-set DELETE with 409 even from a client that declares stream sync", async () => {
    let switchedNow = false;
    const app = createApp({
      accountStorageMode: {
        owner: "",
        read: () => (switchedNow ? "switched" : "unswitched"),
      },
    });
    await ingestData("instagram.profile", { version: 1 }, app);
    switchedNow = true;
    const auth = await buildWeb3SignedHeader({
      wallet: deleteOwnerWallet,
      aud: SERVER_ORIGIN,
      method: "DELETE",
      uri: "/instagram.profile",
    });
    const res = await app.request("/instagram.profile", {
      method: "DELETE",
      headers: { authorization: auth, "vana-stream-sync-client": "1" },
    });
    expect(res.status).toBe(409);
    expect(indexManager.countByScope("instagram.profile")).toBe(1);
  });

  it("deletes a data set as before while the account is not switched", async () => {
    const app = createApp({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
    });
    await ingestData("instagram.profile", { version: 1 }, app);
    const res = await deleteWithAuth(app, "instagram.profile");
    expect(res.status).toBe(200);
    expect(indexManager.countByScope("instagram.profile")).toBe(0);
  });

  it("returns 502 DELETE_TOMBSTONE_FAILED and keeps local data when the gateway tombstone fails", async () => {
    const accessLogWriter = createMockAccessLogWriter();
    const app = createApp({
      accessLogWriter,
      syncManager: {
        deleteScope: vi.fn(async (scope: string) => ({
          scope,
          dataPointId: "0xdp",
          durable: false,
          steps: {
            gateway: {
              status: "failed" as const,
              error: "Gateway error: 503 Service Unavailable",
            },
            storage: { status: "skipped" as const, reason: "gateway-failed" },
            local: { status: "skipped" as const, reason: "gateway-failed" },
          },
          pendingBlobDeletion: false,
        })),
      } as unknown as SyncManager,
    });

    const res = await deleteWithAuth(app, "instagram.profile");

    expect(res.status).toBe(502);
    const json = await res.json();
    expect(json.error.errorCode).toBe("DELETE_TOMBSTONE_FAILED");
    expect(json.error.details.result.steps.gateway.status).toBe("failed");
    expect(accessLogWriter.write).not.toHaveBeenCalled();
  });

  /** A view that owns `instagram.profile` and names one serving connection. */
  function owningView(
    withServing = true,
    serving: string[] = ["instagram:owner"],
    siblings: string[] = [],
  ): NonNullable<DataRouteDeps["legacyScopeView"]> {
    return {
      readLatest: vi.fn(),
      listingFor: vi.fn(),
      listCanonicalScopes: vi.fn(() => []),
      ownsScope: vi.fn(() => true),
      ...(withServing ? { connectionsServing: vi.fn(() => serving) } : {}),
      siblingScopes: vi.fn(() => siblings),
      verdictFor: vi.fn(() => []),
      resetTakeover: vi.fn(),
      isReset: vi.fn(() => false),
    } as unknown as NonNullable<DataRouteDeps["legacyScopeView"]>;
  }

  it("resets no connection when the gateway tombstone fails (nothing was deleted)", async () => {
    const resetConnection = vi.fn();
    const app = createApp({
      legacyScopeView: owningView(),
      resetConnection,
      syncManager: {
        deleteScope: vi.fn(async (scope: string) => ({
          scope,
          dataPointId: "0xdp",
          durable: false,
          steps: {
            gateway: { status: "failed" as const, error: "Gateway error: 503" },
            storage: { status: "skipped" as const, reason: "gateway-failed" },
            local: { status: "skipped" as const, reason: "gateway-failed" },
          },
          pendingBlobDeletion: false,
        })),
      } as unknown as SyncManager,
    });

    const res = await deleteWithAuth(app, "instagram.profile");

    expect(res.status).toBe(502);
    expect(resetConnection).not.toHaveBeenCalled();
  });

  it("answers 502 naming the sibling whose gateway tombstone failed", async () => {
    const ok = (scope: string) => ({
      scope,
      dataPointId: "0xdp",
      durable: true,
      steps: {
        gateway: { status: "ok" as const },
        storage: { status: "ok" as const },
        local: { status: "ok" as const, deletedCount: 1 },
      },
      pendingBlobDeletion: false,
    });
    const failed = (scope: string) => ({
      ...ok(scope),
      durable: false,
      steps: {
        gateway: { status: "failed" as const, error: "Gateway error: 503" },
        storage: { status: "skipped" as const, reason: "gateway-failed" },
        local: { status: "skipped" as const, reason: "gateway-failed" },
      },
    });
    const resetConnection = vi.fn();
    const deleteScope = vi.fn(
      async (
        scope: string,
        within?: (write: (hold: unknown) => unknown) => unknown,
      ) => {
        const result = scope === "instagram.posts" ? failed(scope) : ok(scope);
        return within ? within(async () => result) : result;
      },
    );
    const writer = createApp();
    await ingestData("instagram.posts", { version: 1 }, writer);
    const app = createApp({
      legacyScopeView: owningView(
        true,
        ["instagram:owner"],
        ["instagram.posts"],
      ),
      resetConnection,
      syncManager: { deleteScope } as unknown as SyncManager,
    });

    const res = await deleteWithAuth(app, "instagram.profile");

    expect(res.status).toBe(502);
    const json = await res.json();
    expect(json.error.errorCode).toBe("DELETE_TOMBSTONE_FAILED");
    expect(json.error.details.result.scope).toBe("instagram.posts");
    expect(json.error.details.deleted).toEqual(["instagram.profile"]);
    expect(json.error.message).toContain("instagram.profile already deleted");
    expect(resetConnection).toHaveBeenCalledWith("instagram:owner");
  });

  it("tries every serving connection when a reset fails, then answers 500", async () => {
    const resetConnection = vi.fn((instance: string) => {
      if (instance === "instagram:a") throw new Error("SQLITE_BUSY");
    });
    const app = createApp({
      legacyScopeView: owningView(true, ["instagram:a", "instagram:b"]),
      resetConnection,
    });
    await ingestData("instagram.profile", { version: 1 }, app);

    const res = await deleteWithAuth(app, "instagram.profile");

    expect(res.status).toBe(500);
    expect(resetConnection.mock.calls.map(([id]) => id)).toEqual([
      "instagram:a",
      "instagram:b",
    ]);
  });

  it("resets inside the delete's hold, so a switch cannot land between them", async () => {
    const open = fixedLegacyWriteSeal("unswitched");
    let held = false;
    const seal: NonNullable<DataRouteDeps["legacyWriteSeal"]> = {
      ...open,
      commit: (write) =>
        open.commit(async (hold) => {
          held = true;
          try {
            return await write(hold);
          } finally {
            held = false;
          }
        }),
    };
    const insideHold: boolean[] = [];
    const resetConnection = vi.fn(() => {
      insideHold.push(held);
    });
    const app = createApp({
      legacyWriteSeal: seal,
      legacyScopeView: owningView(),
      resetConnection,
    });
    await ingestData("instagram.profile", { version: 1 }, app);

    const res = await deleteWithAuth(app, "instagram.profile");

    expect(res.status).toBe(200);
    expect(insideHold).toEqual([true]);
  });

  it.each([true, false])(
    "decides connector ownership at delete admission (reset available: %s)",
    async (withReset) => {
      const open = fixedLegacyWriteSeal("unswitched");
      let blocking = false;
      let owned = false;
      let reachedHold!: () => void;
      const reached = new Promise<void>((resolve) => {
        reachedHold = resolve;
      });
      let resumeHold!: () => void;
      const resume = new Promise<void>((resolve) => {
        resumeHold = resolve;
      });
      const seal: NonNullable<DataRouteDeps["legacyWriteSeal"]> = {
        ...open,
        commit: async (write) => {
          if (blocking) {
            reachedHold();
            await resume;
          }
          return open.commit(write);
        },
      };
      const view = { ...owningView(), ownsScope: vi.fn(() => owned) };
      const resetConnection = vi.fn(() => {
        owned = false;
      });
      const app = createApp({
        legacyWriteSeal: seal,
        legacyScopeView: view,
        ...(withReset ? { resetConnection } : {}),
      });
      await ingestData("instagram.profile", { version: 1 }, app);
      blocking = true;

      const response = deleteWithAuth(app, "instagram.profile");
      await Promise.race([
        reached,
        response.then(() => {
          throw new Error("DELETE did not reach the hold");
        }),
      ]);
      owned = true;
      resumeHold();
      const res = await response;

      if (withReset) {
        expect(res.status).toBe(200);
        expect(resetConnection).toHaveBeenCalledWith("instagram:owner");
        expect(owned).toBe(false);
        expect(indexManager.countByScope("instagram.profile")).toBe(0);
      } else {
        expect(res.status).toBe(409);
        expect((await res.json()).error).toBe("CANONICAL_DELETE_UNSUPPORTED");
        expect(indexManager.countByScope("instagram.profile")).toBe(1);
      }
    },
  );

  it("resets nothing when the account switched before the delete took the hold", async () => {
    const resetConnection = vi.fn();
    const writer = createApp();
    await ingestData("instagram.profile", { version: 1 }, writer);
    // The handler read "unswitched"; the seal, deciding under its lock, sees
    // the switch that landed in between.
    const app = createApp({
      legacyWriteSeal: fixedLegacyWriteSeal("switched"),
      legacyScopeView: owningView(),
      resetConnection,
    });

    const res = await deleteWithAuth(app, "instagram.profile");

    expect(res.status).toBe(409);
    expect((await res.json()).error.errorCode).toBe("USE_CONNECTOR_DELETE");
    expect(resetConnection).not.toHaveBeenCalled();
    expect(indexManager.countByScope("instagram.profile")).toBe(1);
  });

  it.each([
    ["no reset seam", { withServing: true, reset: false }],
    ["no serving read", { withServing: false, reset: true }],
  ])(
    "still refuses an owned scope (409) and changes nothing with %s",
    async (_label, { withServing, reset }) => {
      const resetConnection = vi.fn();
      const app = createApp({
        legacyScopeView: owningView(withServing),
        ...(reset ? { resetConnection } : {}),
      });
      await ingestData("instagram.profile", { version: 1 }, app);

      const res = await deleteWithAuth(app, "instagram.profile");

      expect(res.status).toBe(409);
      expect((await res.json()).error).toBe("CANONICAL_DELETE_UNSUPPORTED");
      expect(indexManager.countByScope("instagram.profile")).toBe(1);
      expect(resetConnection).not.toHaveBeenCalled();
    },
  );

  it("returns 400 for invalid scope", async () => {
    const app = createApp();

    const auth = await buildWeb3SignedHeader({
      wallet: deleteOwnerWallet,
      aud: SERVER_ORIGIN,
      method: "DELETE",
      uri: "/bad",
    });
    const res = await app.request("/bad", {
      method: "DELETE",
      headers: { authorization: auth },
    });
    expect(res.status).toBe(400);

    const json = await res.json();
    expect(json.error).toBe("INVALID_SCOPE");
  });

  it("after DELETE, GET same scope returns 404", async () => {
    const grant = makeGrant({
      grantorAddress: deleteOwnerWallet.address,
    });
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(grant),
    });
    const app = createApp({ gateway });

    // Ingest data
    await ingestData("instagram.profile", { username: "test" }, app);

    // DELETE with owner auth
    const deleteRes = await deleteWithAuth(app, "instagram.profile");
    expect(deleteRes.status).toBe(200);

    // GET should be 404
    const uri = "/instagram.profile";
    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri,
      grantId: "grant-123",
    });
    const getRes = await app.request("/instagram.profile", {
      headers: { Authorization: header },
    });
    expect(getRes.status).toBe(404);
  });

  it("answers 410 DATA_DELETED (not 404) for a scope the gateway reports as deleted", async () => {
    const grant = makeGrant({ grantorAddress: deleteOwnerWallet.address });
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(grant),
    });
    const getDataPoint = vi.fn(async () => ({
      id: "0xdp",
      ownerAddress: deleteOwnerWallet.address,
      scope: "instagram.profile",
      dataHash: "0x" + "11".repeat(32),
      metadataHash: "0x" + "22".repeat(32),
      expectedVersion: "4",
      addedAt: "2026-08-25T10:00:00.000Z",
      deletedAt: "2026-08-25T10:00:00.000Z",
    }));
    const app = createApp({
      gateway,
      scopeDeletions: createScopeDeletionTracker({
        feed: { getDataPoint, listDataPointsByOwner: vi.fn() },
        serverOwner: deleteOwnerWallet.address,
      }),
    });

    const header = await buildWeb3SignedHeader({
      wallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/instagram.profile",
      grantId: "grant-123",
    });
    const getRes = await app.request("/instagram.profile", {
      headers: { Authorization: header },
    });

    expect(getRes.status).toBe(410);
    expect(getRes.headers.get("cache-control")).toBe("no-store");
    const json = await getRes.json();
    expect(json.error.errorCode).toBe("DATA_DELETED");
    expect(json.error.details).toMatchObject({
      scope: "instagram.profile",
      deletedAt: "2026-08-25T10:00:00.000Z",
    });
    expect(getDataPoint).toHaveBeenCalledWith({
      ownerAddress: deleteOwnerWallet.address,
      scope: "instagram.profile",
    });
  });

  describe("reads of a scope another replica deleted", () => {
    const grant = () =>
      makeGrant({ grantorAddress: deleteOwnerWallet.address });

    function tombstoneFeed(deletedAt: string | null) {
      const getDataPoint = vi.fn(async () => ({
        id: "0xdp",
        ownerAddress: deleteOwnerWallet.address,
        scope: "instagram.profile",
        dataHash: "0x" + "11".repeat(32),
        metadataHash: "0x" + "22".repeat(32),
        expectedVersion: "4",
        addedAt: "2026-08-25T10:00:00.000Z",
        deletedAt,
      }));
      return { getDataPoint, listDataPointsByOwner: vi.fn() };
    }

    async function getAsBuilder(app: ReturnType<typeof dataRoutes>) {
      const header = await buildWeb3SignedHeader({
        wallet,
        aud: SERVER_ORIGIN,
        method: "GET",
        uri: "/instagram.profile",
        grantId: "grant-123",
      });
      return app.request("/instagram.profile", {
        headers: { Authorization: header },
      });
    }

    it("refuses a stale local copy when the gateway holds a tombstone that covers it", async () => {
      // The local envelope exists and was ingested before this replica knew
      // of any tombstone (no re-add marker); the registry now says deleted.
      const feed = tombstoneFeed("2099-01-01T00:00:00.000Z");
      const app = createApp({
        gateway: createMockGateway({
          getGrant: vi.fn().mockResolvedValue(grant()),
        }),
        scopeDeletions: createScopeDeletionTracker({
          feed,
          serverOwner: deleteOwnerWallet.address,
        }),
      });
      await ingestData("instagram.profile", { username: "stale" }, createApp());
      expect(
        indexManager.findClosestByScope(
          "instagram.profile",
          "2099-01-01T00:00:00.000Z",
        ),
      ).toBeDefined();

      const first = await getAsBuilder(app);
      expect(first.status).toBe(410);
      const json = await first.json();
      expect(json.error.errorCode).toBe("DATA_DELETED");
      expect(json.error.details).toMatchObject({
        scope: "instagram.profile",
        deletedAt: "2099-01-01T00:00:00.000Z",
      });
      // The read does not touch the local copy; sync reconciles it.
      expect(
        indexManager.findClosestByScope(
          "instagram.profile",
          "2099-01-01T00:00:00.000Z",
        ),
      ).toBeDefined();

      // The verdict is remembered: a second read costs no gateway lookup.
      const second = await getAsBuilder(app);
      expect(second.status).toBe(410);
      expect(feed.getDataPoint).toHaveBeenCalledTimes(1);
    });

    it("refuses a stale local copy the sync feed reported deleted, with no gateway lookup at all", async () => {
      const feed = tombstoneFeed(null);
      const tracker = createScopeDeletionTracker({
        feed,
        serverOwner: deleteOwnerWallet.address,
      });
      const app = createApp({
        gateway: createMockGateway({
          getGrant: vi.fn().mockResolvedValue(grant()),
        }),
        scopeDeletions: tracker,
      });
      await ingestData("instagram.profile", { username: "stale" }, createApp());
      // What the download worker records when it lists the tombstone.
      tracker.markDeleted("instagram.profile", {
        deletedAt: "2099-01-01T00:00:00.000Z",
        version: "4",
      });

      const res = await getAsBuilder(app);

      expect(res.status).toBe(410);
      expect(feed.getDataPoint).not.toHaveBeenCalled();
    });

    it("serves a local re-add ingested on top of the tombstone", async () => {
      const feed = tombstoneFeed("2020-01-01T00:00:00.000Z");
      const app = createApp({
        gateway: createMockGateway({
          getGrant: vi.fn().mockResolvedValue(grant()),
        }),
        scopeDeletions: createScopeDeletionTracker({
          feed,
          serverOwner: deleteOwnerWallet.address,
        }),
      });
      // Ingest learns of tombstone 4 and stamps the row as a re-add on top
      // of it; the read then serves it although the scope is tombstoned.
      await ingestData("instagram.profile", { username: "re-added" }, app);
      expect(
        indexManager.findClosestByScope(
          "instagram.profile",
          "2099-01-01T00:00:00.000Z",
        ),
      ).toMatchObject({ afterTombstoneVersion: 4, dataPointId: null });

      const res = await getAsBuilder(app);

      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({
        data: { username: "re-added" },
      });
    });

    it("refuses a local copy ingested before the tombstone was known, whatever the clocks say", async () => {
      // Ingested while the feed showed nothing (deletion not yet visible),
      // then a tombstone with a deletedAt far in the past: a clock-ahead
      // replica must still not serve the pre-deletion copy.
      const feed = tombstoneFeed("2000-01-01T00:00:00.000Z");
      feed.getDataPoint.mockResolvedValueOnce(null);
      const app = createApp({
        gateway: createMockGateway({
          getGrant: vi.fn().mockResolvedValue(grant()),
        }),
        scopeDeletions: createScopeDeletionTracker({
          feed,
          serverOwner: deleteOwnerWallet.address,
          maxStalenessMs: 0,
        }),
      });
      await ingestData("instagram.profile", { username: "stale" }, app);

      const res = await getAsBuilder(app);

      expect(res.status).toBe(410);
    });

    it("hides a tombstoned scope from the versions and scope listings, and 410s the versions of a fully covered scope", async () => {
      const feed = tombstoneFeed(null);
      const tracker = createScopeDeletionTracker({
        feed,
        serverOwner: deleteOwnerWallet.address,
      });
      const app = createApp({
        gateway: createMockGateway({
          getGrant: vi.fn().mockResolvedValue(grant()),
        }),
        scopeDeletions: tracker,
      });
      await ingestData("instagram.profile", { username: "stale" }, createApp());
      await ingestData("instagram.media", { count: 1 }, createApp());
      tracker.markDeleted("instagram.profile", {
        deletedAt: "2099-01-01T00:00:00.000Z",
        version: "4",
      });

      const listHeader = await buildWeb3SignedHeader({
        wallet,
        aud: SERVER_ORIGIN,
        method: "GET",
        uri: "/",
        grantId: "grant-123",
      });
      const list = await app.request("/", {
        headers: { Authorization: listHeader },
      });
      expect(list.status).toBe(200);
      expect(await list.json()).toMatchObject({
        scopes: [{ scope: "instagram.media" }],
        total: 1,
      });

      const versionsHeader = await buildWeb3SignedHeader({
        wallet,
        aud: SERVER_ORIGIN,
        method: "GET",
        uri: "/instagram.profile/versions",
        grantId: "grant-123",
      });
      const versions = await app.request("/instagram.profile/versions", {
        headers: { Authorization: versionsHeader },
      });
      expect(versions.status).toBe(410);
      expect(versions.headers.get("cache-control")).toBe("no-store");
      expect((await versions.json()).error.errorCode).toBe("DATA_DELETED");
    });

    it("lists only the re-add versions of a tombstoned scope", async () => {
      const feed = tombstoneFeed("2020-01-01T00:00:00.000Z");
      const tracker = createScopeDeletionTracker({
        feed,
        serverOwner: deleteOwnerWallet.address,
      });
      const app = createApp({
        gateway: createMockGateway({
          getGrant: vi.fn().mockResolvedValue(grant()),
        }),
        scopeDeletions: tracker,
      });
      // One stale copy (no marker), then a re-add stamped through ingest.
      await ingestData("instagram.profile", { username: "stale" }, createApp());
      // collectedAt has second granularity; keep the two versions apart.
      await new Promise((resolve) => setTimeout(resolve, 1100));
      const reAdd = (await ingestData(
        "instagram.profile",
        { username: "re-added" },
        app,
      )) as { collectedAt: string };

      const versionsHeader = await buildWeb3SignedHeader({
        wallet,
        aud: SERVER_ORIGIN,
        method: "GET",
        uri: "/instagram.profile/versions",
        grantId: "grant-123",
      });
      const versions = await app.request("/instagram.profile/versions", {
        headers: { Authorization: versionsHeader },
      });
      expect(versions.status).toBe(200);
      expect(await versions.json()).toMatchObject({
        versions: [{ collectedAt: reAdd.collectedAt }],
        total: 1,
      });

      const listHeader = await buildWeb3SignedHeader({
        wallet,
        aud: SERVER_ORIGIN,
        method: "GET",
        uri: "/",
        grantId: "grant-123",
      });
      const list = await app.request("/", {
        headers: { Authorization: listHeader },
      });
      expect(await list.json()).toMatchObject({
        scopes: [{ scope: "instagram.profile" }],
        total: 1,
      });
    });

    it("trusts the local index without a lookup while the sync feed is fresh", async () => {
      const feed = tombstoneFeed("2099-01-01T00:00:00.000Z");
      const tracker = createScopeDeletionTracker({
        feed,
        serverOwner: deleteOwnerWallet.address,
      });
      const app = createApp({
        gateway: createMockGateway({
          getGrant: vi.fn().mockResolvedValue(grant()),
        }),
        scopeDeletions: tracker,
      });
      await ingestData("instagram.profile", { username: "fresh" }, createApp());
      // A complete feed pass just happened and listed no tombstone for it.
      tracker.noteFeedSynced();

      const res = await getAsBuilder(app);

      expect(res.status).toBe(200);
      expect(feed.getDataPoint).not.toHaveBeenCalled();
    });

    it("serves the local copy from last known state when the gateway is unreachable", async () => {
      const getDataPoint = vi.fn(async () => {
        throw new Error("ECONNREFUSED");
      });
      const app = createApp({
        gateway: createMockGateway({
          getGrant: vi.fn().mockResolvedValue(grant()),
        }),
        scopeDeletions: createScopeDeletionTracker({
          feed: { getDataPoint, listDataPointsByOwner: vi.fn() },
          serverOwner: deleteOwnerWallet.address,
        }),
      });
      await ingestData(
        "instagram.profile",
        { username: "offline" },
        createApp(),
      );

      const res = await getAsBuilder(app);

      expect(res.status).toBe(200);
      expect(getDataPoint).toHaveBeenCalledTimes(1);
    });

    it("answers 404, not 410, for a scope the gateway has never seen", async () => {
      const getDataPoint = vi.fn(async () => null);
      const app = createApp({
        gateway: createMockGateway({
          getGrant: vi.fn().mockResolvedValue(grant()),
        }),
        scopeDeletions: createScopeDeletionTracker({
          feed: { getDataPoint, listDataPointsByOwner: vi.fn() },
          serverOwner: deleteOwnerWallet.address,
        }),
      });

      const res = await getAsBuilder(app);

      expect(res.status).toBe(404);
      expect(getDataPoint).toHaveBeenCalledTimes(1);
    });
  });

  it("returns 401 without owner authorization and deletes nothing", async () => {
    const syncManager = {
      trigger: vi.fn(),
      deleteScope: vi.fn(),
    } as unknown as SyncManager;
    const app = createApp({ syncManager });
    await ingestData("instagram.profile", { username: "keep" }, app);

    const res = await app.request("/instagram.profile", { method: "DELETE" });

    expect(res.status).toBe(401);
    expect(syncManager.deleteScope).not.toHaveBeenCalled();
    expect(
      indexManager.findClosestByScope(
        "instagram.profile",
        "2099-01-01T00:00:00.000Z",
      ),
    ).toBeDefined();
  });

  it("after DELETE, can re-create with POST", async () => {
    const app = createApp();

    // Ingest, delete, re-ingest
    await ingestData("instagram.profile", { version: 1 }, app);

    const deleteRes = await deleteWithAuth(app, "instagram.profile");
    expect(deleteRes.status).toBe(200);

    const res = await postWithOwnerAuth(
      app,
      "instagram.profile",
      {
        version: 2,
      },
      {
        wallet: deleteOwnerWallet,
      },
    );
    expect(res.status).toBe(201);

    const json = await res.json();
    expect(json.scope).toBe("instagram.profile");
    expect(json.status).toBe("stored");

    // Index should have 1 entry
    expect(indexManager.countByScope("instagram.profile")).toBe(1);
  });
});

describe("X402 payment on GET /v1/data/:scope", () => {
  // End-to-end exercise of the X402 dispatch wired into the GET handler:
  // missing X-PAYMENT → 402 challenge; valid X-PAYMENT → forward to gateway
  // via global fetch (stubbed) → on 2xx serve data, on 409/400 fresh
  // challenge, on 402 relay verbatim.
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let indexManager: IndexManager;
  let cleanup: () => void;

  const builderWallet = createTestWallet(0);
  const ownerForX402 = createTestWallet(9);
  const serverAccount = privateKeyToAccount(
    ("0x" + "33".repeat(32)) as `0x${string}`,
  );

  const gatewayConfig: DataPortabilityGatewayConfig = {
    chainId: 14800,
    contracts: {
      dataRegistry: "0x0000000000000000000000000000000000000001",
      dataPortabilityPermissions: "0x0000000000000000000000000000000000000002",
      dataPortabilityServer: "0x0000000000000000000000000000000000000003",
      dataPortabilityGrantees: "0x0000000000000000000000000000000000000004",
      dataPortabilityEscrow: "0x0000000000000000000000000000000000000005",
      feeRegistry: "0x0000000000000000000000000000000000000006",
    },
  };

  // grant.granteeId must match the builder mock's `id` for the data-read
  // policy's signer-vs-granteeId cross-check.
  const GRANT_FOR_X402 = "0x" + "11".repeat(32);

  function paidGrant(): GatewayGrantResponse {
    return {
      id: GRANT_FOR_X402 as `0x${string}`,
      grantorAddress: ownerForX402.address,
      granteeId: BUILDER_ID as `0x${string}`,
      scopes: ["instagram.*"],
      status: "confirmed",
      addedAt: "2026-01-21T10:00:00.000Z",
      expiresAt: null,
      expired: false,
      revokedAt: null,
      revocationSignature: null,
      paymentStatus: "pending",
      paidAt: null,
      paidBy: null,
      grantVersion: "1",
      settleTxHash: null,
      settleSubmittedAt: null,
      revocationTxHash: null,
      revocationSubmittedAt: null,
      fee: {
        asset: "0x0000000000000000000000000000000000000000",
        registrationFee: "10000000000000000",
        dataAccessFee: "1000000000000000",
        totalDue: "11000000000000000",
      },
    };
  }

  function createX402App(overrides: Partial<DataRouteDeps> = {}) {
    const grant = paidGrant();
    const gateway = createMockGateway({
      getGrant: vi.fn().mockResolvedValue(grant),
    });
    return dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerForX402.address,
      gateway,
      gatewayConfig,
      gatewayUrl: "https://gateway.test",
      paymentEnabled: true,
      serverAddress: serverAccount.address,
      // Mock signer that returns a recoverable accessRecord signature so the
      // challenge embeds one when entry.dataPointId is non-null.
      serverSigner: {
        async signFileRegistration() {
          return ("0x" + "aa".repeat(65)) as `0x${string}`;
        },
        async signGrantRegistration() {
          return ("0x" + "aa".repeat(65)) as `0x${string}`;
        },
        async signGrantRevocation() {
          return ("0x" + "aa".repeat(65)) as `0x${string}`;
        },
        async signAddData() {
          return ("0x" + "aa".repeat(65)) as `0x${string}`;
        },
        async signRecordDataAccess(msg) {
          return serverAccount.signTypedData({
            domain: {
              name: "Vana Data Portability",
              version: "1",
              chainId: gatewayConfig.chainId,
              verifyingContract: gatewayConfig.contracts
                .dataRegistry as `0x${string}`,
            },
            types: RECORD_DATA_ACCESS_TYPES,
            primaryType: "RecordDataAccess",
            message: msg,
          });
        },
      },
      accessLogWriter: createMockAccessLogWriter(),
      ...overrides,
    });
  }

  async function ingest(
    app: ReturnType<typeof dataRoutes>,
    scope: string,
    body: Record<string, unknown>,
  ) {
    const bodyStr = JSON.stringify(body);
    const auth = await buildWeb3SignedHeader({
      wallet: ownerForX402,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: `/${scope}`,
      bodyHash: `sha256:${await import("node:crypto").then((c) =>
        c.createHash("sha256").update(bodyStr).digest("hex"),
      )}`,
    });
    return app.request(`/${scope}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: auth },
      body: bodyStr,
    });
  }

  async function getNoPayment(
    app: ReturnType<typeof dataRoutes>,
    scope: string,
  ) {
    const auth = await buildWeb3SignedHeader({
      wallet: builderWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: `/${scope}`,
      grantId: GRANT_FOR_X402,
    });
    return app.request(`/${scope}`, {
      headers: { Authorization: auth },
    });
  }

  async function getWithPayment(
    app: ReturnType<typeof dataRoutes>,
    scope: string,
    paymentHeader: string,
  ) {
    const auth = await buildWeb3SignedHeader({
      wallet: builderWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: `/${scope}`,
      grantId: GRANT_FOR_X402,
    });
    return app.request(`/${scope}`, {
      headers: { Authorization: auth, "X-PAYMENT": paymentHeader },
    });
  }

  async function signedXPayment(opts?: {
    paymentNonce?: bigint;
    amountOverride?: string;
  }) {
    const nonce = opts?.paymentNonce ?? nextPaymentNonce();
    const amount = opts?.amountOverride ?? "11000000000000000";
    const message = {
      payerAddress: builderWallet.address,
      opType: "grant" as const,
      opId: GRANT_FOR_X402 as `0x${string}`,
      asset: "0x0000000000000000000000000000000000000000" as `0x${string}`,
      amount: BigInt(amount),
      paymentNonce: nonce,
    };
    const signature = await builderWallet.signTypedData({
      domain: escrowPaymentDomain(gatewayConfig),
      types: GENERIC_PAYMENT_TYPES,
      primaryType: "GenericPayment",
      message,
    });
    return encodePaymentHeader({
      x402Version: 1,
      scheme: "vana-escrow-grant",
      network: `vana:${gatewayConfig.chainId}`,
      payload: {
        message: {
          payerAddress: message.payerAddress,
          opType: message.opType,
          opId: message.opId,
          asset: message.asset,
          amount,
          paymentNonce: nonce.toString(),
        },
        signature,
      },
    });
  }

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "x402-test-"));
    hierarchyOptions = { dataDir };
    const db = initializeDatabase(":memory:");
    indexManager = createIndexManager(db);
    cleanup = () => {
      indexManager.close();
    };
  });

  afterEach(async () => {
    cleanup();
    await rm(dataDir, { recursive: true, force: true });
    vi.unstubAllGlobals();
  });

  it("waives only the same-Account app fee without granting the owner view", async () => {
    const app = createX402App({
      ownAppAccountUrl: "https://account-dev.vana.org",
    });
    const fetch = vi.fn(async () =>
      Response.json({
        object: "own_app_read_eligibility",
        appAddress: builderWallet.address.toLowerCase(),
        dataOwner: ownerForX402.address.toLowerCase(),
        network: "moksha",
        eligibility: "eligible",
      }),
    );
    vi.stubGlobal("fetch", fetch);
    await ingest(app, "instagram.profile", { username: "own-data" });
    const response = await getNoPayment(app, "instagram.profile");
    expect(response.status).toBe(200);
    expect(response.headers.get("X-Vana-Payment-Exemption")).toBe("own-app");
    expect(response.headers.get("X-PAYMENT-RESPONSE")).toBeNull();
    expect(await response.json()).toMatchObject({
      data: { username: "own-data" },
    });
    const storedUri = "/instagram.profile?view=stored";
    const storedAuth = await buildWeb3SignedHeader({
      wallet: builderWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/instagram.profile",
      grantId: GRANT_FOR_X402,
    });
    const stored = await app.request(storedUri, {
      headers: { Authorization: storedAuth },
    });
    expect(stored.status).toBe(403);
    expect(await stored.json()).toMatchObject({
      error: { errorCode: "FORBIDDEN" },
    });
    expect(
      fetch.mock.calls.every(([url]) =>
        String(url).startsWith(
          "https://account-dev.vana.org/api/v1/apps/own-data-read-eligibility?",
        ),
      ),
    ).toBe(true);
  });

  it.each([
    ["not_eligible", 402],
    ["unavailable", 503],
    ["wrong-owner", 503],
    ["wrong-network", 503],
    ["array-eligibility", 503],
    ["redirect", 503],
  ])(
    "keeps payment enforcement or fails closed for Account evidence %s",
    async (evidence, status) => {
      const app = createX402App({
        ownAppAccountUrl: "https://account-dev.vana.org",
      });
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => {
          if (evidence === "redirect")
            return new Response(null, { status: 302 });
          return Response.json(
            {
              object: "own_app_read_eligibility",
              appAddress: builderWallet.address.toLowerCase(),
              dataOwner:
                evidence === "wrong-owner"
                  ? builderWallet.address.toLowerCase()
                  : ownerForX402.address.toLowerCase(),
              network: evidence === "wrong-network" ? "mainnet" : "moksha",
              eligibility:
                evidence === "array-eligibility"
                  ? ["eligible"]
                  : evidence === "not_eligible"
                    ? evidence
                    : evidence === "unavailable"
                      ? evidence
                      : "eligible",
            },
            { status: evidence === "unavailable" ? 503 : 200 },
          );
        }),
      );
      await ingest(app, "instagram.profile", { username: "protected" });
      const response = await getNoPayment(app, "instagram.profile");
      expect(response.status).toBe(status);
      expect(response.headers.get("X-Vana-Payment-Exemption")).toBeNull();
      const body = await response.json();
      if (status === 402)
        expect(body.accepts[0].amount).toBe("11000000000000000");
      else expect(body.error.errorCode).toBe("OWN_APP_ELIGIBILITY_UNAVAILABLE");
    },
  );

  it("still refuses a revoked grant before looking up an own-app exemption", async () => {
    const app = createX402App({
      ownAppAccountUrl: "https://account-dev.vana.org",
      gateway: createMockGateway({
        getGrant: vi.fn().mockResolvedValue({
          ...paidGrant(),
          revokedAt: "2026-10-29T00:00:00Z",
        }),
      }),
    });
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const response = await getNoPayment(app, "instagram.profile");
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({
      error: { errorCode: "GRANT_REVOKED" },
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("answers 410 for a deleted scope before issuing any payment challenge", async () => {
    // Deletion is checked ahead of the x402 cycle so a builder is never
    // charged (or even challenged) for data the owner deleted.
    const tracker = createScopeDeletionTracker({
      serverOwner: ownerForX402.address,
    });
    const app = createX402App({ scopeDeletions: tracker });
    const ingestRes = await ingest(app, "instagram.profile", {
      username: "gone",
    });
    expect(ingestRes.status).toBe(201);
    tracker.markDeleted("instagram.profile", {
      deletedAt: "2099-01-01T00:00:00.000Z",
      version: "4",
    });
    const gatewayFetch = vi.fn();
    vi.stubGlobal("fetch", gatewayFetch);

    const noPayment = await getNoPayment(app, "instagram.profile");
    expect(noPayment.status).toBe(410);

    const paid = await getWithPayment(
      app,
      "instagram.profile",
      await signedXPayment(),
    );
    expect(paid.status).toBe(410);
    expect(gatewayFetch).not.toHaveBeenCalled();
  });

  it("returns 402 with a fresh challenge when X-PAYMENT is absent", async () => {
    const app = createX402App();
    const ingestRes = await ingest(app, "instagram.profile", {
      username: "test",
    });
    expect(ingestRes.status).toBe(201);

    const res = await getNoPayment(app, "instagram.profile");
    expect(res.status).toBe(402);
    const body = await res.json();
    expect(body.x402Version).toBe(1);
    expect(body.error).toBe("PAYMENT_REQUIRED");
    expect(body.accepts).toHaveLength(1);
    expect(body.accepts[0].scheme).toBe("vana-escrow-grant");
    expect(body.accepts[0].amount).toBe("11000000000000000");
    expect(body.accepts[0].message.payerAddress.toLowerCase()).toBe(
      builderWallet.address.toLowerCase(),
    );
  });

  it("serves data when X-PAYMENT is valid AND gateway accepts the forwarded payment", async () => {
    const gatewayFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          success: true,
          breakdown: {
            registrationFee: "10000000000000000",
            dataAccessFee: "1000000000000000",
            registrationPaid: true,
          },
          paidAt: "2026-01-21T10:00:05Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", gatewayFetch);

    const app = createX402App();
    await ingest(app, "instagram.profile", { username: "test" });
    const paymentHeader = await signedXPayment();

    const res = await getWithPayment(app, "instagram.profile", paymentHeader);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.data).toEqual({ username: "test" });
    expect(gatewayFetch).toHaveBeenCalledTimes(1);
    expect(gatewayFetch.mock.calls[0][0]).toBe(
      "https://gateway.test/v1/escrow/pay",
    );
  });

  it("returns 402 with a fresh challenge when gateway rejects with 409 (replay/race)", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            success: false,
            error: "paymentNonce already used",
          }),
          { status: 409, headers: { "Content-Type": "application/json" } },
        ),
      ),
    );

    const app = createX402App();
    await ingest(app, "instagram.profile", { username: "test" });

    const res = await getWithPayment(
      app,
      "instagram.profile",
      await signedXPayment(),
    );
    expect(res.status).toBe(402);
    const body = await res.json();
    expect(body.x402Version).toBe(1);
    expect(body.error).toBe("PAYMENT_REQUIRED");
  });

  it("charges a paid read of a stream view exactly as a paid read of a legacy file", async () => {
    // A legacy file and a stream view serve the same records under two names
    // the grant covers. A builder pays for each the same way: one challenge,
    // the same price, one gateway payment, the same records. The access
    // record binds the registered data point each body comes from.
    const records = [
      { id: "p1", caption: "first" },
      { id: "p2", caption: "second" },
    ];
    const physical = "pdpp.meta~0123456789abcdef.posts";
    const dataPointId = (scope: string) =>
      keccak256(
        encodeAbiParameters(
          [
            { name: "ownerAddress", type: "address" },
            { name: "scope", type: "string" },
          ],
          [ownerForX402.address.toLowerCase() as `0x${string}`, scope],
        ),
      );
    const resolves: string[] = [];
    const streamSyncRead: StreamSyncReadPort = {
      async resolve(input) {
        resolves.push(input.scope);
        if (input.scope !== "instagram.posts") return { kind: "pass" };
        return {
          kind: "view",
          connector: "meta",
          ns: "0123456789abcdef",
          cursor: "pinned",
          served: { scope: physical, version: 7 },
          body: new Response(
            JSON.stringify({
              version: "1.0",
              scope: "instagram.posts",
              collectedAt: "2026-11-01T00:00:00.000Z",
              data: { records },
            }),
          ).body!,
        };
      },
    };
    const payResponse = {
      success: true,
      breakdown: {
        registrationFee: "10000000000000000",
        dataAccessFee: "1000000000000000",
        registrationPaid: true,
      },
      paidAt: "2026-01-21T10:00:05Z",
    };
    const gatewayFetch = vi.fn(
      async (_url: string, _init?: RequestInit) =>
        new Response(JSON.stringify(payResponse), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", gatewayFetch);

    let mode: "unswitched" | "switched" = "unswitched";
    const app = createX402App({
      streamSyncRead,
      accountStorageMode: { owner: ownerForX402.address, read: () => mode },
    });
    expect(
      (await ingest(app, "instagram.saved_items", { records })).status,
    ).toBe(201);
    const entry = indexManager.findLatestByScope("instagram.saved_items")!;
    indexManager.updateDataPointId(
      entry.path,
      dataPointId("instagram.saved_items"),
    );

    const payFor = async (scope: string) => {
      const challenge = await getNoPayment(app, scope);
      expect(challenge.status, scope).toBe(402);
      const accept = (await challenge.json()).accepts[0];
      const message = {
        ...accept.message,
        amount: BigInt(accept.message.amount),
        paymentNonce: BigInt(accept.message.paymentNonce),
      };
      const signature = await builderWallet.signTypedData({
        domain: escrowPaymentDomain(gatewayConfig),
        types: GENERIC_PAYMENT_TYPES,
        primaryType: "GenericPayment",
        message,
      });
      const paid = await getWithPayment(
        app,
        scope,
        encodePaymentHeader({
          x402Version: 1,
          scheme: "vana-escrow-grant",
          network: accept.network,
          payload: {
            message: accept.message,
            signature,
            accessRecord: accept.accessRecord,
          },
        }),
      );
      return {
        accept,
        status: paid.status,
        paymentResponse: paid.headers.get("X-PAYMENT-RESPONSE"),
        body: await paid.json(),
      };
    };
    const legacy = await payFor("instagram.saved_items");
    mode = "switched";
    const view = await payFor("instagram.posts");

    const comparable = (accept: Record<string, any>) => ({
      ...accept,
      expiresAt: typeof accept.expiresAt,
      message: { ...accept.message, paymentNonce: "fresh" },
      accessRecord: Object.keys(accept.accessRecord).sort(),
    });
    expect(comparable(view.accept)).toEqual(comparable(legacy.accept));
    expect(view.accept.amount).toBe("11000000000000000");
    expect(legacy.accept.accessRecord.dataPointId).toBe(
      dataPointId("instagram.saved_items"),
    );
    expect(view.accept.accessRecord).toMatchObject({
      dataPointId: dataPointId(physical),
      version: "7",
      accessor: builderWallet.address,
    });

    expect(view.status).toBe(200);
    expect(legacy.status).toBe(200);
    expect(view.body.data).toEqual(legacy.body.data);
    expect(view.paymentResponse).toBe(legacy.paymentResponse);
    expect(view.paymentResponse).not.toBeNull();
    expect(gatewayFetch).toHaveBeenCalledTimes(2);
    const forwarded = gatewayFetch.mock.calls.map(([, init]) =>
      JSON.parse(String(init?.body)),
    );
    expect(Object.keys(forwarded[1]).sort()).toEqual(
      Object.keys(forwarded[0]).sort(),
    );
    expect(forwarded[1].accessRecord.dataPointId).toBe(dataPointId(physical));
  });

  it("relays gateway 402 (insufficient balance) verbatim", async () => {
    const gatewayErrorBody = {
      success: false,
      error: "Insufficient finalized balance for this payment",
      asset: "0x0000000000000000000000000000000000000000",
      amount: "11000000000000000",
      finalizedBalance: "0",
      alreadyAuthorized: "0",
      available: "0",
    };
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify(gatewayErrorBody), {
          status: 402,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    const app = createX402App();
    await ingest(app, "instagram.profile", { username: "test" });

    const res = await getWithPayment(
      app,
      "instagram.profile",
      await signedXPayment(),
    );
    expect(res.status).toBe(402);
    const body = await res.json();
    // The relayed gateway body has NO x402Version field — that's the
    // discriminator builders use to distinguish "insufficient balance"
    // from "you need to sign a payment".
    expect(body.x402Version).toBeUndefined();
    expect(body.error).toContain("Insufficient");
    expect(body.finalizedBalance).toBe("0");
  });

  it("returns 402 with a fresh challenge for a malformed X-PAYMENT", async () => {
    const app = createX402App();
    await ingest(app, "instagram.profile", { username: "test" });

    const res = await getWithPayment(
      app,
      "instagram.profile",
      "not-base64-???",
    );
    expect(res.status).toBe(402);
    const body = await res.json();
    expect(body.x402Version).toBe(1);
  });
});
