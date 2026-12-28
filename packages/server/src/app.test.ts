import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createApp } from "./app.js";
import { MissingAuthError } from "@opendatalabs/personal-server-ts-core/errors";
import { initializeDatabase } from "./storage/index-schema.js";
import {
  createIndexManager,
  type IndexManager,
} from "./storage/index-manager.js";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import type { AccessLogReader } from "@opendatalabs/personal-server-ts-core/logging/access-reader";
import {
  createTestWallet,
  buildWeb3SignedHeader,
  fixedModeAuthority,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import {
  createScopeDeletionTracker,
  type SyncManager,
} from "@opendatalabs/personal-server-ts-core/sync";
import {
  approveMcpConnection,
  createInMemoryMcpConnectionStore,
  createMcpConnection,
} from "@opendatalabs/personal-server-ts-core/mcp";
import type { ServerSigner } from "@opendatalabs/personal-server-ts-core/signing";
import pino from "pino";
import type { TokenStore } from "./token-store.js";
import { WRITE_SIGNATURE_HEADER } from "@opendatalabs/personal-server-ts-core/write";
import {
  createMemoryModeRecordStore,
  createModeAuthority,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";

const SERVER_ORIGIN = "http://localhost:8080";
const ownerWallet = createTestWallet(0);
const nonOwnerWallet = createTestWallet(1);
const CONTROL_PLANE_TOKEN = "vana_ps_control_plane";

function createMockSyncManager(): SyncManager {
  return {
    start: vi.fn(),
    stop: vi.fn().mockResolvedValue(undefined),
    trigger: vi.fn().mockResolvedValue(undefined),
    getStatus: vi.fn().mockReturnValue({
      enabled: true,
      running: true,
      syncing: false,
      lastSync: null,
      lastProcessedTimestamp: null,
      pendingFiles: 0,
      errors: [],
    }),
    notifyNewData: vi.fn(),
    running: true,
  };
}

function createMockGateway(): GatewayClient {
  return {
    isRegisteredBuilder: vi.fn().mockResolvedValue(true),
    getBuilder: vi.fn().mockResolvedValue(null),
    getGrant: vi.fn().mockResolvedValue(null),
    listGrantsByUser: vi.fn().mockResolvedValue([]),
    getSchemaForScope: vi.fn().mockResolvedValue({
      id: "0xschema1",
      ownerAddress: "0xOwner",
      name: "test.scope",
      definitionUrl: "https://ipfs.io/ipfs/QmTestSchema",
      scope: "test.scope",
      addedAt: "2026-01-21T10:00:00.000Z",
    }),
    getServer: vi.fn().mockResolvedValue(null),
    registerServer: vi.fn().mockResolvedValue({ alreadyRegistered: false }),
    getFile: vi.fn().mockResolvedValue(null),
    listFilesSince: vi.fn().mockResolvedValue({ files: [], cursor: null }),
    getSchema: vi.fn().mockResolvedValue(null),
    registerFile: vi.fn().mockResolvedValue({}),
    createGrant: vi.fn().mockResolvedValue({}),
    revokeGrant: vi.fn().mockResolvedValue(undefined),
  };
}

function createMockAccessLogWriter(): AccessLogWriter {
  return {
    write: vi.fn().mockResolvedValue(undefined),
  };
}

function createMockAccessLogReader(): AccessLogReader {
  return {
    read: vi.fn().mockResolvedValue({
      logs: [],
      total: 0,
      limit: 50,
      offset: 0,
    }),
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

async function switchedModeAuthority(owner: string) {
  const authority = createModeAuthority({
    store: createMemoryModeRecordStore(),
    onWarning: () => undefined,
  });
  await authority.ready;
  await authority.submitEvidence({ owner, state: "on" });
  return authority;
}

describe("createApp", () => {
  let tempDir: string;
  let indexManager: IndexManager;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "app-test-"));
    const db = initializeDatabase(":memory:");
    indexManager = createIndexManager(db);
  });

  afterEach(async () => {
    indexManager.close();
    await rm(tempDir, { recursive: true, force: true });
  });

  function makeApp(overrides: Partial<Parameters<typeof createApp>[0]> = {}) {
    const logger = pino({ level: "silent" });
    return createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger,
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      ...overrides,
    });
  }

  it("refuses an MCP read of a scope once the owner's deletion is known", async () => {
    const scope = "instagram.profile";
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-1", scopes: [scope] }],
      },
      { store },
    );
    const gateway = createMockGateway();
    vi.mocked(gateway.getBuilder).mockResolvedValue({
      id: created.granteeAddress,
      ownerAddress: ownerWallet.address,
      granteeAddress: created.granteeAddress,
      publicKey: "0x04",
      appUrl: "https://claude.test",
      addedAt: "2026-01-21T10:00:00.000Z",
    });
    vi.mocked(gateway.getGrant).mockResolvedValue({
      id: "grant-1",
      grantorAddress: ownerWallet.address,
      granteeId: created.granteeAddress,
      scopes: [scope],
      status: "confirmed",
      addedAt: "2026-01-21T10:00:00.000Z",
      expiresAt: null,
      revokedAt: null,
      revocationSignature: null,
      paymentStatus: "paid",
      grantVersion: "1",
    } as never);
    const tracker = createScopeDeletionTracker({
      serverOwner: ownerWallet.address,
    });
    const app = makeApp({
      gateway,
      mcpConnectionStore: store,
      scopeDeletions: tracker,
    });
    const body = JSON.stringify({ username: "stale" });
    const saved = await app.request(`/v1/data/${scope}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: await buildWeb3SignedHeader({
          wallet: ownerWallet,
          aud: SERVER_ORIGIN,
          method: "POST",
          uri: `/v1/data/${scope}`,
          body: new TextEncoder().encode(body),
        }),
      },
      body,
    });
    expect(saved.status).toBe(201);
    const read = async () => {
      const res = await app.request(`/mcp/${created.connectionToken}`, {
        method: "POST",
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "1",
          method: "tools/call",
          params: { name: "read_scope", arguments: { scope } },
        }),
      });
      return res.text();
    };
    expect(await read()).toContain("stale");

    tracker.markDeleted(scope, {
      deletedAt: "2099-01-01T00:00:00.000Z",
      version: "4",
    });
    const refused = await read();
    expect(refused).toContain("DATA_DELETED");
    expect(refused).not.toContain("stale");
  });

  function makeAppWithControlPlaneToken() {
    const logger = pino({ level: "silent" });
    return createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger,
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      accessToken: CONTROL_PLANE_TOKEN,
    });
  }

  function makeAppWithTokenStore(
    tokenStore: TokenStore = createMockTokenStore(),
    options?: {
      cloudMode?: boolean;
      accessToken?: string;
      localApprovalOrigin?: string | (() => string | undefined);
      localApprovalPort?: number;
    },
  ) {
    const logger = pino({ level: "silent" });
    return createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger,
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      localApprovalOrigin: options?.localApprovalOrigin,
      localApprovalPort: options?.localApprovalPort,
      serverPort: 8080,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      cloudMode: options?.cloudMode,
      accessToken: options?.accessToken,
      tokenStore,
    });
  }

  it("GET /health returns 200", async () => {
    const app = makeApp();
    const res = await app.request("/health");
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("healthy");
  });

  it("does not wire PDPP owner tokens into legacy POST /v1/data/:scope", async () => {
    const app = makeApp();

    const res = await app.request("/v1/data/test.scope", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: "Bearer pdpp_owner_token",
      },
      body: JSON.stringify({ value: 1 }),
    });

    expect(res.status).toBe(401);
    expect(indexManager.countByScope("test.scope")).toBe(0);
  });

  it("mounts the stream-sync run intake only when an intake is passed", async () => {
    const common = {
      logger: pino({ level: "silent" }),
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      accessToken: CONTROL_PLANE_TOKEN,
    };
    const intake = {
      begin: vi.fn(),
      batch: vi.fn(),
      end: vi.fn(),
      abort: vi.fn(),
    };
    const off = createApp(common);
    const on = createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      ...common,
      streamSyncIntake: intake,
    });
    const put = (app: ReturnType<typeof createApp>, token?: string) =>
      app.request("/v1/stream-sync/runs/r1", {
        method: "PUT",
        headers: token ? { authorization: `Bearer ${token}` } : {},
        body: "{}",
      });

    // Flag off: the path does not exist, whoever asks.
    expect((await put(off)).status).toBe(404);
    expect((await put(off, CONTROL_PLANE_TOKEN)).status).toBe(404);
    // Flag on: the owner token reaches the adapter and nobody else does.
    expect((await put(on)).status).toBe(401);
    intake.begin.mockRejectedValueOnce(new Error("reached the adapter"));
    await put(on, CONTROL_PLANE_TOKEN);
    expect(intake.begin).toHaveBeenCalledTimes(1);
  });

  it("answers read-status 404 with reading off, without logging a warning per poll", async () => {
    const warn = vi.fn();
    const logger = {
      ...pino({ level: "silent" }),
      warn,
    } as unknown as ReturnType<typeof pino>;
    const app = createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger,
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      accessToken: CONTROL_PLANE_TOKEN,
    });
    for (let i = 0; i < 3; i++) {
      const res = await app.request("/v1/stream-sync/read-status", {
        headers: { authorization: `Bearer ${CONTROL_PLANE_TOKEN}` },
      });
      expect(res.status).toBe(404);
      expect(await res.json()).toMatchObject({
        error: { code: 404, errorCode: "STREAM_SYNC_READ_OFF" },
      });
    }
    expect(warn).not.toHaveBeenCalled();
  });

  it("stops admitting stream-sync intake and seed requests once shutdown begins", async () => {
    let admitting = true;
    const intake = {
      begin: vi.fn().mockResolvedValue({}),
      batch: vi.fn(),
      end: vi.fn(),
      abort: vi.fn(),
    };
    const app = createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger: pino({ level: "silent" }),
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      accessToken: CONTROL_PLANE_TOKEN,
      streamSyncIntake: intake,
      streamSyncAdmitting: () => admitting,
    });
    const headers = { authorization: `Bearer ${CONTROL_PLANE_TOKEN}` };
    const put = () =>
      app.request("/v1/stream-sync/runs/r1", {
        method: "PUT",
        headers,
        body: "{}",
      });
    const seed = () => app.request("/v1/stream-sync/seed/c", { headers });

    expect((await put()).status).toBe(200);
    admitting = false;
    intake.begin.mockClear();
    const refused = await put();
    expect(refused.status).toBe(503);
    expect((await refused.json()).error.errorCode).toBe("STREAM_SYNC_CLOSING");
    expect((await seed()).status).toBe(503);
    expect(intake.begin).not.toHaveBeenCalled();
  });

  it("GET /v1/mcp/activity returns the owner activity snapshot", async () => {
    const app = makeApp();
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/v1/mcp/activity",
    });

    const res = await app.request("/v1/mcp/activity", {
      headers: { authorization: auth },
    });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      events: [],
      running: 0,
      total: 0,
    });
  });

  it("ProtocolError returns correct status and JSON body", async () => {
    const app = makeApp();

    app.get("/test-protocol-error", () => {
      throw new MissingAuthError({ reason: "no token" });
    });

    const res = await app.request("/test-protocol-error");
    expect(res.status).toBe(401);

    const body = await res.json();
    expect(body.error.code).toBe(401);
    expect(body.error.errorCode).toBe("MISSING_AUTH");
    expect(body.error.message).toBe("Missing authentication");
    expect(body.error.details).toEqual({ reason: "no token" });
  });

  it("unknown error returns 500 INTERNAL_ERROR", async () => {
    const app = makeApp();

    app.get("/test-unknown-error", () => {
      throw new Error("something broke");
    });

    const res = await app.request("/test-unknown-error");
    expect(res.status).toBe(500);

    const body = await res.json();
    expect(body.error.code).toBe(500);
    expect(body.error.errorCode).toBe("INTERNAL_ERROR");
    expect(body.error.message).toBe("Internal server error");
  });

  it("unknown route returns 404", async () => {
    const app = makeApp();
    const res = await app.request("/nonexistent");
    expect(res.status).toBe(404);

    const body = await res.json();
    expect(body.error.code).toBe(404);
    expect(body.error.errorCode).toBe("NOT_FOUND");
  });

  // --- Phase 3: Auth integration tests for owner-only routes ---

  it("DELETE /v1/data/:scope without auth → 401 MISSING_AUTH", async () => {
    const app = makeApp();
    const res = await app.request("/v1/data/test.scope", { method: "DELETE" });
    expect(res.status).toBe(401);

    const body = await res.json();
    expect(body.error.errorCode).toBe("MISSING_AUTH");
  });

  it("DELETE /v1/data/:scope with non-owner auth → 401 NOT_OWNER", async () => {
    const app = makeApp();
    const auth = await buildWeb3SignedHeader({
      wallet: nonOwnerWallet,
      aud: SERVER_ORIGIN,
      method: "DELETE",
      uri: "/v1/data/test.scope",
    });
    const res = await app.request("/v1/data/test.scope", {
      method: "DELETE",
      headers: { authorization: auth },
    });
    expect(res.status).toBe(401);

    const body = await res.json();
    expect(body.error.errorCode).toBe("NOT_OWNER");
  });

  it("DELETE /v1/data/:scope with owner auth -> 200 with per-step result", async () => {
    const app = makeApp();
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "DELETE",
      uri: "/v1/data/test.scope",
    });
    const res = await app.request("/v1/data/test.scope", {
      method: "DELETE",
      headers: { authorization: auth },
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({
      scope: "test.scope",
      steps: { local: { status: "ok" } },
    });
  });

  it("DELETE /v1/data/:scope on a switched account → 409 USE_CONNECTOR_DELETE through the account-mode authority", async () => {
    const logger = pino({ level: "silent" });
    const app = createApp({
      logger,
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      accountModeAuthority: await switchedModeAuthority(ownerWallet.address),
    });
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "DELETE",
      uri: "/v1/data/test.scope",
    });
    const res = await app.request("/v1/data/test.scope", {
      method: "DELETE",
      headers: { authorization: auth },
    });
    expect(res.status).toBe(409);
    expect((await res.json()).error.errorCode).toBe("USE_CONNECTOR_DELETE");
  });

  it("GET /v1/grants without auth → 401", async () => {
    const app = makeApp();
    const res = await app.request("/v1/grants");
    expect(res.status).toBe(401);

    const body = await res.json();
    expect(body.error.errorCode).toBe("MISSING_AUTH");
  });

  it("GET /v1/access-logs without auth → 401", async () => {
    const app = makeApp();
    const res = await app.request("/v1/access-logs");
    expect(res.status).toBe(401);

    const body = await res.json();
    expect(body.error.errorCode).toBe("MISSING_AUTH");
  });

  it("POST /v1/sync/trigger without auth → 401", async () => {
    const app = makeApp();
    const res = await app.request("/v1/sync/trigger", { method: "POST" });
    expect(res.status).toBe(401);

    const body = await res.json();
    expect(body.error.errorCode).toBe("MISSING_AUTH");
  });

  it("control-plane token can read owner grants routes", async () => {
    const app = makeAppWithControlPlaneToken();
    const res = await app.request("/v1/grants", {
      headers: { authorization: `Bearer ${CONTROL_PLANE_TOKEN}` },
    });

    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({ grants: [] });
  });

  it("control-plane token can write owner data routes", async () => {
    const app = makeAppWithControlPlaneToken();
    const res = await app.request("/v1/data/test.scope", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: `Bearer ${CONTROL_PLANE_TOKEN}`,
      },
      body: JSON.stringify({ data: "value" }),
    });

    expect(res.status).toBe(201);
  });

  it("control-plane token can read owner data routes (owner-exempt read)", async () => {
    // The parent-host control-plane token is owner-identified and never
    // crosses an interactive surface, so it gets the same owner-exempt
    // read treatment as web3-signed owner requests. CLI session tokens
    // (issued via /auth/device) are intentionally NOT exempted — they
    // travel through terminals and copy-paste, so we keep them on the
    // grant path. See data.test.ts > "does not let CLI session tokens
    // bypass grant checks on raw reads".
    const app = makeAppWithControlPlaneToken();
    // Seed a file via the same control-plane-authenticated write path.
    const writeRes = await app.request("/v1/data/test.scope", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: `Bearer ${CONTROL_PLANE_TOKEN}`,
      },
      body: JSON.stringify({ data: "value" }),
    });
    expect(writeRes.status).toBe(201);

    const readRes = await app.request("/v1/data/test.scope", {
      headers: { authorization: `Bearer ${CONTROL_PLANE_TOKEN}` },
    });
    expect(readRes.status).toBe(200);
  });

  it("control-plane token can trigger sync routes", async () => {
    const app = makeAppWithControlPlaneToken();
    const res = await app.request("/v1/sync/trigger", {
      method: "POST",
      headers: { authorization: `Bearer ${CONTROL_PLANE_TOKEN}` },
    });

    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({
      status: "disabled",
      message: "Sync is not enabled",
    });
  });

  it("POST /v1/grants/verify without auth → 400 (public endpoint, no auth wall)", async () => {
    const app = makeApp();
    const res = await app.request("/v1/grants/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    // 400 means it reached the handler (no auth wall) — body validation fails
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe("INVALID_BODY");
  });

  it("POST /auth/device returns approval URLs on the request origin", async () => {
    const app = makeAppWithTokenStore();
    const res = await app.request(
      new Request("https://ps.alice.com/auth/device", { method: "POST" }),
    );

    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.login).toMatch(
      /^https:\/\/ps\.alice\.com\/auth\/device\/approve\?session=.+$/,
    );
    expect(body.poll.endpoint).toBe("/auth/device/poll");
  });

  it("POST /auth/device returns loopback approval URLs for localhost login initiation", async () => {
    const app = makeAppWithTokenStore(createMockTokenStore(), {
      localApprovalOrigin: "http://127.0.0.1:34127",
    });

    const res = await app.request(
      new Request("http://localhost:8080/auth/device", { method: "POST" }),
      undefined,
      { incoming: { socket: { remoteAddress: "127.0.0.1" } } },
    );

    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.login).toMatch(
      /^http:\/\/127\.0\.0\.1:34127\/auth\/device\/approve\?session=.+$/,
    );
  });

  it("remote owner-signed /auth/device/approve succeeds on the mounted app path", async () => {
    const app = makeAppWithTokenStore();

    const initRes = await app.request(
      new Request("https://ps.alice.com/auth/device", { method: "POST" }),
    );
    const initBody = await initRes.json();
    const sessionId = new URL(initBody.login).searchParams.get("session")!;
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: "https://ps.alice.com",
      method: "POST",
      uri: "/auth/device/approve",
    });

    const approveRes = await app.request(
      new Request(
        `https://ps.alice.com/auth/device/approve?session=${sessionId}`,
        {
          method: "POST",
          headers: { authorization: auth },
        },
      ),
    );

    expect(approveRes.status).toBe(200);
    expect(await approveRes.json()).toEqual({ status: "approved" });
  });

  it("public localhost /auth/device/approve requires owner auth when a loopback auth channel is configured", async () => {
    const app = makeAppWithTokenStore(createMockTokenStore(), {
      localApprovalOrigin: "http://127.0.0.1:34127",
    });

    const initRes = await app.request(
      new Request("http://localhost:8080/auth/device", { method: "POST" }),
    );
    const initBody = await initRes.json();
    const sessionId = new URL(initBody.login).searchParams.get("session")!;

    const approveRes = await app.request(
      new Request(
        `http://localhost:8080/auth/device/approve?session=${sessionId}`,
        {
          method: "POST",
        },
      ),
    );

    expect(approveRes.status).toBe(403);
    expect((await approveRes.json()).error.message).toContain(
      "Remote approval requires owner wallet authentication",
    );
  });

  it("/auth/device/* responses do not carry wildcard CORS", async () => {
    const app = makeAppWithTokenStore(createMockTokenStore(), {
      localApprovalOrigin: "http://127.0.0.1:34127",
    });
    const crossOrigin = { origin: "https://example.com" };

    const initRes = await app.request(
      new Request("https://ps.alice.com/auth/device", {
        method: "POST",
        headers: crossOrigin,
      }),
    );
    expect(initRes.headers.get("access-control-allow-origin")).toBeNull();
    const sessionId = new URL((await initRes.json()).login).searchParams.get(
      "session",
    )!;

    const pageRes = await app.request(
      new Request(
        `https://ps.alice.com/auth/device/approve?session=${sessionId}`,
        { headers: crossOrigin },
      ),
    );
    expect(pageRes.status).toBe(200);
    expect(pageRes.headers.get("access-control-allow-origin")).toBeNull();

    const approveRes = await app.request(
      new Request(
        `http://127.0.0.1:34127/auth/device/approve?session=${sessionId}`,
        { method: "POST", headers: crossOrigin },
      ),
    );
    expect(approveRes.headers.get("access-control-allow-origin")).toBeNull();

    const preflightRes = await app.request(
      new Request("http://127.0.0.1:34127/auth/device/approve?session=x", {
        method: "OPTIONS",
        headers: {
          ...crossOrigin,
          "access-control-request-method": "POST",
          "access-control-request-headers": "authorization",
        },
      }),
    );
    expect(preflightRes.headers.get("access-control-allow-origin")).toBeNull();

    // Other routes keep the permissive CORS browser clients rely on.
    const healthRes = await app.request(
      new Request("https://ps.alice.com/health", { headers: crossOrigin }),
    );
    expect(healthRes.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("same-machine CLI login approves in one click on the loopback channel", async () => {
    const tokenStore = createMockTokenStore();
    const app = makeAppWithTokenStore(tokenStore, {
      localApprovalOrigin: "http://127.0.0.1:34127",
      localApprovalPort: 34127,
    });
    // The CLI dials the main port; the browser then opens the login URL on
    // the loopback approval listener.
    const viaMainPort = {
      incoming: {
        socket: {
          remoteAddress: "127.0.0.1",
          localAddress: "127.0.0.1",
          localPort: 8080,
        },
      },
    };
    const viaApprovalListener = {
      incoming: {
        socket: {
          remoteAddress: "127.0.0.1",
          localAddress: "127.0.0.1",
          localPort: 34127,
        },
      },
    };

    const initRes = await app.request(
      new Request("http://localhost:8080/auth/device", { method: "POST" }),
      undefined,
      viaMainPort,
    );
    const login = new URL((await initRes.json()).login);
    expect(login.origin).toBe("http://127.0.0.1:34127");

    // What the approval page's fetch() sends from its own origin.
    const approveRes = await app.request(
      new Request(`${login.origin}/auth/device/approve${login.search}`, {
        method: "POST",
        headers: {
          origin: login.origin,
          "sec-fetch-site": "same-origin",
        },
      }),
      undefined,
      viaApprovalListener,
    );

    expect(approveRes.status).toBe(200);
    expect(await approveRes.json()).toEqual({ status: "approved" });
    expect(tokenStore.addToken).toHaveBeenCalledTimes(1);
  });

  it("cloud mode disables interactive /auth/device login flow", async () => {
    const app = makeAppWithTokenStore(createMockTokenStore(), {
      cloudMode: true,
      accessToken: CONTROL_PLANE_TOKEN,
    });

    const initRes = await app.request(
      new Request("https://0xabc.myvana.app/auth/device", { method: "POST" }),
    );

    expect(initRes.status).toBe(404);

    const approveRes = await app.request(
      new Request("https://0xabc.myvana.app/auth/device/approve?session=test", {
        method: "POST",
      }),
    );

    expect(approveRes.status).toBe(404);
  });

  it("cloud mode still allows control-plane token provisioning", async () => {
    const tokenStore = createMockTokenStore();
    const app = makeAppWithTokenStore(tokenStore, {
      cloudMode: true,
      accessToken: CONTROL_PLANE_TOKEN,
    });

    const res = await app.request("/auth/device/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: `Bearer ${CONTROL_PLANE_TOKEN}`,
      },
      body: JSON.stringify({ token: "vana_ps_cli_token" }),
    });

    expect(res.status).toBe(201);
    expect(await res.json()).toEqual({ status: "created" });
    expect(tokenStore.addToken).toHaveBeenCalledWith("vana_ps_cli_token", {
      expiresAt: null,
    });
  });

  // --- Phase 4: Sync manager wiring tests ---

  it("syncManager passed to sync routes — GET /v1/sync/status returns enabled status", async () => {
    const mockSyncManager = createMockSyncManager();
    const logger = pino({ level: "silent" });
    const app = createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger,
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      syncManager: mockSyncManager,
    });

    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/v1/sync/status",
    });
    const res = await app.request("/v1/sync/status", {
      headers: { authorization: auth },
    });
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body.enabled).toBe(true);
    expect(body.running).toBe(true);
    expect(mockSyncManager.getStatus).toHaveBeenCalled();
  });

  it("syncManager passed to data routes — POST /v1/data/:scope calls notifyNewData", async () => {
    const mockSyncManager = createMockSyncManager();
    const logger = pino({ level: "silent" });
    const app = createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger,
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      syncManager: mockSyncManager,
    });

    const requestBody = JSON.stringify({ data: "value" });
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: "/v1/data/test.scope",
      body: new TextEncoder().encode(requestBody),
    });
    const res = await app.request("/v1/data/test.scope", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: auth,
      },
      body: requestBody,
    });
    expect(res.status).toBe(201);

    const body = await res.json();
    expect(body.status).toBe("syncing");
    expect(mockSyncManager.notifyNewData).toHaveBeenCalled();
  });

  it("without syncManager — GET /v1/sync/status returns disabled", async () => {
    const logger = pino({ level: "silent" });
    const app = createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger,
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      syncManager: null,
    });

    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/v1/sync/status",
    });
    const res = await app.request("/v1/sync/status", {
      headers: { authorization: auth },
    });
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body.enabled).toBe(false);
  });

  // --- Binary / unstructured data ingestion ---

  it("POST /v1/data/:scope with a binary body stores it and serves it back raw", async () => {
    const app = makeApp();
    const pdf = new Uint8Array([
      0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34,
    ]); // %PDF-1.4
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: "/v1/data/documents.pdf",
      body: pdf,
    });
    const res = await app.request("/v1/data/documents.pdf", {
      method: "POST",
      headers: {
        "Content-Type": "application/pdf",
        "X-Filename": "report.pdf",
        "X-Vana-Metadata": "Quarterly earnings report",
        authorization: auth,
      },
      body: pdf,
    });
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.scope).toBe("documents.pdf");

    // Default GET returns the envelope (binary marker + base64 inside `data`).
    const readAuth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/v1/data/documents.pdf",
    });
    const envRes = await app.request("/v1/data/documents.pdf", {
      headers: { authorization: readAuth },
    });
    expect(envRes.status).toBe(200);
    const envelope = await envRes.json();
    expect(envelope.data.$binary).toBe(true);
    expect(envelope.data.metadata).toBe("Quarterly earnings report");

    // `?content=raw` returns the original bytes with the original media type.
    const rawAuth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: "/v1/data/documents.pdf",
    });
    const rawRes = await app.request("/v1/data/documents.pdf?content=raw", {
      headers: { authorization: rawAuth },
    });
    expect(rawRes.status).toBe(200);
    expect(rawRes.headers.get("content-type")).toBe("application/pdf");
    expect(rawRes.headers.get("content-disposition")).toContain("report.pdf");
    expect(rawRes.headers.get("x-vana-metadata")).toBe(
      "Quarterly earnings report",
    );
    const received = new Uint8Array(await rawRes.arrayBuffer());
    expect(Array.from(received)).toEqual(Array.from(pdf));
  });

  it("POST binary ingests schemaless on DPv2 (no schema lookup/registration)", async () => {
    const logger = pino({ level: "silent" });
    const gateway = createMockGateway();
    // Even if no schema exists for the scope, DPv2 binary ingest must NOT
    // look one up or register a "no schema" — data points are scope-addressed.
    (gateway.getSchemaForScope as ReturnType<typeof vi.fn>).mockResolvedValue(
      null,
    );
    const signer: ServerSigner = {
      address: "0x2222222222222222222222222222222222222222",
      signGrantRegistration: vi.fn(),
      signGrantRevocation: vi.fn(),
      signAddData: vi.fn(),
      signRecordDataAccess: vi.fn(),
    } as unknown as ServerSigner;
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ data: { schemaId: "0xnoschema" } }), {
        status: 200,
      }),
    );

    const app = createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger,
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway,
      gatewayConfig: {
        url: "https://gw.example",
        chainId: 14800,
        contracts: {
          dataRegistry: "0x0",
          dataPortabilityPermissions: "0x0",
          dataPortabilityServer: "0x0",
          dataPortabilityGrantees: "0x0",
          dataPortabilityEscrow: "0x0",
          feeRegistry: "0x0",
        },
      },
      serverSigner: signer,
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
    });

    const blob = new Uint8Array([1, 2, 3, 4]);
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: "/v1/data/random.blob",
      body: blob,
    });
    const res = await app.request("/v1/data/random.blob", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        authorization: auth,
      },
      body: blob,
    });

    expect(res.status).toBe(201);
    // No schema registration: no POST /v1/schemas.
    expect(fetchMock).not.toHaveBeenCalledWith(
      "https://gw.example/v1/schemas",
      expect.anything(),
    );
    // The stored entry carries no schemaId.
    const entry = indexManager.findLatestByScope("random.blob");
    expect(entry?.schemaId ?? null).toBeNull();

    vi.restoreAllMocks();
  });

  it("without syncManager — POST /v1/data/:scope returns stored status", async () => {
    const app = makeApp(); // makeApp doesn't pass syncManager
    const requestBody = JSON.stringify({ data: "value" });
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: "/v1/data/test.scope",
      body: new TextEncoder().encode(requestBody),
    });
    const res = await app.request("/v1/data/test.scope", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        authorization: auth,
      },
      body: requestBody,
    });
    expect(res.status).toBe(201);

    const body = await res.json();
    expect(body.status).toBe("stored");
  });

  describe("CORS preflight (Write API)", () => {
    // Builder apps call both Write API routes cross-origin from the browser.
    // The preflight is answered by the app-level CORS middleware BEFORE any
    // route or auth code, so it must succeed with no credentials and must
    // allowlist every non-safelisted header the routes read. Browsers match
    // header names case-insensitively, so assertions lowercase both sides.
    const PREFLIGHT_ORIGIN = "https://builder.example";

    function lowerList(value: string | null): string[] {
      return (value ?? "").split(",").map((h) => h.trim().toLowerCase());
    }

    it("OPTIONS /v1/write/session answers 204 without credentials", async () => {
      const app = makeApp();
      const res = await app.request("/v1/write/session", {
        method: "OPTIONS",
        headers: {
          Origin: PREFLIGHT_ORIGIN,
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "authorization",
        },
      });
      expect(res.status).toBe(204);
      expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect(res.headers.get("Access-Control-Allow-Methods")).toContain("POST");
      expect(
        lowerList(res.headers.get("Access-Control-Allow-Headers")),
      ).toContain("authorization");
    });

    it("OPTIONS /v1/data/:scope allowlists the delegated-write headers", async () => {
      const app = makeApp();
      const res = await app.request("/v1/data/notes.entries", {
        method: "OPTIONS",
        headers: {
          Origin: PREFLIGHT_ORIGIN,
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers":
            "Authorization, Content-Type, X-Vana-Write-Signature, X-Vana-Metadata",
        },
      });
      expect(res.status).toBe(204);
      expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect(res.headers.get("Access-Control-Allow-Methods")).toContain("POST");
      const allowed = lowerList(
        res.headers.get("Access-Control-Allow-Headers"),
      );
      for (const required of [
        "authorization",
        "content-type",
        WRITE_SIGNATURE_HEADER,
        "x-vana-metadata",
      ]) {
        expect(allowed).toContain(required);
      }
    });

    it("preflight bypass does not extend to the real request", async () => {
      const app = makeApp();
      const res = await app.request("/v1/write/session", {
        method: "POST",
        headers: { Origin: PREFLIGHT_ORIGIN },
      });
      expect(res.status).toBe(401);
      // Error responses still carry CORS so the browser can surface them.
      expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
    });

    it("exposes the response headers a browser client reads back", async () => {
      const app = makeApp();
      const res = await app.request("/health", {
        headers: { Origin: PREFLIGHT_ORIGIN },
      });
      expect(res.status).toBe(200);
      expect(
        lowerList(res.headers.get("Access-Control-Expose-Headers")),
      ).toContain("x-vana-metadata");
    });
  });

  describe("CORS for Vana Web MCP scope requests", () => {
    // Vana Web (app.vana.org) loads a pending MCP scope request and posts the
    // owner's decision straight to this server through its public URL, with
    // a Web3Signed owner header. No cookies, so `*` is enough; the preflight
    // must pass before any auth runs, and errors must stay readable.
    const WEB_ORIGIN = "https://app.vana.org";
    const DECISION_PATHS = [
      "/v1/mcp/connections/conn-1/scope-request/approve",
      "/v1/mcp/connections/conn-1/scope-request/deny",
    ];

    function lowerList(value: string | null): string[] {
      return (value ?? "").split(",").map((h) => h.trim().toLowerCase());
    }

    it.each(DECISION_PATHS)("OPTIONS %s answers 204", async (path) => {
      const app = makeApp();
      const res = await app.request(path, {
        method: "OPTIONS",
        headers: {
          Origin: WEB_ORIGIN,
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "authorization, content-type",
        },
      });
      expect(res.status).toBe(204);
      expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect(res.headers.get("Access-Control-Allow-Methods")).toContain("POST");
      const allowed = lowerList(
        res.headers.get("Access-Control-Allow-Headers"),
      );
      expect(allowed).toContain("authorization");
      expect(allowed).toContain("content-type");
    });

    it("serves the owner's signed list and a readable 404 cross-origin", async () => {
      const app = makeApp();
      const listPath = "/v1/mcp/connections";
      const list = await app.request(listPath, {
        headers: {
          Origin: WEB_ORIGIN,
          Authorization: await buildWeb3SignedHeader({
            wallet: ownerWallet,
            aud: SERVER_ORIGIN,
            method: "GET",
            uri: listPath,
          }),
        },
      });
      expect(list.status).toBe(200);
      expect(list.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect(await list.json()).toEqual({ connections: [] });

      const deny = await app.request(DECISION_PATHS[1], {
        method: "POST",
        headers: {
          Origin: WEB_ORIGIN,
          Authorization: await buildWeb3SignedHeader({
            wallet: ownerWallet,
            aud: SERVER_ORIGIN,
            method: "POST",
            uri: DECISION_PATHS[1],
          }),
        },
      });
      expect(deny.status).toBe(404);
      expect(deny.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect((await deny.json()).error.code).toBe(404);
    });
    it("lets the page send the scope-request read token cross-origin", async () => {
      const app = makeApp();
      const path = "/v1/mcp/connections/conn-1/scope-request";
      const preflight = await app.request(path, {
        method: "OPTIONS",
        headers: {
          Origin: WEB_ORIGIN,
          "Access-Control-Request-Method": "GET",
          "Access-Control-Request-Headers": "x-vana-scope-request-token",
        },
      });
      expect(preflight.status).toBe(204);
      expect(
        lowerList(preflight.headers.get("Access-Control-Allow-Headers")),
      ).toContain("x-vana-scope-request-token");

      // No signature on this read; a wrong token is a readable 404.
      const read = await app.request(path, {
        headers: {
          Origin: WEB_ORIGIN,
          "X-Vana-Scope-Request-Token": "not-the-token",
        },
      });
      expect(read.status).toBe(404);
      expect(read.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect((await read.json()).error.errorCode).toBe(
        "MCP_SCOPE_REQUEST_NOT_FOUND",
      );
    });
  });
});

// Regression for the dev UI leak: /ui (and the dev-token-gated bootstrap that
// carries the owner master-key signature) must be reachable ONLY through the
// loopback auth listener — never via the main port, which the tunnel forwards.
describe("dev UI loopback gate", () => {
  const DEV_TOKEN = "dev-token-for-tests";
  const OWNER_SIGNATURE = ("0x" + "ab".repeat(65)) as `0x${string}`;
  const LOOPBACK_PORT = 4001;
  const MAIN_PORT = 4000;
  let tempDir: string;
  let indexManager: IndexManager;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "app-ui-test-"));
    indexManager = createIndexManager(initializeDatabase(":memory:"));
  });

  afterEach(async () => {
    indexManager.close();
    await rm(tempDir, { recursive: true, force: true });
  });

  function makeUiApp(localApprovalPort: number | undefined) {
    return createApp({
      accountModeAuthority: fixedModeAuthority("unswitched"),
      logger: pino({ level: "silent" }),
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: join(tempDir, "data") },
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: createMockGateway(),
      accessLogWriter: createMockAccessLogWriter(),
      accessLogReader: createMockAccessLogReader(),
      devToken: DEV_TOKEN,
      ownerSignature: OWNER_SIGNATURE,
      localApprovalPort,
    });
  }

  const viaMainPort = {
    incoming: { socket: { localPort: MAIN_PORT, localAddress: "127.0.0.1" } },
  };
  const viaLoopback = {
    incoming: {
      socket: { localPort: LOOPBACK_PORT, localAddress: "127.0.0.1" },
    },
  };

  it("404s /ui on the main (tunneled) port", async () => {
    const app = makeUiApp(LOOPBACK_PORT);
    const res = await app.request("/ui", {}, viaMainPort);
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain(DEV_TOKEN);
  });

  it("serves /ui on the loopback listener without the owner signature", async () => {
    const app = makeUiApp(LOOPBACK_PORT);
    const res = await app.request("/ui", {}, viaLoopback);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain(`const TOKEN = "${DEV_TOKEN}";`);
    expect(html).not.toContain(OWNER_SIGNATURE);
    expect(html).not.toContain("ownerSignature");
    expect(html).toContain("window.__PS_LITE_BOOTSTRAP__ = null;");
  });

  it("404s the bootstrap on the main port even with the dev token", async () => {
    const app = makeUiApp(LOOPBACK_PORT);
    const res = await app.request(
      "/ui/api/bootstrap",
      { headers: { authorization: `Bearer ${DEV_TOKEN}` } },
      viaMainPort,
    );
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain(OWNER_SIGNATURE);
  });

  it("returns the bootstrap on the loopback listener to a dev-token holder", async () => {
    const app = makeUiApp(LOOPBACK_PORT);
    const res = await app.request(
      "/ui/api/bootstrap",
      { headers: { authorization: `Bearer ${DEV_TOKEN}` } },
      viaLoopback,
    );
    expect(res.status).toBe(200);
    expect((await res.json()) as { ownerSignature: string }).toMatchObject({
      ownerSignature: OWNER_SIGNATURE,
    });
  });

  // Drive-by from a hostile page in the user's browser: cross-origin fetches
  // always carry an Origin header naming the hostile site.
  it("404s a cross-origin fetch of /ui on the loopback listener", async () => {
    const app = makeUiApp(LOOPBACK_PORT);
    const res = await app.request(
      "/ui",
      { headers: { origin: "https://evil.example" } },
      viaLoopback,
    );
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain(DEV_TOKEN);
  });

  // DNS rebinding: Host and Origin agree on an attacker-controlled name that
  // resolves to 127.0.0.1; the request's own hostname must be loopback.
  it("404s a DNS-rebound hostname on the loopback listener", async () => {
    const app = makeUiApp(LOOPBACK_PORT);
    const res = await app.request(
      `http://attacker.example:${LOOPBACK_PORT}/ui`,
      { headers: { origin: `http://attacker.example:${LOOPBACK_PORT}` } },
      viaLoopback,
    );
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain(DEV_TOKEN);
  });

  it("refuses a cross-origin preflight for the bootstrap instead of answering CORS", async () => {
    const app = makeUiApp(LOOPBACK_PORT);
    const res = await app.request(
      "/ui/api/bootstrap",
      {
        method: "OPTIONS",
        headers: {
          origin: "https://evil.example",
          "access-control-request-method": "GET",
          "access-control-request-headers": "authorization",
        },
      },
      viaLoopback,
    );
    expect(res.status).toBe(404);
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("404s /ui everywhere when no loopback listener is configured (cloud mode)", async () => {
    const app = makeUiApp(undefined);
    expect((await app.request("/ui", {}, viaLoopback)).status).toBe(404);
    expect((await app.request("/ui", {}, viaMainPort)).status).toBe(404);
  });
});
