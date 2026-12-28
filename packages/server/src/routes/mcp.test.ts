/**
 * Integration tests for the MCP routes.
 *
 * We exercise two layers without booting the SDK transport:
 *
 *  1. The owner endpoints (`/v1/mcp/connections` create/list/approve/revoke)
 *     end-to-end through Hono.
 *  2. The tool surface — directly via `createMcpServerForConnection`'s
 *     underlying `MCP_TOOLS` array — so we can prove `read_scope` flows
 *     through the per-connection grantee, hits `verifyDataReadPolicy`, and
 *     writes an access-log entry.
 *
 * We do NOT spin up Claude's transport here; that's a Phase-1 manual smoke
 * concern and the SDK transport itself is well-tested upstream. The
 * server.ts `handleMcpStreamableHttpRequest` adapter is exercised by hand in
 * `app-dev` smoke tests.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { homedir, tmpdir } from "node:os";
import { pino } from "pino";
import { Hono } from "hono";
import {
  approveMcpConnection,
  MCP_TOKEN_TTL_MS,
  MAX_MCP_OAUTH_CLIENTS,
  createInMemoryMcpConnectionStore,
  createInMemoryMcpOAuthAuthorizationStore,
  createMcpConnection,
  createMcpDataReadClient,
  hashConnectionToken,
  listMcpConnectionViews,
  loadMcpGranteeAccount,
  McpActivityRecorder,
  MCP_TOOLS,
  MCP_SCOPE_REQUEST_TOKEN_HEADER,
  type McpConnectionStore,
  type McpToolContext,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  fixedLegacyWriteSeal,
  createTestWallet,
  buildWeb3SignedHeader,
  fixedOwnedAccountStorageMode,
  openLegacyWriteSealForTests,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import type {
  Builder,
  GatewayClient,
  GatewayGrantResponse,
} from "@opendatalabs/vana-sdk/node";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import type { HierarchyManagerOptions } from "@opendatalabs/personal-server-ts-core/storage/hierarchy";
import { initializeDatabase } from "../storage/index-schema.js";
import { createIndexManager } from "../storage/index-manager.js";
import type { IndexManager } from "@opendatalabs/personal-server-ts-core/storage/index";
import { dataRoutes } from "./data.js";
import {
  executeMcpConnectionRequest,
  mcpConnectionsRoutes,
  mcpOAuthRoutes,
  mcpStreamableHttpRoutes,
} from "./mcp.js";
import { createServerApiAuth } from "../api-auth.js";
import { createNodeDataStorage } from "../storage/node-data-storage.js";
import type { PersonalServerDataApiDeps } from "@opendatalabs/personal-server-ts-core/api";

const SERVER_ORIGIN = "http://localhost:8080";
const MAIN_PORT = 8080;
const LOOPBACK_PORT = 8081;
/** Longest DCR client_name kept as a connection label. */
const MAX_CLIENT_NAME_CHARS = 64;
const ownerWallet = createTestWallet(9);
const CLAUDE_REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback";
const gatewayConfig = {
  url: "https://gateway.test",
  chainId: 14800,
  contracts: {
    dataRegistry: "0x0000000000000000000000000000000000000001",
    dataPortabilityPermissions: "0x0000000000000000000000000000000000000002",
    dataPortabilityServer: "0x0000000000000000000000000000000000000003",
    dataPortabilityGrantees: "0x0000000000000000000000000000000000000004",
  },
} as const;

const logger = pino({ level: "silent" });

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  let binary = "";
  for (const byte of new Uint8Array(digest)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/u, "");
}

function makeGatewayForGrantee(opts: {
  granteeAddress: `0x${string}`;
  grantId?: string;
  scopes?: string[];
}): { gateway: GatewayClient; grant: GatewayGrantResponse } {
  const grant = {
    id: opts.grantId ?? "grant-mcp-1",
    grantorAddress: ownerWallet.address,
    granteeId: opts.granteeAddress,
    // Canary GatewayGrantResponse is flat: scopes is a top-level string[] and
    // expiresAt is a decimal-string uint256 (null = perpetual).
    scopes: opts.scopes ?? ["instagram.*"],
    status: "confirmed",
    addedAt: "2026-01-21T10:00:00.000Z",
    expiresAt: null,
    expired: false,
    revokedAt: null,
    revocationSignature: null,
    paymentStatus: "paid",
    paidAt: null,
    paidBy: null,
    grantVersion: "1",
  } as unknown as GatewayGrantResponse;
  const builder: Builder = {
    id: opts.granteeAddress,
    ownerAddress: ownerWallet.address,
    granteeAddress: opts.granteeAddress,
    publicKey: "0x04",
    appUrl: "https://claude.test",
    addedAt: "2026-01-21T10:00:00.000Z",
  };
  const gateway: GatewayClient = {
    isRegisteredBuilder: vi.fn().mockResolvedValue(true),
    getBuilder: vi.fn().mockResolvedValue(builder),
    getGrant: vi.fn().mockResolvedValue(grant),
    listGrantsByUser: vi.fn().mockResolvedValue([]),
    getSchemaForScope: vi.fn().mockResolvedValue({
      id: "0xschema1",
      ownerAddress: ownerWallet.address,
      name: "instagram.profile",
      definitionUrl: "https://ipfs.io/ipfs/QmTestSchema",
      scope: "instagram.profile",
      addedAt: "2026-01-21T10:00:00.000Z",
    }),
    getServer: vi.fn().mockResolvedValue(null),
    getDataPoint: vi.fn().mockResolvedValue(null),
    listDataPointsByOwner: vi
      .fn()
      .mockResolvedValue({ dataPoints: [], cursor: null }),
    getSchema: vi.fn().mockResolvedValue(null),
    registerServer: vi.fn().mockResolvedValue({ alreadyRegistered: false }),
    registerDataPoint: vi.fn().mockResolvedValue({ dataPointId: "0xdp" }),
    // A re-registration replaces the scopes under the same grant id, as the
    // real gateway does.
    createGrant: vi
      .fn()
      .mockImplementation(async (request: { scopes: string[] }) => {
        (grant as { scopes: string[] }).scopes = request.scopes;
        return { grantId: opts.grantId ?? "grant-mcp-1" };
      }),
    revokeGrant: vi.fn().mockResolvedValue(undefined),
  };
  return { gateway, grant };
}

function createMockAccessLogWriter(): AccessLogWriter & {
  entries: unknown[];
} {
  const entries: unknown[] = [];
  return {
    entries,
    write: vi.fn(async (entry) => {
      entries.push(entry);
    }),
  };
}

function blockReadResult(opts: {
  scope: string;
  value: unknown;
  collectedAt?: string;
  nextCursor?: string;
}) {
  return {
    status: 200,
    scope: opts.scope,
    collectedAt: opts.collectedAt ?? "2026-06-01T12:00:00.000Z",
    contentKind: "json" as const,
    blocks: [
      {
        id: "block-1",
        path: "$.data",
        mediaType: "application/json",
        value: opts.value,
        sizeBytes: JSON.stringify(opts.value).length,
      },
    ],
    ...(opts.nextCursor ? { nextCursor: opts.nextCursor } : {}),
    warnings: [],
  };
}

async function ingestScope(opts: {
  scope: string;
  data: Record<string, unknown>;
  indexManager: IndexManager;
  hierarchyOptions: HierarchyManagerOptions;
  gateway: GatewayClient;
  accessLogWriter: AccessLogWriter;
}) {
  const subApp = dataRoutes({
    accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
    legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
    indexManager: opts.indexManager,
    hierarchyOptions: opts.hierarchyOptions,
    logger,
    serverOrigin: SERVER_ORIGIN,
    serverOwner: ownerWallet.address,
    gateway: opts.gateway,
    accessLogWriter: opts.accessLogWriter,
  });
  const body = JSON.stringify(opts.data);
  const auth = await buildWeb3SignedHeader({
    wallet: ownerWallet,
    aud: SERVER_ORIGIN,
    method: "POST",
    uri: `/${opts.scope}`,
    body: new TextEncoder().encode(body),
  });
  const res = await subApp.request(`/${opts.scope}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: auth },
    body,
  });
  if (!res.ok) {
    throw new Error(`ingest failed: ${res.status} ${await res.text()}`);
  }
}

describe("MCP owner connection routes", () => {
  let app: Hono;
  let store: McpConnectionStore;
  let gateway: GatewayClient;

  beforeEach(() => {
    store = createInMemoryMcpConnectionStore();
    const grantee = "0x0000000000000000000000000000000000000001" as const;
    gateway = makeGatewayForGrantee({ granteeAddress: grantee }).gateway;
    const root = new Hono();
    root.route(
      "/v1/mcp/connections",
      mcpConnectionsRoutes({
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        gatewayConfig,
        serverSigner: {
          signGrantRegistration: vi
            .fn()
            .mockResolvedValue("0xgrantsig" as `0x${string}`),
        },
        accessLogWriter: createMockAccessLogWriter(),
        connectionStore: store,
      }),
    );
    app = root;
  });

  async function postOwner(path: string, body: unknown) {
    const rawBody = JSON.stringify(body);
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: path,
      body: new TextEncoder().encode(rawBody),
    });
    return app.request(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: auth },
      body: rawBody,
    });
  }

  async function getOwner(path: string) {
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: path,
    });
    return app.request(path, {
      headers: { Authorization: auth },
    });
  }

  async function delOwner(path: string) {
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "DELETE",
      uri: path,
    });
    return app.request(path, {
      method: "DELETE",
      headers: { Authorization: auth },
    });
  }

  it("creates, lists, approves, and revokes a connection", async () => {
    const create = await postOwner("/v1/mcp/connections", {
      displayName: "Claude",
    });
    expect(create.status).toBe(201);
    const created = await create.json();
    expect(created.connectionToken).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(created.mcpUrl).toContain("/mcp/");

    const list = await getOwner("/v1/mcp/connections");
    expect(list.status).toBe(200);
    const listJson = await list.json();
    expect(listJson.connections).toHaveLength(1);
    expect(listJson.connections[0].status).toBe("pending");

    const approve = await postOwner(
      `/v1/mcp/connections/${created.connectionId}/approve`,
      {
        grants: [{ grantId: "grant-mcp-1", scopes: ["instagram.*"] }],
      },
    );
    expect(approve.status).toBe(200);
    const approved = await approve.json();
    expect(approved.status).toBe("approved");
    expect(approved.grants).toEqual([
      { grantId: "grant-mcp-1", scopes: ["instagram.*"] },
    ]);

    const revoke = await delOwner(
      `/v1/mcp/connections/${created.connectionId}`,
    );
    expect(revoke.status).toBe(200);
    expect((await revoke.json()).status).toBe("revoked");
  });

  it("rejects unauthenticated requests with 401", async () => {
    const res = await app.request("/v1/mcp/connections", { method: "POST" });
    expect([401, 500]).toContain(res.status);
    const body = await res.json();
    expect(body.error).toBeDefined();
  });

  it("rejects approve with no grants (400 GRANTS_REQUIRED)", async () => {
    const create = await postOwner("/v1/mcp/connections", {});
    const created = await create.json();
    const res = await postOwner(
      `/v1/mcp/connections/${created.connectionId}/approve`,
      { grants: [] },
    );
    expect(res.status).toBe(400);
    expect((await res.json()).error.errorCode).toBe("GRANTS_REQUIRED");
  });

  it("rejects approve with a bare wildcard or an empty scope (400 invalid_scope)", async () => {
    const create = await postOwner("/v1/mcp/connections", {});
    const created = await create.json();
    const res = await postOwner(
      `/v1/mcp/connections/${created.connectionId}/approve`,
      { grants: [{ grantId: "g", scopes: ["*", ""] }] },
    );
    expect(res.status).toBe(400);
    expect((await res.json()).error.errorCode).toBe("invalid_scope");
    expect((await store.getById(created.connectionId))?.grants).toEqual([]);
  });
});

describe("MCP owner scope-request answers", () => {
  const APPROVAL_PAGE = "http://127.0.0.1:8081/mcp/scope-request";
  const hookContexts: unknown[] = [];
  let app: Hono;
  let store: McpConnectionStore;
  let gateway: GatewayClient;
  let activityRecorder: McpActivityRecorder;

  beforeEach(() => {
    store = createInMemoryMcpConnectionStore();
    activityRecorder = new McpActivityRecorder();
    gateway = makeGatewayForGrantee({
      granteeAddress: "0x0000000000000000000000000000000000000003",
      grantId: "grant-1",
      scopes: ["instagram.profile"],
    }).gateway;
    const deps = {
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway,
      gatewayConfig,
      serverSigner: {
        signGrantRegistration: vi
          .fn()
          .mockResolvedValue("0xgrantsig" as `0x${string}`),
        signRecordDataAccess: vi.fn(),
      },
      accessLogWriter: createMockAccessLogWriter(),
      connectionStore: store,
      activityRecorder,
      indexManager: createIndexManager(initializeDatabase(":memory:")),
      hierarchyOptions: { dataDir: "/tmp" },
      scopeRequestApprovalUrl: (id, context) => {
        hookContexts.push(context);
        return `${APPROVAL_PAGE}?connection=${encodeURIComponent(id)}`;
      },
    };
    const root = new Hono();
    root.route("/mcp", mcpStreamableHttpRoutes(deps));
    root.route("/v1/mcp/connections", mcpConnectionsRoutes(deps));
    app = root;
  });

  async function ownerRequest(
    method: "GET" | "POST",
    path: string,
    body?: unknown,
  ) {
    const rawBody = body === undefined ? undefined : JSON.stringify(body);
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method,
      uri: path,
      ...(rawBody ? { body: new TextEncoder().encode(rawBody) } : {}),
    });
    return app.request(path, {
      method,
      headers: {
        Authorization: auth,
        ...(rawBody ? { "Content-Type": "application/json" } : {}),
      },
      ...(rawBody ? { body: rawBody } : {}),
    });
  }

  async function callTool(token: string, name: string, args: unknown) {
    const res = await app.request(`/mcp/${encodeURIComponent(token)}`, {
      method: "POST",
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: name,
        method: "tools/call",
        params: { name, arguments: args },
      }),
    });
    expect(res.status).toBe(200);
    return JSON.parse((await res.json()).result.content[0].text);
  }

  async function connectionWithRequest() {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-1", scopes: ["instagram.profile"] }],
      },
      { store },
    );
    const requested = await callTool(
      created.connectionToken,
      "request_scope_access",
      {
        scopes: ["chatgpt.conversations", "spotify.profile"],
        reason: "Answer from chats and music.",
      },
    );
    return { ...created, requested };
  }

  it("serves a live grant id only for the scopes the gateway still holds for it", async () => {
    // The gateway keeps one id per grantee; a re-registration under the same
    // id narrows what it covers. The real verifier (the gateway mock) reports
    // that, with no verifyGrantsLive stub.
    const connect = async (scopes: string[]) => {
      const created = await createMcpConnection(
        { displayName: "Claude" },
        { store, publicOrigin: SERVER_ORIGIN },
      );
      await approveMcpConnection(
        {
          connectionId: created.connectionId,
          grants: [{ grantId: "grant-1", scopes }],
        },
        { store },
      );
      return created.connectionToken;
    };
    const gatewayGrant = (await gateway.getGrant("grant-1")) as unknown as {
      scopes: string[];
    };
    const read = async (token: string) => {
      const res = await app.request(`/mcp/${encodeURIComponent(token)}`, {
        method: "POST",
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "read_scope",
            arguments: { scope: "youtube.history" },
          },
        }),
      });
      return res.text();
    };
    const approved = ["chatgpt.conversations", "youtube.history"];
    const token = await connect(approved);
    gatewayGrant.scopes = approved;
    const neverGranted = await read(await connect(["chatgpt.conversations"]));
    const before = await callTool(token, "list_granted_scopes", {});
    expect(before.scopes.map((e: { scope: string }) => e.scope)).toContain(
      "youtube.history",
    );

    gatewayGrant.scopes = ["chatgpt.conversations"];
    const after = await callTool(token, "list_granted_scopes", {});
    expect(after.scopes.map((e: { scope: string }) => e.scope)).toEqual([
      "chatgpt.conversations",
    ]);
    expect(await read(token)).toBe(neverGranted);
  });

  it("gives the agent the host approval link, then grants the union on approve", async () => {
    const { connectionId, connectionToken, requested } =
      await connectionWithRequest();
    expect(requested.approvalUrl).toBe(
      `${APPROVAL_PAGE}?connection=${connectionId}`,
    );
    // The hook learns the public origin so the link can name this server.
    // The hook learns the public origin so the link can name this server,
    // and the read token the link carries in its fragment.
    expect(hookContexts.at(-1)).toEqual({
      serverOrigin: SERVER_ORIGIN,
      readToken: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
    });

    const list = await ownerRequest("GET", "/v1/mcp/connections");
    const [view] = (await list.json()).connections;
    expect(view.grantedScopes).toEqual(["instagram.profile"]);
    expect(view.scopeAccessRequest.scopes).toEqual([
      "chatgpt.conversations",
      "spotify.profile",
    ]);

    const res = await ownerRequest(
      "POST",
      `/v1/mcp/connections/${connectionId}/scope-request/approve`,
      { scopes: ["spotify.profile"] },
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toMatchObject({
      grantId: "grant-1",
      grantedScopes: ["instagram.profile", "spotify.profile"],
      approvedScopes: ["spotify.profile"],
      deniedScopes: ["chatgpt.conversations"],
      connection: {
        grantedScopes: ["instagram.profile", "spotify.profile"],
        scopeAccessDecision: { decision: "approved" },
      },
    });
    expect(body.connection.scopeAccessRequest).toBeUndefined();
    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        scopes: ["instagram.profile", "spotify.profile"],
        grantVersion: "2",
      }),
    );
    expect(activityRecorder.snapshot().events[0]).toMatchObject({
      tool: "owner.scope_request.approve",
      status: "succeeded",
      scopes: ["spotify.profile"],
    });

    const listed = await callTool(connectionToken, "list_granted_scopes", {});
    expect(
      listed.scopes.map((entry: { scope: string }) => entry.scope),
    ).toEqual(["instagram.profile", "spotify.profile"]);
    expect(listed.lastScopeDecision).toMatchObject({ decision: "approved" });
  });

  it("GET /:id returns one connection with its pending request", async () => {
    const { connectionId } = await connectionWithRequest();
    const res = await ownerRequest(
      "GET",
      `/v1/mcp/connections/${connectionId}`,
    );
    expect(res.status).toBe(200);
    const view = await res.json();
    expect(view).toMatchObject({
      id: connectionId,
      status: "approved",
      grantedScopes: ["instagram.profile"],
      scopeAccessRequest: {
        scopes: ["chatgpt.conversations", "spotify.profile"],
        reason: "Answer from chats and music.",
      },
    });
    expect(view).not.toHaveProperty("encryptedGranteePrivateKey");
    expect(view).not.toHaveProperty("tokenHash");

    const missing = await ownerRequest("GET", "/v1/mcp/connections/nope");
    expect(missing.status).toBe(404);
    expect((await missing.json()).error.errorCode).toBe(
      "MCP_CONNECTION_NOT_FOUND",
    );

    const anonymous = await app.request(`/v1/mcp/connections/${connectionId}`);
    expect(anonymous.status).toBe(401);
  });

  it("deny clears the request and the agent can see the denial", async () => {
    const { connectionId, connectionToken } = await connectionWithRequest();

    const res = await ownerRequest(
      "POST",
      `/v1/mcp/connections/${connectionId}/scope-request/deny`,
    );
    expect(res.status).toBe(200);
    const { connection } = await res.json();
    expect(connection.scopeAccessRequest).toBeUndefined();
    expect(connection.grantedScopes).toEqual(["instagram.profile"]);
    expect(connection.scopeAccessDecision).toMatchObject({
      decision: "denied",
      deniedScopes: ["chatgpt.conversations", "spotify.profile"],
    });
    expect(gateway.createGrant).not.toHaveBeenCalled();
    expect(activityRecorder.snapshot().events[0]).toMatchObject({
      tool: "owner.scope_request.deny",
      status: "succeeded",
    });

    const listed = await callTool(connectionToken, "list_granted_scopes", {});
    expect(listed.lastScopeDecision).toMatchObject({ decision: "denied" });
    expect(listed.pendingScopeRequest).toBeUndefined();
  });

  it("returns 409 NO_PENDING_REQUEST once answered", async () => {
    const { connectionId } = await connectionWithRequest();
    await ownerRequest(
      "POST",
      `/v1/mcp/connections/${connectionId}/scope-request/deny`,
    );

    for (const [path, body] of [
      ["deny", undefined],
      ["approve", { scopes: ["spotify.profile"] }],
    ] as const) {
      const res = await ownerRequest(
        "POST",
        `/v1/mcp/connections/${connectionId}/scope-request/${path}`,
        body,
      );
      expect(res.status).toBe(409);
      expect((await res.json()).error.errorCode).toBe("NO_PENDING_REQUEST");
    }
  });

  it("returns 400 for scopes outside the request", async () => {
    const { connectionId } = await connectionWithRequest();
    const res = await ownerRequest(
      "POST",
      `/v1/mcp/connections/${connectionId}/scope-request/approve`,
      { scopes: ["github.profile"] },
    );
    expect(res.status).toBe(400);
    expect((await res.json()).error.errorCode).toBe("SCOPE_NOT_REQUESTED");
    expect(gateway.createGrant).not.toHaveBeenCalled();
  });

  it("returns 404 for an unknown connection and 401 without owner auth", async () => {
    const missing = await ownerRequest(
      "POST",
      "/v1/mcp/connections/not-a-connection/scope-request/approve",
      { scopes: ["spotify.profile"] },
    );
    expect(missing.status).toBe(404);
    expect((await missing.json()).error.errorCode).toBe(
      "MCP_CONNECTION_NOT_FOUND",
    );

    const { connectionId } = await connectionWithRequest();
    const anonymous = await app.request(
      `/v1/mcp/connections/${connectionId}/scope-request/deny`,
      { method: "POST" },
    );
    expect(anonymous.status).toBe(401);

    // Another wallet is not this server's owner, so it cannot answer.
    const path = `/v1/mcp/connections/${connectionId}/scope-request/deny`;
    const foreign = await app.request(path, {
      method: "POST",
      headers: {
        Authorization: await buildWeb3SignedHeader({
          wallet: createTestWallet(10),
          aud: SERVER_ORIGIN,
          method: "POST",
          uri: path,
        }),
      },
    });
    expect([401, 403]).toContain(foreign.status);
    expect(
      (await store.getById(connectionId))?.scopeAccessRequest,
    ).toBeDefined();
  });

  it("never lets the asking MCP client answer its own request with its connection token", async () => {
    const { connectionId, connectionToken } = await connectionWithRequest();
    const base = `/v1/mcp/connections/${connectionId}`;
    const asClient = { Authorization: `Bearer ${connectionToken}` };

    const approve = await app.request(`${base}/scope-request/approve`, {
      method: "POST",
      headers: { ...asClient, "Content-Type": "application/json" },
      body: JSON.stringify({ scopes: ["chatgpt.conversations"] }),
    });
    expect([401, 403]).toContain(approve.status);
    const view = await app.request(base, { headers: asClient });
    expect([401, 403]).toContain(view.status);

    const record = await store.getById(connectionId);
    expect(record?.scopeAccessRequest?.scopes).toEqual([
      "chatgpt.conversations",
      "spotify.profile",
    ]);
    expect(record?.grants).toEqual([
      { grantId: "grant-1", scopes: ["instagram.profile"] },
    ]);
  });

  function lastReadToken(): string {
    const context = hookContexts.at(-1) as { readToken?: string } | undefined;
    if (!context?.readToken) throw new Error("hook got no read token");
    return context.readToken;
  }

  function tokenRead(connectionId: string, token?: string) {
    return app.request(`/v1/mcp/connections/${connectionId}/scope-request`, {
      headers: token ? { [MCP_SCOPE_REQUEST_TOKEN_HEADER]: token } : {},
    });
  }

  it("GET /:id/scope-request loads the pending request with the link token and no signature", async () => {
    const { connectionId } = await connectionWithRequest();
    const res = await tokenRead(connectionId, lastReadToken());
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const view = await res.json();
    expect(view).toEqual({
      id: connectionId,
      displayName: "Claude",
      scopeAccessRequest: {
        scopes: ["chatgpt.conversations", "spotify.profile"],
        reason: "Answer from chats and music.",
        requestedAt: expect.any(String),
      },
      grantedScopes: ["instagram.profile"],
    });

    // The hash never leaves the server, on any view.
    expect(
      (await store.getById(connectionId))?.scopeAccessRequest?.readTokenHash,
    ).toMatch(/^[0-9a-f]{64}$/);
    const owner = await (
      await ownerRequest("GET", `/v1/mcp/connections/${connectionId}`)
    ).json();
    expect(Object.keys(owner.scopeAccessRequest).sort()).toEqual([
      "reason",
      "requestedAt",
      "scopes",
    ]);
  });

  it("GET /:id/scope-request names no granted scope once the grant is revoked", async () => {
    const { connectionId } = await connectionWithRequest();
    vi.mocked(gateway.getGrant).mockResolvedValue({
      id: "grant-1",
      scopes: ["instagram.profile"],
      grantVersion: "1",
      expiresAt: null,
      revokedAt: "2026-11-01T00:00:00.000Z",
    } as never);
    const res = await tokenRead(connectionId, lastReadToken());
    expect(res.status).toBe(200);
    expect((await res.json()).grantedScopes).toEqual([]);
  });

  it("GET /:id/scope-request answers one 404 for a wrong, missing or misplaced token", async () => {
    const first = await connectionWithRequest();
    const firstToken = lastReadToken();
    const second = await connectionWithRequest();
    const answers = [
      await tokenRead(first.connectionId, `${firstToken.slice(0, -1)}x`),
      await tokenRead(first.connectionId),
      await tokenRead(first.connectionId, "a".repeat(500)),
      // A real token only opens its own connection's request.
      await tokenRead(second.connectionId, firstToken),
      await tokenRead("not-a-connection", firstToken),
    ];
    for (const res of answers) {
      expect(res.status).toBe(404);
      expect(await res.json()).toEqual({
        error: {
          code: 404,
          errorCode: "MCP_SCOPE_REQUEST_NOT_FOUND",
          message: "Scope request not found",
        },
      });
    }
  });

  it("GET /:id/scope-request stops working once the request is answered or replaced", async () => {
    const { connectionId, connectionToken } = await connectionWithRequest();
    const firstToken = lastReadToken();

    // Asking again writes a new request with a new token; the old link dies.
    await callTool(connectionToken, "request_scope_access", {
      scopes: ["github.profile"],
    });
    const secondToken = lastReadToken();
    expect(secondToken).not.toBe(firstToken);
    expect((await tokenRead(connectionId, firstToken)).status).toBe(404);
    expect((await tokenRead(connectionId, secondToken)).status).toBe(200);

    await ownerRequest(
      "POST",
      `/v1/mcp/connections/${connectionId}/scope-request/deny`,
    );
    expect((await tokenRead(connectionId, secondToken)).status).toBe(404);
  });

  it("the read token cannot answer the request", async () => {
    const { connectionId } = await connectionWithRequest();
    const res = await app.request(
      `/v1/mcp/connections/${connectionId}/scope-request/deny`,
      {
        method: "POST",
        headers: { [MCP_SCOPE_REQUEST_TOKEN_HEADER]: lastReadToken() },
      },
    );
    expect(res.status).toBe(401);
    expect(
      (await store.getById(connectionId))?.scopeAccessRequest,
    ).toBeDefined();
  });
});

describe("MCP /mcp/:token route", () => {
  let app: Hono;
  let store: McpConnectionStore;
  let gateway: GatewayClient;

  beforeEach(() => {
    store = createInMemoryMcpConnectionStore();
    gateway = makeGatewayForGrantee({
      granteeAddress: "0x0000000000000000000000000000000000000002",
    }).gateway;
    const root = new Hono();
    root.route(
      "/mcp",
      mcpStreamableHttpRoutes({
        accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        gatewayConfig,
        serverSigner: {
          signGrantRegistration: vi
            .fn()
            .mockResolvedValue("0xgrantsig" as `0x${string}`),
        },
        accessLogWriter: createMockAccessLogWriter(),
        connectionStore: store,
        indexManager: createIndexManager(initializeDatabase(":memory:")),
        hierarchyOptions: { dataDir: "/tmp" },
        oauthApprovalUrl: "https://app-dev.vana.org/mcp/connect/claude",
        localApprovalPort: LOOPBACK_PORT,
        serverPort: MAIN_PORT,
      }),
    );
    root.route(
      "/v1/mcp/connections",
      mcpConnectionsRoutes({
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        gatewayConfig,
        serverSigner: {
          signGrantRegistration: vi
            .fn()
            .mockResolvedValue("0xgrantsig" as `0x${string}`),
        },
        accessLogWriter: createMockAccessLogWriter(),
        connectionStore: store,
      }),
    );
    app = root;
  });

  it("records a scope request for owner review and clears it after widening", async () => {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-1", scopes: ["instagram.profile"] }],
      },
      { store },
    );

    const request = await app.request(
      `/mcp/${encodeURIComponent(created.connectionToken)}`,
      {
        method: "POST",
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "scope-request",
          method: "tools/call",
          params: {
            name: "request_scope_access",
            arguments: {
              scopes: ["chatgpt.history"],
              reason: "Answer from prior chats.",
            },
          },
        }),
      },
    );
    expect(request.status).toBe(200);
    const toolPayload = JSON.parse(
      (await request.json()).result.content[0].text,
    );
    expect(toolPayload).toMatchObject({
      missingScopes: ["chatgpt.history"],
      requestRecorded: true,
    });

    const listPath = "/v1/mcp/connections";
    const listAuth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "GET",
      uri: listPath,
    });
    const list = await app.request(listPath, {
      headers: { Authorization: listAuth },
    });
    expect((await list.json()).connections[0].scopeAccessRequest).toMatchObject(
      {
        scopes: ["chatgpt.history"],
        reason: "Answer from prior chats.",
      },
    );

    const approvePath = `/v1/mcp/connections/${created.connectionId}/approve`;
    const approveBody = JSON.stringify({
      grants: [
        { grantId: "grant-1", scopes: ["instagram.profile"] },
        { grantId: "grant-2", scopes: ["chatgpt.history"] },
      ],
    });
    const approveAuth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: approvePath,
      body: new TextEncoder().encode(approveBody),
    });
    const widened = await app.request(approvePath, {
      method: "POST",
      headers: {
        Authorization: approveAuth,
        "Content-Type": "application/json",
      },
      body: approveBody,
    });
    expect(widened.status).toBe(200);
    expect((await widened.json()).scopeAccessRequest).toBeUndefined();
  });

  it("reports a controller-recorded TEE scope request without retrying sandbox persistence", async () => {
    const created = await createMcpConnection(
      { displayName: "TEE Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-1", scopes: ["instagram.profile"] }],
      },
      { store },
    );
    const connection = await store.getById(created.connectionId);
    expect(connection).not.toBeNull();
    const response = await executeMcpConnectionRequest(
      new Request("https://worker.local/mcp", {
        method: "POST",
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "scope-request",
          method: "tools/call",
          params: {
            name: "request_scope_access",
            arguments: { scopes: ["chatgpt.history"] },
          },
        }),
      }),
      {
        ...connection!,
        scopeAccessRequest: {
          scopes: ["chatgpt.history"],
          requestedAt: "2026-09-17T20:30:00.000Z",
        },
      },
      {
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        accessLogWriter: createMockAccessLogWriter(),
        connectionStore: createInMemoryMcpConnectionStore(),
        indexManager: createIndexManager(initializeDatabase(":memory:")),
        hierarchyOptions: { dataDir: "/tmp" },
      },
    );

    expect(response.status).toBe(200);
    expect(await response.text()).toContain('"requestRecorded":true');
  });

  it("serves no scope on the enclave dispatch path once the grant is revoked", async () => {
    const created = await createMcpConnection(
      { displayName: "TEE Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-1", scopes: ["instagram.profile"] }],
      },
      { store },
    );
    const connection = (await store.getById(created.connectionId))!;
    const { gateway: revoked, grant } = makeGatewayForGrantee({
      granteeAddress: connection.granteeAddress,
      grantId: "grant-1",
      scopes: ["instagram.profile"],
    });
    (grant as { revokedAt: string | null }).revokedAt =
      "2026-11-01T00:00:00.000Z";
    const response = await executeMcpConnectionRequest(
      new Request("https://worker.local/mcp", {
        method: "POST",
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "list_granted_scopes", arguments: {} },
        }),
      }),
      connection,
      {
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway: revoked,
        accessLogWriter: createMockAccessLogWriter(),
        connectionStore: createInMemoryMcpConnectionStore(),
        indexManager: createIndexManager(initializeDatabase(":memory:")),
        hierarchyOptions: { dataDir: "/tmp" },
      },
    );
    const body = (await response.json()) as {
      result: { content: Array<{ text: string }> };
    };
    expect(JSON.parse(body.result.content[0]!.text).scopes).toEqual([]);
  });

  it("returns OAuth discovery challenge on stable /mcp without bearer token", async () => {
    const res = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toContain(
      `${SERVER_ORIGIN}/.well-known/oauth-protected-resource/mcp`,
    );
    expect((await res.json()).error.errorCode).toBe("MCP_AUTH_REQUIRED");
  });

  it("does not advertise OAuth on stable /mcp when approval URL is missing", async () => {
    const root = new Hono();
    root.route(
      "/mcp",
      mcpStreamableHttpRoutes({
        accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        accessLogWriter: createMockAccessLogWriter(),
        connectionStore: store,
        indexManager: createIndexManager(initializeDatabase(":memory:")),
        hierarchyOptions: { dataDir: "/tmp" },
      }),
    );
    const res = await root.request("/mcp", { method: "POST" });
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBeNull();
    expect((await res.json()).error.errorCode).toBe("INVALID_TOKEN");
  });

  it("returns 401 INVALID_TOKEN for unknown tokens", async () => {
    const res = await app.request("/mcp/totally-not-a-real-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    expect(res.status).toBe(401);
    expect((await res.json()).error.errorCode).toBe("INVALID_TOKEN");
  });

  it("returns 401 for a pending (not-yet-approved) token", async () => {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    const res = await app.request(
      `/mcp/${encodeURIComponent(created.connectionToken)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      },
    );
    expect(res.status).toBe(401);
    expect((await res.json()).error.errorCode).toBe("INVALID_TOKEN");
  });

  it("returns 401 once an approved token passes its TTL", async () => {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-ttl", scopes: ["chatgpt.history"] }],
      },
      { store },
    );
    const call = () =>
      app.request(`/mcp/${encodeURIComponent(created.connectionToken)}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      });
    expect((await call()).status).toBe(200);

    await store.update(created.connectionId, {
      tokenExpiresAt: new Date(Date.now() - 1000).toISOString(),
    });
    const res = await call();
    expect(res.status).toBe(401);
    expect((await res.json()).error.errorCode).toBe("INVALID_TOKEN");
  });

  it("serves a record stored before listener binding on the main listener only", async () => {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-legacy", scopes: ["chatgpt.history"] }],
      },
      { store },
    );
    await store.mutate(created.connectionId, ({ ingress: _, ...legacy }) => ({
      ...legacy,
    }));
    const call = (localPort: number) =>
      app.request(
        `/mcp/${encodeURIComponent(created.connectionToken)}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream",
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
        },
        { incoming: { socket: { localPort, localAddress: "127.0.0.1" } } },
      );

    expect((await call(MAIN_PORT)).status).toBe(200);
    expect((await call(LOOPBACK_PORT)).status).toBe(401);
  });
});

describe("MCP OAuth routes", () => {
  let app: Hono;
  let store: McpConnectionStore;
  let gateway: GatewayClient;

  function buildOAuthApp(extra: { mcpGrantTtlSeconds?: number } = {}) {
    store = createInMemoryMcpConnectionStore();
    const authorizationStore = createInMemoryMcpOAuthAuthorizationStore();
    const grantee = "0x0000000000000000000000000000000000000003" as const;
    gateway = makeGatewayForGrantee({ granteeAddress: grantee }).gateway;
    const root = new Hono();
    root.route(
      "/",
      mcpOAuthRoutes({
        ...extra,
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        gatewayConfig,
        serverSigner: {
          signGrantRegistration: vi
            .fn()
            .mockResolvedValue("0xgrantsig" as `0x${string}`),
        },
        accessLogWriter: createMockAccessLogWriter(),
        connectionStore: store,
        oauthAuthorizationStore: authorizationStore,
        oauthApprovalUrl: "https://app-dev.vana.org/mcp/connect/claude",
      }),
    );
    app = root;
  }

  beforeEach(() => buildOAuthApp());

  async function pendingAuthorizationId(): Promise<string> {
    const register = await app.request("/mcp/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Claude",
        redirect_uris: [CLAUDE_REDIRECT_URI],
      }),
    });
    const registered = await register.json();
    const authorize = await app.request(
      `/mcp/oauth/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: registered.client_id,
        redirect_uri: CLAUDE_REDIRECT_URI,
        code_challenge: await pkceChallenge("grant-expiry-verifier"),
        code_challenge_method: "S256",
        scope: "vana:read",
      })}`,
    );
    return new URL(authorize.headers.get("location")!).searchParams.get(
      "mcp_authorization",
    )!;
  }

  describe("grant expiry on approve", () => {
    const NOW = new Date("2026-10-08T12:00:00.000Z");
    const nowSeconds = Math.floor(NOW.getTime() / 1000);

    beforeEach(() => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(NOW);
    });
    afterEach(() => {
      vi.useRealTimers();
    });

    it("signs a perpetual grant by default, as before the option existed", async () => {
      const authorizationId = await pendingAuthorizationId();
      const res = await ownerRequest(
        "POST",
        `/v1/mcp/oauth/authorizations/${authorizationId}/approve`,
        { scopes: ["chatgpt.history"] },
      );
      expect(res.status).toBe(200);
      expect(gateway.createGrant).toHaveBeenCalledWith(
        expect.objectContaining({
          scopes: ["chatgpt.history"],
          expiresAt: "0",
        }),
      );
    });

    it("signs a 365-day expiry when mcpGrantTtlSeconds is a year", async () => {
      buildOAuthApp({ mcpGrantTtlSeconds: 365 * 24 * 60 * 60 });
      const authorizationId = await pendingAuthorizationId();
      const res = await ownerRequest(
        "POST",
        `/v1/mcp/oauth/authorizations/${authorizationId}/approve`,
        { scopes: ["chatgpt.history"] },
      );
      expect(res.status).toBe(200);
      expect(gateway.createGrant).toHaveBeenCalledWith(
        expect.objectContaining({
          scopes: ["chatgpt.history"],
          expiresAt: String(nowSeconds + 365 * 24 * 60 * 60),
        }),
      );
    });

    it("uses mcpGrantTtlSeconds when configured, 0 meaning perpetual", async () => {
      buildOAuthApp({ mcpGrantTtlSeconds: 7 * 24 * 60 * 60 });
      let authorizationId = await pendingAuthorizationId();
      await ownerRequest(
        "POST",
        `/v1/mcp/oauth/authorizations/${authorizationId}/approve`,
        { scopes: ["chatgpt.history"] },
      );
      expect(gateway.createGrant).toHaveBeenCalledWith(
        expect.objectContaining({
          expiresAt: String(nowSeconds + 7 * 24 * 60 * 60),
        }),
      );

      buildOAuthApp({ mcpGrantTtlSeconds: 0 });
      authorizationId = await pendingAuthorizationId();
      await ownerRequest(
        "POST",
        `/v1/mcp/oauth/authorizations/${authorizationId}/approve`,
        { scopes: ["chatgpt.history"] },
      );
      expect(gateway.createGrant).toHaveBeenCalledWith(
        expect.objectContaining({ expiresAt: "0" }),
      );
    });

    it("keeps an explicit expiresAt from the approve body", async () => {
      const authorizationId = await pendingAuthorizationId();
      await ownerRequest(
        "POST",
        `/v1/mcp/oauth/authorizations/${authorizationId}/approve`,
        { scopes: ["chatgpt.history"], expiresAt: 1900000000 },
      );
      expect(gateway.createGrant).toHaveBeenCalledWith(
        expect.objectContaining({ expiresAt: "1900000000" }),
      );
    });
  });

  async function ownerRequest(
    method: "GET" | "POST",
    path: string,
    body?: unknown,
  ) {
    const rawBody = body === undefined ? undefined : JSON.stringify(body);
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method,
      uri: path,
      body:
        rawBody === undefined ? undefined : new TextEncoder().encode(rawBody),
    });
    return app.request(path, {
      method,
      headers: rawBody
        ? { "Content-Type": "application/json", Authorization: auth }
        : { Authorization: auth },
      body: rawBody,
    });
  }

  it("serves OAuth metadata", async () => {
    const resource = await app.request(
      "/.well-known/oauth-protected-resource/mcp",
    );
    expect(resource.status).toBe(200);
    expect((await resource.json()).resource).toBe(`${SERVER_ORIGIN}/mcp`);

    const authServer = await app.request(
      "/.well-known/oauth-authorization-server",
    );
    expect(authServer.status).toBe(200);
    const metadata = await authServer.json();
    expect(metadata.authorization_endpoint).toBe(
      `${SERVER_ORIGIN}/mcp/oauth/authorize`,
    );
    expect(metadata.grant_types_supported).toEqual([
      "authorization_code",
      "refresh_token",
    ]);
  });

  it("returns 404 for OAuth metadata when approval URL is missing", async () => {
    const root = new Hono();
    root.route(
      "/",
      mcpOAuthRoutes({
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway: makeGatewayForGrantee({
          granteeAddress: "0x0000000000000000000000000000000000000003",
        }).gateway,
        accessLogWriter: createMockAccessLogWriter(),
        connectionStore: createInMemoryMcpConnectionStore(),
        oauthAuthorizationStore: createInMemoryMcpOAuthAuthorizationStore(),
      }),
    );
    const res = await root.request("/.well-known/oauth-protected-resource/mcp");
    expect(res.status).toBe(404);
    expect((await res.json()).error.errorCode).toBe("MCP_OAUTH_NOT_CONFIGURED");
  });

  it("returns JSON OAuth error when authorize cannot redirect", async () => {
    const res = await app.request("/mcp/oauth/authorize?response_type=token");
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({
      error: "unsupported_response_type",
    });
  });

  it("redirects authorize errors only to an allowed redirect_uri", async () => {
    const ok = await app.request(
      `/mcp/oauth/authorize?${new URLSearchParams({
        response_type: "token",
        redirect_uri: CLAUDE_REDIRECT_URI,
        state: "s1",
      })}`,
    );
    expect(ok.status).toBe(302);
    const location = new URL(ok.headers.get("location")!);
    expect(location.searchParams.get("error")).toBe(
      "unsupported_response_type",
    );
    expect(location.searchParams.get("state")).toBe("s1");

    for (const redirectUri of [
      "javascript:alert(1)",
      "data:text/html,x",
      "http://example.com/cb",
    ]) {
      for (const responseType of ["token", "code"]) {
        const res = await app.request(
          `/mcp/oauth/authorize?${new URLSearchParams({
            response_type: responseType,
            client_id: "client",
            redirect_uri: redirectUri,
            code_challenge: "challenge",
            code_challenge_method: "S256",
          })}`,
        );
        expect(res.status).toBe(400);
        expect(res.headers.get("location")).toBeNull();
        expect((await res.json()).error).toBeTruthy();
      }
    }
  });

  it("validates redirect_uris on dynamic client registration", async () => {
    const register = (redirect_uris: unknown[]) =>
      app.request("/mcp/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_name: "Client", redirect_uris }),
      });
    const accepted = await register([
      CLAUDE_REDIRECT_URI,
      "http://127.0.0.1:33418/callback",
      "cursor://anysphere.cursor-retrieval/oauth/callback",
    ]);
    expect(accepted.status).toBe(201);
    const rejected = await register([CLAUDE_REDIRECT_URI, "javascript:x"]);
    expect(rejected.status).toBe(400);
    expect(await rejected.json()).toMatchObject({
      error: "invalid_redirect_uri",
    });
  });

  describe("client identity", () => {
    /** Authorizes `clientId`; returns what the owner's approval page reads. */
    async function authorizationFor(clientId: string) {
      const authorize = await app.request(
        `/mcp/oauth/authorize?${new URLSearchParams({
          response_type: "code",
          client_id: clientId,
          redirect_uri: CLAUDE_REDIRECT_URI,
          code_challenge: await pkceChallenge("client-identity-verifier"),
          code_challenge_method: "S256",
        })}`,
      );
      const id = new URL(authorize.headers.get("location")!).searchParams.get(
        "mcp_authorization",
      );
      const view = await (
        await ownerRequest("GET", `/v1/mcp/oauth/authorizations/${id}`)
      ).json();
      const connection = (await listMcpConnectionViews(store)).find(
        (candidate) => candidate.id === view.connectionId,
      );
      return { view, displayName: connection?.displayName };
    }

    async function registerClient(metadata: Record<string, unknown>) {
      const register = await app.request("/mcp/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...metadata,
          redirect_uris: [CLAUDE_REDIRECT_URI],
        }),
      });
      return register.json();
    }

    it("shows the registered client name and uri to the owner and on the connection", async () => {
      const registered = await registerClient({
        client_name: "  Maple\u0000 AI\u202e ",
        client_uri: "https://trymaple.ai",
      });
      expect(registered.client_name).toBe("Maple AI");

      const { view, displayName } = await authorizationFor(
        registered.client_id,
      );

      expect(view.clientName).toBe("Maple AI");
      expect(view.clientUri).toBe("https://trymaple.ai/");
      expect(displayName).toBe("Maple AI");
    });

    it("caps the client name and drops a client_uri that is not http(s)", async () => {
      const registered = await registerClient({
        client_name: "x".repeat(500),
        client_uri: "javascript:alert(1)",
      });

      const { view } = await authorizationFor(registered.client_id);

      expect(view.clientName).toBe("x".repeat(MAX_CLIENT_NAME_CHARS));
      expect(view).not.toHaveProperty("clientUri");
    });

    // Registration is unauthenticated, so the store evicts the oldest client.
    it("keeps only the newest registered clients; authorized ones keep their name", async () => {
      const first = await registerClient({ client_name: "Maple AI" });
      const { view: pending } = await authorizationFor(first.client_id);

      let newest = first;
      for (let i = 0; i < MAX_MCP_OAUTH_CLIENTS; i++) {
        newest = await registerClient({ client_name: `Client ${i}` });
      }

      expect((await authorizationFor(first.client_id)).displayName).toBe(
        "MCP client",
      );
      expect((await authorizationFor(newest.client_id)).displayName).toBe(
        `Client ${MAX_MCP_OAUTH_CLIENTS - 1}`,
      );
      const stillPending = await (
        await ownerRequest("GET", `/v1/mcp/oauth/authorizations/${pending.id}`)
      ).json();
      expect(stillPending.clientName).toBe("Maple AI");
    });

    // Claude.ai may reuse a client_id this server never registered.
    it("labels an unregistered client_id with a neutral name", async () => {
      const { view, displayName } = await authorizationFor("never-registered");

      expect(view).not.toHaveProperty("clientName");
      expect(displayName).toBe("MCP client");
    });
  });

  async function authorizeLocalClient() {
    const register = await app.request("/mcp/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Claude",
        redirect_uris: [CLAUDE_REDIRECT_URI],
      }),
    });
    expect(register.status).toBe(201);
    const registered = await register.json();
    const codeVerifier = "server-route-pkce-verifier";

    const authorize = await app.request(
      `/mcp/oauth/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: registered.client_id,
        redirect_uri: CLAUDE_REDIRECT_URI,
        code_challenge: await pkceChallenge(codeVerifier),
        code_challenge_method: "S256",
        scope: "vana:read",
        state: "route-state",
      })}`,
    );
    expect(authorize.status).toBe(302);
    const approvalLocation = authorize.headers.get("location");
    expect(approvalLocation).toContain(
      "https://app-dev.vana.org/mcp/connect/claude",
    );
    const authorizationId = new URL(approvalLocation!).searchParams.get(
      "mcp_authorization",
    );
    expect(authorizationId).toMatch(/.+/);

    const pending = await ownerRequest(
      "GET",
      `/v1/mcp/oauth/authorizations/${authorizationId}`,
    );
    expect(pending.status).toBe(200);
    const pendingBody = await pending.json();
    expect(pendingBody.status).toBe("pending");

    const approve = await ownerRequest(
      "POST",
      `/v1/mcp/oauth/authorizations/${authorizationId}/approve`,
      { scopes: ["chatgpt.history"] },
    );
    expect(approve.status).toBe(200);
    const redirectTo = (await approve.json()).redirectTo;
    const redirect = new URL(redirectTo);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(CLAUDE_REDIRECT_URI);
    expect(redirect.searchParams.get("state")).toBe("route-state");
    const code = redirect.searchParams.get("code");
    expect(code).toMatch(/.+/);

    const token = await app.request("/mcp/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code!,
        code_verifier: codeVerifier,
        client_id: registered.client_id,
        redirect_uri: CLAUDE_REDIRECT_URI,
      }),
    });
    expect(token.status).toBe(200);
    const tokenBody = await token.json();
    expect(tokenBody.token_type).toBe("Bearer");
    expect(tokenBody.expires_in).toBe(MCP_TOKEN_TTL_MS / 1000);

    const approvedConnection = await store.getByTokenHash(
      await hashConnectionToken(tokenBody.access_token),
    );
    expect(approvedConnection?.status).toBe("approved");
    expect(approvedConnection?.grants).toEqual([
      { grantId: "grant-mcp-1", scopes: ["chatgpt.history"] },
    ]);

    return { registered, tokenBody, approvedConnection: approvedConnection! };
  }

  it("authorizes and calls a local MCP tool without contacting Account", async ({
    onTestFinished,
  }) => {
    const outbound = vi
      .spyOn(globalThis, "fetch")
      .mockRejectedValue(new Error("Unexpected network request"));
    onTestFinished(() => {
      outbound.mockRestore();
    });
    const { tokenBody, approvedConnection } = await authorizeLocalClient();
    const { gateway } = makeGatewayForGrantee({
      granteeAddress: approvedConnection.granteeAddress,
      scopes: ["chatgpt.history"],
    });
    const db = initializeDatabase(":memory:");
    onTestFinished(() => {
      db.close();
    });
    const tools = mcpStreamableHttpRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway,
      gatewayConfig,
      accessLogWriter: createMockAccessLogWriter(),
      connectionStore: store,
      indexManager: createIndexManager(db),
      hierarchyOptions: { dataDir: tmpdir() },
    });
    const response = await new Hono().route("/mcp", tools).request("/mcp", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${tokenBody.access_token}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "list_granted_scopes", arguments: {} },
      }),
    });
    expect(response.status).toBe(200);
    const { result } = await response.json();
    expect(result.isError).not.toBe(true);
    expect(result.content[0].text).toContain("chatgpt.history");
    expect(outbound).not.toHaveBeenCalled();
  });

  it("creates an authorization from Claude OAuth and redeems it after owner approval", async () => {
    const { registered, tokenBody } = await authorizeLocalClient();
    // The client renews without a second consent screen, and the refresh
    // token it just spent stops working.
    const refresh = (refreshToken: string) =>
      app.request("/mcp/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: refreshToken,
          client_id: registered.client_id,
        }),
      });

    const rotated = await refresh(tokenBody.refresh_token);
    expect(rotated.status).toBe(200);
    const rotatedBody = await rotated.json();
    expect(rotatedBody.expires_in).toBe(MCP_TOKEN_TTL_MS / 1000);
    expect(rotatedBody.access_token).not.toBe(tokenBody.access_token);
    expect(
      await store.getByTokenHash(
        await hashConnectionToken(rotatedBody.access_token),
      ),
    ).toMatchObject({ status: "approved" });

    const replay = await refresh(tokenBody.refresh_token);
    expect(replay.status).toBe(400);
    expect((await replay.json()).error).toBe("invalid_grant");

    // Reuse detection took the whole family down with it.
    expect((await refresh(rotatedBody.refresh_token)).status).toBe(400);
  });

  it("rejects an unknown grant type", async () => {
    const res = await app.request("/mcp/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials" }),
    });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("unsupported_grant_type");
  });
});

describe("MCP read_scope tool (grant-gated + access-logged)", () => {
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let indexManager: IndexManager;
  let store: McpConnectionStore;

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "mcp-tool-test-"));
    hierarchyOptions = { dataDir };
    indexManager = createIndexManager(initializeDatabase(":memory:"));
    store = createInMemoryMcpConnectionStore();
  });

  afterEach(async () => {
    indexManager.close();
    await rm(dataDir, { recursive: true, force: true });
  });

  function buildDataApiDeps(
    gateway: GatewayClient,
    accessLogWriter: AccessLogWriter,
  ): PersonalServerDataApiDeps {
    const dataStorage = createNodeDataStorage({
      legacyWriteSeal: openLegacyWriteSealForTests(),
      indexManager,
      hierarchyOptions,
    });
    return {
      storage: dataStorage,
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      auth: createServerApiAuth({
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        dataStorage,
      }),
      accessLogWriter,
      logger,
    };
  }

  it("read_scope reads through the grant-gated path and writes an access log", async () => {
    // 1. Create + approve an MCP connection.
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    const record = (await store.getById(created.connectionId))!;
    const granteeAddress = record.granteeAddress;
    const { gateway } = makeGatewayForGrantee({
      granteeAddress,
      grantId: "grant-mcp-1",
      scopes: ["instagram.*"],
    });
    const accessLogWriter = createMockAccessLogWriter();
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-mcp-1", scopes: ["instagram.*"] }],
      },
      { store },
    );

    // 2. Owner ingests a scope.
    await ingestScope({
      scope: "instagram.profile",
      data: { username: "mcp_user" },
      indexManager,
      hierarchyOptions,
      gateway,
      accessLogWriter,
    });

    // 3. Build the read client + tool context and invoke `read_scope`.
    const approved = (await store.getById(created.connectionId))!;
    const granteeAccount = loadMcpGranteeAccount({
      address: approved.granteeAddress,
      publicKey: approved.granteePublicKey,
      encryptedPrivateKey: approved.encryptedGranteePrivateKey,
    });
    const dataApiDeps = buildDataApiDeps(gateway, accessLogWriter);
    const readClient = createMcpDataReadClient({
      serverOrigin: SERVER_ORIGIN,
      granteeAccount,
      dataApiDeps,
    });
    const tool = MCP_TOOLS.find((t) => t.name === "read_scope")!;
    const ctx: McpToolContext = { connection: approved, readClient };
    const ingestEntriesBefore = accessLogWriter.entries.length;

    const result = await tool.handler({ scope: "instagram.profile" }, ctx);

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text);
    expect(payload.scope).toBe("instagram.profile");
    expect(payload.grantId).toBe("grant-mcp-1");
    expect(payload.blocks).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          path: "$.data",
          value: { username: "mcp_user" },
        }),
      ]),
    );

    // Access log: the read added a new entry.
    expect(accessLogWriter.entries.length).toBeGreaterThan(ingestEntriesBefore);
    const last = accessLogWriter.entries.at(-1) as {
      builder: string;
      scope: string;
      action: string;
      grantId: string;
    };
    expect(last.action).toBe("read");
    expect(last.scope).toBe("instagram.profile");
    expect(last.grantId).toBe("grant-mcp-1");
    // CRITICAL: log records the per-connection grantee, NOT the owner.
    expect(last.builder.toLowerCase()).toBe(granteeAddress.toLowerCase());
    expect(last.builder.toLowerCase()).not.toBe(
      ownerWallet.address.toLowerCase(),
    );
  });

  it("local MCP route returns embedded raw files without hanging", async () => {
    const created = await createMcpConnection(
      { displayName: "Codex route repro" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    const record = (await store.getById(created.connectionId))!;
    const { gateway } = makeGatewayForGrantee({
      granteeAddress: record.granteeAddress,
      grantId: "grant-file-1",
      scopes: ["manual.document"],
    });
    const accessLogWriter = createMockAccessLogWriter();
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-file-1", scopes: ["manual.document"] }],
      },
      { store },
    );

    const dataApp = dataRoutes({
      accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      indexManager,
      hierarchyOptions,
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: ownerWallet.address,
      gateway,
      accessLogWriter,
    });
    const pdf = new Uint8Array(154_453);
    pdf.set(new TextEncoder().encode("%PDF-1.4\n"));
    const writeAuth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: "/manual.document",
      body: pdf,
    });
    const write = await dataApp.request("/manual.document", {
      method: "POST",
      headers: {
        "Content-Type": "application/pdf",
        "X-Filename": "scan.pdf",
        Authorization: writeAuth,
      },
      body: pdf,
    });
    expect(write.status).toBe(201);

    const root = new Hono();
    root.route(
      "/mcp",
      mcpStreamableHttpRoutes({
        accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        gatewayConfig,
        serverSigner: {
          signGrantRegistration: vi
            .fn()
            .mockResolvedValue("0xgrantsig" as `0x${string}`),
        },
        accessLogWriter,
        connectionStore: store,
        indexManager,
        hierarchyOptions,
        oauthApprovalUrl: "https://app-dev.vana.org/mcp",
      }),
    );

    async function rpc(
      id: string,
      method: string,
      params: Record<string, unknown>,
    ) {
      const res = await root.request(
        `/mcp/${encodeURIComponent(created.connectionToken)}`,
        {
          method: "POST",
          headers: {
            Accept: "application/json, text/event-stream",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
        },
      );
      const text = await res.text();
      return {
        status: res.status,
        bytes: new TextEncoder().encode(text).byteLength,
        body: JSON.parse(text),
      };
    }

    async function withHangTimeout<T>(
      label: string,
      promise: Promise<T>,
    ): Promise<T> {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          promise,
          new Promise<never>((_, reject) => {
            timer = setTimeout(
              () => reject(new Error(`${label} hung for 5000ms`)),
              5000,
            );
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    }

    const inline = await withHangTimeout(
      "inline file tool response",
      rpc("inline", "tools/call", {
        name: "get_scope_file",
        arguments: { scope: "manual.document", includeContent: true },
      }),
    );
    expect(inline.status).toBe(200);
    expect(inline.bytes).toBeGreaterThan(200_000);
    expect(
      inline.body.result.content.map((item: { type: string }) => item.type),
    ).toEqual(["text", "resource"]);

    const resource = await withHangTimeout(
      "raw file resource read response",
      rpc("resource", "resources/read", {
        uri: "vana://scope/manual.document/raw",
      }),
    );
    expect(resource.status).toBe(200);
    expect(resource.bytes).toBeGreaterThan(200_000);
    expect(resource.body.result.contents[0].blob).toMatch(/^JVBERi0xLjQK/u);
  });

  it("read_scope rejects top-level source ids even when a wildcard grant exists", async () => {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-mcp-1", scopes: ["instagram.*"] }],
      },
      { store },
    );
    const readScopeBlocks = vi
      .fn()
      .mockResolvedValue(blockReadResult({ scope: "instagram", value: {} }));
    const tool = MCP_TOOLS.find((t) => t.name === "read_scope")!;

    const result = await tool.handler(
      { scope: "instagram" },
      {
        connection: (await store.getById(created.connectionId))!,
        readClient: {
          listScopes: vi.fn(),
          readScopeBlocks,
        },
      },
    );

    expect(result.isError).toBe(true);
    expect(JSON.parse(result.content[0].text)).toMatchObject({
      error: "scope_not_granted",
      grantedScopes: ["instagram.*"],
    });
    expect(readScopeBlocks).not.toHaveBeenCalled();
  });

  it("search_personal_context expands wildcard scopes through the real read client", async () => {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    const record = (await store.getById(created.connectionId))!;
    const { gateway } = makeGatewayForGrantee({
      granteeAddress: record.granteeAddress,
      grantId: "grant-mcp-1",
      scopes: ["instagram.*"],
    });
    const accessLogWriter = createMockAccessLogWriter();
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-mcp-1", scopes: ["instagram.*"] }],
      },
      { store },
    );

    await ingestScope({
      scope: "instagram.profile",
      data: { username: "mcp_user" },
      indexManager,
      hierarchyOptions,
      gateway,
      accessLogWriter,
    });
    await ingestScope({
      scope: "instagram.ads",
      data: { advertisers: [{ name: "Acme" }] },
      indexManager,
      hierarchyOptions,
      gateway,
      accessLogWriter,
    });

    const approved = (await store.getById(created.connectionId))!;
    const readClient = createMcpDataReadClient({
      serverOrigin: SERVER_ORIGIN,
      granteeAccount: loadMcpGranteeAccount({
        address: approved.granteeAddress,
        publicKey: approved.granteePublicKey,
        encryptedPrivateKey: approved.encryptedGranteePrivateKey,
      }),
      dataApiDeps: buildDataApiDeps(gateway, accessLogWriter),
    });
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;

    const result = await tool.handler(
      { query: "mcp_user", scopes: ["instagram.*"], maxScopes: 2 },
      { connection: approved, readClient },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      matches: Array<{ scope: string; preview: string }>;
      searchedScopes: string[];
      skippedScopes: string[];
      errors: unknown[];
    };
    expect(payload.errors).toEqual([]);
    expect(payload.searchedScopes).toEqual([
      "instagram.ads",
      "instagram.profile",
    ]);
    expect(payload.skippedScopes).toEqual([]);
    expect(payload.matches).toEqual([
      expect.objectContaining({
        scope: "instagram.profile",
        preview: expect.stringContaining("mcp_user"),
      }),
    ]);
  });

  it("search_personal_context searches bounded storage blocks without full envelope parsing", async () => {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    const record = (await store.getById(created.connectionId))!;
    const { gateway } = makeGatewayForGrantee({
      granteeAddress: record.granteeAddress,
      grantId: "grant-mcp-1",
      scopes: ["chatgpt.conversations"],
    });
    const accessLogWriter = createMockAccessLogWriter();
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-mcp-1", scopes: ["chatgpt.conversations"] }],
      },
      { store },
    );

    await ingestScope({
      scope: "chatgpt.conversations",
      data: {
        text: `needle ${"x".repeat(250_000)}`,
      },
      indexManager,
      hierarchyOptions,
      gateway,
      accessLogWriter,
    });

    const approved = (await store.getById(created.connectionId))!;
    const dataApiDeps = buildDataApiDeps(gateway, accessLogWriter);
    const fullRead = vi
      .spyOn(dataApiDeps.storage, "readEnvelope")
      .mockRejectedValue(new Error("search must not parse the full envelope"));
    const readClient = createMcpDataReadClient({
      serverOrigin: SERVER_ORIGIN,
      granteeAccount: loadMcpGranteeAccount({
        address: approved.granteeAddress,
        publicKey: approved.granteePublicKey,
        encryptedPrivateKey: approved.encryptedGranteePrivateKey,
      }),
      dataApiDeps,
    });
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;

    const result = await tool.handler(
      { query: "needle", scopes: ["chatgpt.conversations"] },
      { connection: approved, readClient },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      matches: Array<{ scope: string; searchedChars: number }>;
      truncatedScopes: string[];
      errors: unknown[];
    };
    expect(payload.errors).toEqual([]);
    expect(payload.matches).toEqual([
      expect.objectContaining({
        scope: "chatgpt.conversations",
      }),
    ]);
    expect(payload.matches[0]!.searchedChars).toBeLessThanOrEqual(70_000);
    expect(payload.matches[0]!.searchedChars).toBeGreaterThan(45_000);
    expect(payload.truncatedScopes).toEqual([]);
    expect(fullRead).not.toHaveBeenCalled();
    expect(accessLogWriter.entries).toContainEqual(
      expect.objectContaining({
        action: "read",
        builder: approved.granteeAddress,
        grantId: "grant-mcp-1",
        scope: "chatgpt.conversations",
      }),
    );
  });

  it("search_personal_context searches decoded escaped text through server storage blocks", async () => {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    const record = (await store.getById(created.connectionId))!;
    const { gateway } = makeGatewayForGrantee({
      granteeAddress: record.granteeAddress,
      grantId: "grant-mcp-1",
      scopes: ["notes.profile"],
    });
    const accessLogWriter = createMockAccessLogWriter();
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-mcp-1", scopes: ["notes.profile"] }],
      },
      { store },
    );

    await ingestScope({
      scope: "notes.profile",
      data: {
        text: 'line one\nline "two" uses C:\\tmp',
      },
      indexManager,
      hierarchyOptions,
      gateway,
      accessLogWriter,
    });

    const approved = (await store.getById(created.connectionId))!;
    const dataApiDeps = buildDataApiDeps(gateway, accessLogWriter);
    const readClient = createMcpDataReadClient({
      serverOrigin: SERVER_ORIGIN,
      granteeAccount: loadMcpGranteeAccount({
        address: approved.granteeAddress,
        publicKey: approved.granteePublicKey,
        encryptedPrivateKey: approved.encryptedGranteePrivateKey,
      }),
      dataApiDeps,
    });
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;

    const result = await tool.handler(
      { query: 'one\nline "two" uses C:\\tmp', scopes: ["notes.profile"] },
      { connection: approved, readClient },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      matches: Array<{ scope: string; preview: string }>;
      errors: unknown[];
    };
    expect(payload.errors).toEqual([]);
    expect(payload.matches).toEqual([
      expect.objectContaining({
        scope: "notes.profile",
        preview: expect.stringContaining('line "two" uses C:\\tmp'),
      }),
    ]);
  });

  it("search_personal_context hides unexpected bounded storage errors", async () => {
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    const record = (await store.getById(created.connectionId))!;
    const { gateway } = makeGatewayForGrantee({
      granteeAddress: record.granteeAddress,
      grantId: "grant-mcp-1",
      scopes: ["github.profile"],
    });
    const accessLogWriter = createMockAccessLogWriter();
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-mcp-1", scopes: ["github.profile"] }],
      },
      { store },
    );

    await ingestScope({
      scope: "github.profile",
      data: { username: "octo" },
      indexManager,
      hierarchyOptions,
      gateway,
      accessLogWriter,
    });

    const approved = (await store.getById(created.connectionId))!;
    const dataApiDeps = buildDataApiDeps(gateway, accessLogWriter);
    // A path under this machine's home directory: the error must not leak it.
    const HOME_DATA = join(homedir(), "personal-server", "data");
    dataApiDeps.storage.readScopeBlocks = vi
      .fn()
      .mockRejectedValue(new Error(`ENOENT: ${HOME_DATA}/github.profile.json`));
    const readClient = createMcpDataReadClient({
      serverOrigin: SERVER_ORIGIN,
      granteeAccount: loadMcpGranteeAccount({
        address: approved.granteeAddress,
        publicKey: approved.granteePublicKey,
        encryptedPrivateKey: approved.encryptedGranteePrivateKey,
      }),
      dataApiDeps,
    });
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;

    const result = await tool.handler(
      { query: "octo", scopes: ["github.profile"] },
      { connection: approved, readClient },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      errors: Array<{ scope: string; status?: number; bodyPreview: string }>;
    };
    expect(payload.errors).toEqual([
      expect.objectContaining({
        scope: "github.profile",
        error: "scope_read_failed",
        status: 503,
        bodyPreview: expect.stringContaining("BOUNDED_DATA_UNAVAILABLE"),
      }),
    ]);
    expect(result.content[0].text).not.toContain(homedir());
  });

  it("read_scope returns scope_not_granted for scopes outside the grant", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    const record = (await store.getById(created.connectionId))!;
    const { gateway } = makeGatewayForGrantee({
      granteeAddress: record.granteeAddress,
      scopes: ["instagram.profile"],
    });
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-mcp-1", scopes: ["instagram.profile"] }],
      },
      { store },
    );
    const accessLogWriter = createMockAccessLogWriter();
    const approved = (await store.getById(created.connectionId))!;
    const readClient = createMcpDataReadClient({
      serverOrigin: SERVER_ORIGIN,
      granteeAccount: loadMcpGranteeAccount({
        address: approved.granteeAddress,
        publicKey: approved.granteePublicKey,
        encryptedPrivateKey: approved.encryptedGranteePrivateKey,
      }),
      dataApiDeps: buildDataApiDeps(gateway, accessLogWriter),
    });
    const tool = MCP_TOOLS.find((t) => t.name === "read_scope")!;
    const result = await tool.handler(
      { scope: "chatgpt.history" },
      { connection: approved, readClient },
    );
    expect(result.isError).toBe(true);
    const payload = JSON.parse(result.content[0].text);
    expect(payload.error).toBe("scope_not_granted");
    // No access log entry on tool-side rejection.
    expect(accessLogWriter.entries).toHaveLength(0);
  });

  it("list_granted_scopes only exposes scopes from this connection's grants", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [
          { grantId: "g1", scopes: ["instagram.*"], sourceId: "instagram" },
          { grantId: "g2", scopes: ["chatgpt.history"], sourceId: "chatgpt" },
        ],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const tool = MCP_TOOLS.find((t) => t.name === "list_granted_scopes")!;
    const result = await tool.handler(
      {},
      {
        connection: approved,
        readClient: {} as never,
      },
    );
    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text);
    expect(payload.scopes).toEqual([
      expect.objectContaining({ scope: "chatgpt.history" }),
      expect.objectContaining({ scope: "instagram.*" }),
    ]);
  });

  it("list_granted_sources derives source ids from scope-only grants", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [
          { grantId: "g1", scopes: ["instagram.profile", "instagram.posts"] },
          { grantId: "g2", scopes: ["chatgpt.history"] },
        ],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const tool = MCP_TOOLS.find((t) => t.name === "list_granted_sources")!;
    const result = await tool.handler(
      {},
      {
        connection: approved,
        readClient: {} as never,
      },
    );
    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text);
    expect(payload.sources).toEqual(["chatgpt", "instagram"]);
  });

  it("search_personal_context returns bounded previews instead of full envelopes", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["chatgpt.conversations"] }],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;
    const largePrefix = "x".repeat(5_000);
    const largeSuffix = "y".repeat(5_000);

    const result = await tool.handler(
      {
        query: "unique-match",
        scopes: ["chatgpt.conversations"],
        limit: 5,
      },
      {
        connection: approved,
        readClient: {
          listScopes: vi.fn(),
          readScopeBlocks: vi.fn().mockResolvedValue(
            blockReadResult({
              scope: "chatgpt.conversations",
              value: `${largePrefix} unique-match ${largeSuffix}`,
            }),
          ),
        },
      },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      matches: Array<{
        scope: string;
        collectedAt?: string;
        preview: string;
        searchedChars: number;
      }>;
      errors: unknown[];
      searchedScopes: string[];
      skippedScopes: string[];
    };
    expect(payload.errors).toEqual([]);
    expect(payload.searchedScopes).toEqual(["chatgpt.conversations"]);
    expect(payload.skippedScopes).toEqual([]);
    expect(payload.matches).toHaveLength(1);
    expect(payload.matches[0]).toMatchObject({
      scope: "chatgpt.conversations",
      collectedAt: "2026-06-01T12:00:00.000Z",
    });
    expect(payload.matches[0].preview).toContain("unique-match");
    expect(payload.matches[0].preview.length).toBeLessThan(700);
    expect(payload.matches[0].searchedChars).toBeGreaterThan(10_000);
    expect(result.content[0].text).not.toContain(largePrefix);
    expect(result.content[0].text).not.toContain(largeSuffix);
  });

  it("search_personal_context expands wildcard grants but caps searched scopes", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["instagram.*"] }],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const readScopeBlocks = vi
      .fn()
      .mockResolvedValue(
        blockReadResult({ scope: "instagram.ads", value: "needle_user" }),
      );
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;

    const result = await tool.handler(
      { query: "needle", scopes: ["instagram.*"], maxScopes: 1 },
      {
        connection: approved,
        readClient: {
          listScopes: vi.fn().mockResolvedValue({
            status: 200,
            scopes: [
              {
                scope: "instagram.ads",
                latestCollectedAt: "2026-06-01T12:00:00.000Z",
                versionCount: 1,
              },
              {
                scope: "instagram.posts",
                latestCollectedAt: "2026-06-01T12:00:00.000Z",
                versionCount: 1,
              },
              {
                scope: "instagram.profile",
                latestCollectedAt: "2026-06-01T12:00:00.000Z",
                versionCount: 1,
              },
            ],
            total: 3,
            limit: 200,
            offset: 0,
          }),
          readScopeBlocks,
        },
      },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      matches: Array<{ scope: string; preview: string }>;
      searchedScopes: string[];
      skippedScopes: string[];
      errors: unknown[];
    };
    expect(payload.errors).toEqual([]);
    expect(payload.searchedScopes).toEqual(["instagram.ads"]);
    expect(payload.skippedScopes).toEqual([
      "instagram.posts",
      "instagram.profile",
    ]);
    expect(payload.matches).toHaveLength(1);
    expect(payload.matches[0].scope).toBe("instagram.ads");
    expect(payload.matches[0].preview).toContain("needle_user");
    expect(readScopeBlocks).toHaveBeenCalledTimes(1);
  });

  it("search_personal_context stops wildcard discovery once the scope cap is filled", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [
          { grantId: "g1", scopes: ["instagram.*"] },
          { grantId: "g2", scopes: ["youtube.*"] },
        ],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const listScopes = vi.fn().mockResolvedValue({
      status: 200,
      scopes: [
        {
          scope: "instagram.profile",
          latestCollectedAt: "2026-06-01T12:00:00.000Z",
          versionCount: 1,
        },
        {
          scope: "instagram.posts",
          latestCollectedAt: "2026-06-01T12:00:00.000Z",
          versionCount: 1,
        },
      ],
      total: 2,
      limit: 200,
      offset: 0,
    });
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;

    const result = await tool.handler(
      {
        query: "needle",
        scopes: ["instagram.*", "youtube.*"],
        maxScopes: 1,
      },
      {
        connection: approved,
        readClient: {
          listScopes,
          readScopeBlocks: vi.fn().mockResolvedValue(
            blockReadResult({
              scope: "instagram.profile",
              value: "needle_user",
            }),
          ),
        },
      },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      searchedScopes: string[];
      skippedScopes: string[];
      errors: unknown[];
    };
    expect(listScopes).toHaveBeenCalledTimes(1);
    expect(payload.errors).toEqual([]);
    expect(payload.searchedScopes).toEqual(["instagram.profile"]);
    expect(payload.skippedScopes).toEqual(["instagram.posts", "youtube.*"]);
  });

  it("search_personal_context does not treat wildcard grants as covering top-level source ids", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["instagram.*"] }],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const listScopes = vi.fn();
    const readScopeBlocks = vi.fn();
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;

    const result = await tool.handler(
      { query: "needle", scopes: ["instagram"] },
      {
        connection: approved,
        readClient: { listScopes, readScopeBlocks },
      },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      searchedScopes: string[];
      errors: Array<{ scope: string; error: string }>;
    };
    expect(payload.searchedScopes).toEqual([]);
    expect(payload.errors).toEqual([
      { scope: "instagram", error: "scope_not_granted" },
    ]);
    expect(listScopes).not.toHaveBeenCalled();
    expect(readScopeBlocks).not.toHaveBeenCalled();
  });

  it("search_personal_context rejects oversized queries without echoing them", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["github.profile"] }],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;
    const oversizedQuery = "q".repeat(1_000);

    const result = await tool.handler(
      { query: oversizedQuery, scopes: ["github.profile"] },
      {
        connection: approved,
        readClient: {
          listScopes: vi.fn(),
          readScopeBlocks: vi.fn(),
        },
      },
    );

    expect(result.isError).toBe(true);
    const payload = JSON.parse(result.content[0].text);
    expect(payload).toEqual({
      error: "query_too_long",
      maxQueryChars: 256,
    });
    expect(result.content[0].text).not.toContain(oversizedQuery);
  });

  it("search_personal_context caps requested scope input and summarizes overflow", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["github.profile"] }],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;
    const oversizedScope = "x".repeat(1_000);
    const requestedScopes = [
      oversizedScope,
      ...Array.from({ length: 420 }, (_value, index) => `unknown.${index}`),
    ];

    const result = await tool.handler(
      { query: "needle", scopes: requestedScopes },
      {
        connection: approved,
        readClient: {
          listScopes: vi.fn(),
          readScopeBlocks: vi.fn(),
        },
      },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      errors: Array<{ scope: string; error: string }>;
      skippedScopes: string[];
      limits: { maxRequestedScopes: number; scopeChars: number };
    };
    expect(payload.errors).toHaveLength(399);
    expect(
      payload.errors.every((entry) => entry.error === "scope_not_granted"),
    ).toBe(true);
    expect(payload.skippedScopes).toEqual([
      "21 requested scopes omitted by input cap",
      "1 invalid requested scopes omitted",
    ]);
    expect(payload.limits).toMatchObject({
      maxRequestedScopes: 400,
      scopeChars: 128,
    });
    expect(result.content[0].text).not.toContain(oversizedScope);
  });

  it("search_personal_context reports wildcard discovery timeout without hanging", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["instagram.*"] }],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const readScopeBlocks = vi.fn();
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;

    const result = await tool.handler(
      { query: "needle", scopes: ["instagram.*"], timeoutMs: 50 },
      {
        connection: approved,
        readClient: {
          listScopes: vi.fn().mockReturnValue(new Promise(() => undefined)),
          readScopeBlocks,
        },
      },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      searchedScopes: string[];
      errors: Array<{ scope: string; error: string; bodyPreview?: string }>;
    };
    expect(payload.searchedScopes).toEqual([]);
    expect(payload.errors).toEqual([
      expect.objectContaining({
        scope: "instagram.*",
        error: "scope_list_timeout",
        bodyPreview: expect.stringContaining(
          "list scopes for instagram.* timed out after 1000ms",
        ),
      }),
    ]);
    expect(readScopeBlocks).not.toHaveBeenCalled();
  });

  it("search_personal_context reports per-scope timeout without failing the whole search", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [
          { grantId: "g1", scopes: ["chatgpt.conversations"] },
          { grantId: "g2", scopes: ["github.profile"] },
        ],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;

    // The slow scope never resolves, so the handler's per-scope timeout must
    // fire. Drive that timeout with fake timers instead of waiting on the real
    // ~500ms wall clock, which raced under CI load and flaked (BUI-631).
    const result = await (async () => {
      vi.useFakeTimers();
      try {
        const resultPromise = tool.handler(
          {
            query: "needle",
            scopes: ["chatgpt.conversations", "github.profile"],
            timeoutMs: 50,
          },
          {
            connection: approved,
            readClient: {
              listScopes: vi.fn(),
              readScopeBlocks: vi
                .fn()
                .mockImplementation(({ scope }: { scope: string }) =>
                  scope === "chatgpt.conversations"
                    ? new Promise(() => undefined)
                    : Promise.resolve(
                        blockReadResult({ scope, value: "needle_user" }),
                      ),
                ),
            },
          },
        );
        // Advance past the total budget so the per-scope timeout deterministically
        // fires and the fast scope resolves.
        await vi.advanceTimersByTimeAsync(1000);
        return await resultPromise;
      } finally {
        vi.useRealTimers();
      }
    })();

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      matches: Array<{ scope: string }>;
      errors: Array<{ scope: string; error: string }>;
    };
    expect(payload.matches).toEqual([
      expect.objectContaining({ scope: "github.profile" }),
    ]);
    expect(payload.errors).toContainEqual({
      scope: "chatgpt.conversations",
      error: "scope_search_timeout",
      bodyPreview: expect.stringContaining(
        "read blocks for chatgpt.conversations timed out after 500ms",
      ),
    });
  });

  it("search_personal_context stops after match output is capped", async () => {
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [
          { grantId: "g1", scopes: ["github.profile"] },
          { grantId: "g2", scopes: ["linkedin.profile"] },
        ],
      },
      { store },
    );
    const approved = (await store.getById(created.connectionId))!;
    const tool = MCP_TOOLS.find((t) => t.name === "search_personal_context")!;
    const largeSuffix = "x".repeat(120_000);

    const result = await tool.handler(
      {
        query: "needle",
        scopes: ["github.profile", "linkedin.profile"],
        limit: 1,
      },
      {
        connection: approved,
        readClient: {
          listScopes: vi.fn(),
          readScopeBlocks: vi
            .fn()
            .mockImplementation(({ scope }: { scope: string }) =>
              Promise.resolve(
                blockReadResult({
                  scope,
                  value:
                    scope === "github.profile"
                      ? `needle ${largeSuffix}`
                      : largeSuffix,
                  nextCursor: "cursor-2",
                }),
              ),
            ),
        },
      },
    );

    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0].text) as {
      matches: Array<{ scope: string }>;
      searchedScopes: string[];
      truncatedScopes: string[];
    };
    expect(payload.matches).toEqual([
      expect.objectContaining({ scope: "github.profile" }),
    ]);
    expect(payload.searchedScopes).toEqual(["github.profile"]);
    expect(payload.truncatedScopes).toEqual(["github.profile"]);
  });

  it("exposes stable list/read/search/remember MCP tools", () => {
    expect(MCP_TOOLS.map((tool) => tool.name)).toEqual([
      "list_granted_sources",
      "list_granted_scopes",
      "request_scope_access",
      "read_scope",
      "list_scope_blocks",
      "get_scope_file",
      "search_personal_context",
      "remember",
      "forget",
    ]);
  });
});

describe("revoked connection cannot be resolved by token", () => {
  it("revoked record returns null on getByTokenHash even with a known token", async () => {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: SERVER_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["instagram.*"] }],
      },
      { store },
    );
    const hash = await hashConnectionToken(created.connectionToken);
    expect(await store.getByTokenHash(hash)).not.toBeNull();
    await store.update(created.connectionId, { status: "revoked" });
    expect(await store.getByTokenHash(hash)).toBeNull();
  });
});

describe("MCP /mcp/session (self-signing handshake)", () => {
  const appWallet = createTestWallet(21);
  const GRANT_ID = "grant-sess-1";

  function buildApp(extra: Record<string, unknown>): Hono {
    const gateway = makeGatewayForGrantee({
      granteeAddress: appWallet.address,
      grantId: GRANT_ID,
      scopes: ["instagram.profile"],
    }).gateway;
    const root = new Hono();
    root.route(
      "/mcp",
      mcpStreamableHttpRoutes({
        accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        ...extra,
      }),
    );
    return root;
  }

  function sessionProof(): Promise<string> {
    return buildWeb3SignedHeader({
      wallet: appWallet,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: "/mcp/session",
      grantId: GRANT_ID,
    });
  }

  it("mints a session token, then rejects a replay of the same proof", async () => {
    const app = buildApp({ gatewayConfig });
    const proof = await sessionProof();

    const first = await app.request("/mcp/session", {
      method: "POST",
      headers: { Authorization: proof },
    });
    expect(first.status).toBe(200);
    const firstBody = (await first.json()) as { access_token?: string };
    expect(firstBody.access_token).toBeTruthy();

    // Replaying the identical still-valid proof must NOT mint a second token.
    const replay = await app.request("/mcp/session", {
      method: "POST",
      headers: { Authorization: proof },
    });
    expect(replay.status).toBe(401);
    expect((await replay.json()).error.errorCode).toBe(
      "MCP_SESSION_PROOF_REPLAY",
    );
  });

  // Signature malleability: the same secp256k1 signature has many byte
  // encodings that recover to the same signer (v as 27/28 or 0/1, hex case,
  // and the ECDSA (r, n-s) twin). A replay guard keyed on the raw header
  // sees each encoding as a new proof. The guard must key on the signed
  // payload, which no re-encoding can change.
  function reencodeSignature(proof: string, variant: "v" | "case"): string {
    const dot = proof.lastIndexOf(".");
    const head = proof.slice(0, dot + 1);
    const sig = proof.slice(dot + 1);
    if (variant === "case") {
      return head + sig.slice(0, 2) + sig.slice(2).toUpperCase();
    }
    const v = sig.slice(-2).toLowerCase();
    const flipped =
      v === "1b" ? "00" : v === "1c" ? "01" : v === "00" ? "1b" : "1c";
    return head + sig.slice(0, -2) + flipped;
  }

  it("rejects a replay whose signature was re-encoded (v byte flipped)", async () => {
    const app = buildApp({ gatewayConfig });
    const proof = await sessionProof();
    const first = await app.request("/mcp/session", {
      method: "POST",
      headers: { Authorization: proof },
    });
    expect(first.status).toBe(200);

    const replay = await app.request("/mcp/session", {
      method: "POST",
      headers: { Authorization: reencodeSignature(proof, "v") },
    });
    expect(replay.status).toBe(401);
    expect((await replay.json()).error.errorCode).toBe(
      "MCP_SESSION_PROOF_REPLAY",
    );
  });

  it("rejects a replay whose signature hex case was changed", async () => {
    const app = buildApp({ gatewayConfig });
    const proof = await sessionProof();
    const first = await app.request("/mcp/session", {
      method: "POST",
      headers: { Authorization: proof },
    });
    expect(first.status).toBe(200);

    const replay = await app.request("/mcp/session", {
      method: "POST",
      headers: { Authorization: reencodeSignature(proof, "case") },
    });
    expect(replay.status).toBe(401);
    expect((await replay.json()).error.errorCode).toBe(
      "MCP_SESSION_PROOF_REPLAY",
    );
  });

  it("rejects a proof whose lifetime exceeds the server cap", async () => {
    const app = buildApp({ gatewayConfig });
    const now = Math.floor(Date.now() / 1000);
    const longLived = await buildWeb3SignedHeader({
      wallet: appWallet,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: "/mcp/session",
      grantId: GRANT_ID,
      iat: now,
      exp: now + 60 * 60 * 24, // a day: an attacker-chosen replay window
    });
    const res = await app.request("/mcp/session", {
      method: "POST",
      headers: { Authorization: longLived },
    });
    expect(res.status).toBe(401);
    expect((await res.json()).error.errorCode).toBe(
      "MCP_SESSION_PROOF_LIFETIME",
    );
  });

  it("rejects a handshake for a grant issued by a grantor that is not the server owner", async () => {
    const { gateway, grant } = makeGatewayForGrantee({
      granteeAddress: appWallet.address,
      grantId: GRANT_ID,
      scopes: ["instagram.profile"],
    });
    const strangerWallet = createTestWallet(22);
    (gateway.getGrant as ReturnType<typeof vi.fn>).mockResolvedValue({
      ...grant,
      grantorAddress: strangerWallet.address,
    });
    const root = new Hono();
    root.route(
      "/mcp",
      mcpStreamableHttpRoutes({
        accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        gatewayConfig,
      }),
    );

    const res = await root.request("/mcp/session", {
      method: "POST",
      headers: { Authorization: await sessionProof() },
    });
    expect(res.status).toBe(403);
    expect((await res.json()).error.errorCode).toBe("GRANT_OWNER_MISMATCH");
  });

  it("refuses a session call when the grant lookup fails or the grant is past its expiry", async () => {
    const { gateway, grant } = makeGatewayForGrantee({
      granteeAddress: appWallet.address,
      grantId: GRANT_ID,
      scopes: ["instagram.profile"],
    });
    const app = new Hono();
    app.route(
      "/mcp",
      mcpStreamableHttpRoutes({
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        gatewayConfig,
        accessLogWriter: createMockAccessLogWriter(),
        indexManager: createIndexManager(initializeDatabase(":memory:")),
        hierarchyOptions: { dataDir: "/tmp" },
      }),
    );
    const minted = (await (
      await app.request("/mcp/session", {
        method: "POST",
        headers: { Authorization: await sessionProof() },
      })
    ).json()) as { access_token: string };
    const call = () =>
      app.request("/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.access_token}`,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "list_granted_scopes", arguments: {} },
        }),
      });
    expect((await call()).status).toBe(200);

    const original = gateway.getGrant as ReturnType<typeof vi.fn>;
    const lookup = original.getMockImplementation();
    original.mockRejectedValue(new Error("gateway down"));
    const failed = await call();
    expect(failed.status).toBe(403);
    expect((await failed.json()).error.errorCode).toBe("GRANT_REVOKED");

    original.mockImplementation(lookup!);
    (grant as { expiresAt: string | null }).expiresAt = "1000";
    expect((await call()).status).toBe(403);
  });

  it("stops an open session on any tool call once the grant is revoked", async () => {
    const { gateway, grant } = makeGatewayForGrantee({
      granteeAddress: appWallet.address,
      grantId: GRANT_ID,
      scopes: ["instagram.profile"],
    });
    const app = new Hono();
    app.route(
      "/mcp",
      mcpStreamableHttpRoutes({
        accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        gatewayConfig,
        accessLogWriter: createMockAccessLogWriter(),
        indexManager: createIndexManager(initializeDatabase(":memory:")),
        hierarchyOptions: { dataDir: "/tmp" },
      }),
    );
    const minted = (await (
      await app.request("/mcp/session", {
        method: "POST",
        headers: { Authorization: await sessionProof() },
      })
    ).json()) as { access_token: string };
    const listTools = () =>
      app.request("/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${minted.access_token}`,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });

    const before = await listTools();
    expect(before.status).toBe(200);

    (grant as { revokedAt: string | null }).revokedAt =
      "2026-10-14T06:40:08.102Z";
    const after = await listTools();
    expect(after.status).toBe(403);
    expect((await after.json()).error.errorCode).toBe("GRANT_REVOKED");
  });

  it("fails closed on a session read when payment is enabled but the gateway is unconfigured", async () => {
    // paymentEnabled true, but NO gatewayConfig — must refuse, not serve free.
    const app = buildApp({ paymentEnabled: true });
    const minted = (await (
      await app.request("/mcp/session", {
        method: "POST",
        headers: { Authorization: await sessionProof() },
      })
    ).json()) as { access_token: string };

    const read = await app.request("/mcp", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${minted.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(read.status).toBe(500);
    expect((await read.json()).error.errorCode).toBe("SERVER_NOT_CONFIGURED");
  });
});

describe("MCP notShared owner listing deps (route level)", () => {
  let dataDir: string;
  let hierarchyOptions: HierarchyManagerOptions;
  let indexManager: IndexManager;

  beforeEach(async () => {
    dataDir = await mkdtemp(join(tmpdir(), "mcp-owner-listing-"));
    hierarchyOptions = { dataDir };
    indexManager = createIndexManager(initializeDatabase(":memory:"));
  });

  afterEach(async () => {
    indexManager.close();
    await rm(dataDir, { recursive: true, force: true });
  });

  /** A canonical view that serves `canonical` scopes; everything else is a file. */
  const canonicalView = (canonical: string[]) =>
    ({
      listingFor: (scope: string) =>
        canonical.includes(scope)
          ? { kind: "canonical", collectedAt: "2026-11-02T00:00:00Z" }
          : { kind: "file", deletion: "file" },
      listCanonicalScopes: () =>
        canonical.map((scope) => ({
          scope,
          collectedAt: "2026-11-02T00:00:00Z",
        })),
    }) as never;

  async function setup(opts: {
    legacyScopes: string[];
    listingDeps?: Record<string, unknown>;
  }) {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: SERVER_ORIGIN },
    );
    const record = (await store.getById(created.connectionId))!;
    const { gateway } = makeGatewayForGrantee({
      granteeAddress: record.granteeAddress,
      grantId: "grant-mcp-1",
      scopes: ["instagram.*"],
    });
    const accessLogWriter = createMockAccessLogWriter();
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "grant-mcp-1", scopes: ["instagram.*"] }],
      },
      { store },
    );
    for (const scope of opts.legacyScopes) {
      await ingestScope({
        scope,
        data: { username: "mcp_user" },
        indexManager,
        hierarchyOptions,
        gateway,
        accessLogWriter,
      });
    }
    const root = new Hono();
    root.route(
      "/mcp",
      mcpStreamableHttpRoutes({
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway,
        gatewayConfig,
        serverSigner: {
          signGrantRegistration: vi
            .fn()
            .mockResolvedValue("0xgrantsig" as `0x${string}`),
        },
        accessLogWriter,
        connectionStore: store,
        indexManager,
        hierarchyOptions,
        mcpExposeUnsharedScopes: true,
        accountStorageMode: fixedOwnedAccountStorageMode("unswitched"),
        ...opts.listingDeps,
        localApprovalPort: LOOPBACK_PORT,
        serverPort: MAIN_PORT,
      }),
    );
    const call = async (name: string, args: Record<string, unknown>) => {
      const res = await root.request(
        `/mcp/${encodeURIComponent(created.connectionToken)}`,
        {
          method: "POST",
          headers: {
            Accept: "application/json, text/event-stream",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: "1",
            method: "tools/call",
            params: { name, arguments: args },
          }),
        },
      );
      return JSON.parse((await res.json()).result.content[0].text);
    };
    return { call };
  }

  it("does not list a canonical-only scope: notShared lists only what read_scope can serve", async () => {
    // Canonical-only scopes join notShared together with moving MCP reads to
    // the canonical view (follow-up after the demo). Even a view handed to
    // the listing deps must not add them.
    const { call } = await setup({
      legacyScopes: ["instagram.profile"],
      listingDeps: {
        serverOwner: ownerWallet.address,
        legacyScopeView: canonicalView(["youtube.history"]),
      },
    });
    const body = await call("list_granted_scopes", {});
    expect(body.notShared ?? []).toEqual([]);
  });

  it("does not list a legacy scope with no block sidecars (indexing): read_scope would answer 503", async () => {
    const { call } = await setup({
      legacyScopes: ["instagram.profile", "youtube.history", "spotify.library"],
      listingDeps: { serverOwner: ownerWallet.address },
    });
    // A streamed upload commits the file without sidecars.
    await rm(join(dataDir, "blocks", "spotify"), {
      recursive: true,
      force: true,
    });
    const body = await call("list_granted_scopes", {});
    expect(body.notShared.map((s: { scope: string }) => s.scope)).toEqual([
      "youtube.history",
    ]);
  });

  it("lists a scope with a ready legacy file as ready", async () => {
    const { call } = await setup({
      legacyScopes: ["instagram.profile", "youtube.history"],
      listingDeps: { serverOwner: ownerWallet.address },
    });
    const body = await call("list_granted_scopes", {});
    expect(body.notShared).toEqual([
      expect.objectContaining({
        scope: "youtube.history",
        source: "youtube",
        dataStatus: "ready",
      }),
    ]);
  });

  it("does not list a tombstoned scope in notShared", async () => {
    const scopeDeletions = {
      resolve: async (scope: string) =>
        scope === "spotify.library"
          ? { deleted: true, deletedAt: "2099-01-01T00:00:00Z" }
          : { deleted: false },
    };
    const { call } = await setup({
      legacyScopes: ["instagram.profile", "spotify.library", "youtube.history"],
      listingDeps: {
        serverOwner: ownerWallet.address,
        scopeDeletions,
      },
    });
    const body = await call("list_granted_scopes", {});
    expect(body.notShared.map((s: { scope: string }) => s.scope)).toEqual([
      "youtube.history",
    ]);
  });

  it("refuses to read or list a deleted scope that the grant covers", async () => {
    const { call } = await setup({
      legacyScopes: ["instagram.profile", "instagram.likes"],
      listingDeps: {
        scopeDeletions: {
          resolve: async (scope: string) =>
            scope === "instagram.profile"
              ? { deleted: true, deletedAt: "2099-01-01T00:00:00Z" }
              : { deleted: false },
        },
      },
    });
    const refused = await call("read_scope", { scope: "instagram.profile" });
    expect(JSON.stringify(refused)).toContain("DATA_DELETED");
    expect(JSON.stringify(refused)).not.toContain("mcp_user");
    const manifest = await call("list_scope_blocks", {
      scope: "instagram.profile",
    });
    expect(JSON.stringify(manifest)).toContain("DATA_DELETED");
    const file = await call("get_scope_file", { scope: "instagram.profile" });
    expect(JSON.stringify(file)).toContain("DATA_DELETED");
    expect(JSON.stringify(file)).not.toContain("mcp_user");
    const found = await call("search_personal_context", { query: "mcp_user" });
    const hits = JSON.stringify(found.results ?? found.hits ?? found);
    expect(hits).toContain("instagram.likes");
    expect(hits).not.toContain('"scope":"instagram.profile"');

    const kept = await call("read_scope", { scope: "instagram.likes" });
    expect(JSON.stringify(kept)).toContain("mcp_user");
  });

  it("read_scope output for a legacy+canonical scope is unchanged by the listing deps", async () => {
    const read = async (listingDeps?: Record<string, unknown>) => {
      const { call } = await setup({
        legacyScopes: ["instagram.profile"],
        listingDeps,
      });
      return call("read_scope", { scope: "instagram.profile" });
    };
    const without = await read(undefined);
    const withView = await read({
      serverOwner: ownerWallet.address,
      scopeDeletions: { resolve: async () => ({ deleted: false }) },
    });
    // Reads still serve the legacy file, as before this change.
    expect(withView.blocks).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          path: "$.data",
          value: { username: "mcp_user" },
        }),
      ]),
    );
    // Ingest time differs per run; everything else must be identical.
    const normalize = (value: unknown) =>
      JSON.parse(
        JSON.stringify(value).replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/gu, "<ts>"),
      );
    expect(normalize(withView)).toEqual(normalize(without));
  });
});

describe("MCP scope-request opener route", () => {
  const ID = "0b9f3c1e-6d2a-4a52-9a53-1f7e2c3d4e5f";
  const buildApp = (hook?: (id: string) => string | undefined) => {
    const root = new Hono();
    root.route(
      "/mcp",
      mcpStreamableHttpRoutes({
        logger,
        serverOrigin: SERVER_ORIGIN,
        serverOwner: ownerWallet.address,
        gateway: makeGatewayForGrantee({
          granteeAddress: "0x0000000000000000000000000000000000000002",
        }).gateway,
        gatewayConfig,
        serverSigner: {
          signGrantRegistration: vi
            .fn()
            .mockResolvedValue("0xgrantsig" as `0x${string}`),
        },
        accessLogWriter: createMockAccessLogWriter(),
        connectionStore: createInMemoryMcpConnectionStore(),
        indexManager: createIndexManager(initializeDatabase(":memory:")),
        hierarchyOptions: { dataDir: "/tmp" },
        scopeRequestApprovalUrl: hook,
        localApprovalPort: LOOPBACK_PORT,
        serverPort: MAIN_PORT,
      }),
    );
    return root;
  };
  const open = (app: Hono, query: string, localPort: number = LOOPBACK_PORT) =>
    app.request(
      `/mcp/scope-request/open${query}`,
      {},
      { incoming: { socket: { localPort, localAddress: "127.0.0.1" } } },
    );
  const hook = (id: string) => `vana://mcp-scope-request?connection=${id}`;

  it("redirects a valid id to the host's URL without caching or referrer", async () => {
    const res = await open(buildApp(hook), `?connection=${ID}`);
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe(hook(ID));
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
  });

  it.each([
    "",
    "?connection=",
    "?connection=../x",
    "?connection=a%0d%0ab",
    `?connection=${ID}x`,
  ])("rejects %j with 400 and no redirect", async (query) => {
    const res = await open(buildApp(hook), query);
    expect(res.status).toBe(400);
    expect(res.headers.get("location")).toBeNull();
  });

  it("answers 404 when the host has no approval URL hook", async () => {
    const res = await open(buildApp(), `?connection=${ID}`);
    expect(res.status).toBe(404);
    expect(res.headers.get("location")).toBeNull();
  });

  it("answers 404 when the hook gives no URL", async () => {
    const res = await open(
      buildApp(() => undefined),
      `?connection=${ID}`,
    );
    expect(res.status).toBe(404);
  });

  it("is invisible on the public (tunnel) ingress", async () => {
    const res = await open(buildApp(hook), `?connection=${ID}`, MAIN_PORT);
    expect(res.status).toBe(404);
    expect(res.headers.get("location")).toBeNull();
  });
});
