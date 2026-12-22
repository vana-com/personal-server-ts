/**
 * Tests for the owner-only MCP connection management functions
 * (`createMcpConnection`, `approveMcpConnection`, `revokeMcpConnection`)
 * + the in-memory `McpConnectionStore`.
 */

import { describe, it, expect, vi } from "vitest";
import {
  createInMemoryMcpConnectionStore,
  createInMemoryMcpOAuthAuthorizationStore,
} from "./store.js";
import {
  approveMcpConnection,
  editMcpConnectionAccess,
  approveMcpOAuthAuthorization,
  approveMcpOAuthAuthorizationWithScopes,
  approveMcpScopeAccessRequest,
  buildMcpProtectedResourceMetadataUrl,
  buildStableMcpUrl,
  buildMcpUrl,
  createMcpConnection,
  createMcpOAuthAuthorization,
  denyMcpScopeAccessRequest,
  hashConnectionToken,
  listMcpConnectionViews,
  MCP_SCOPE_REQUEST_READ_TOKEN_TTL_MS,
  McpConnectionNotFoundError,
  McpConnectionStateError,
  McpScopeRequestError,
  redeemMcpOAuthAuthorizationCode,
  refreshMcpOAuthToken,
  narrowGrants,
  readMcpScopeRequestWithToken,
  requestMcpScopeAccess,
  revokeMcpConnection,
  toMcpScopeAccessRequestView,
  toMcpConnectionView,
  withoutUnapprovedScopes,
  DEFAULT_MCP_GRANT_TTL_SECONDS,
  mcpGrantDefaultExpiry,
  liveMcpGrants,
} from "./connection-api.js";
import { MCP_REFRESH_TTL_MS, MCP_TOKEN_TTL_MS } from "./token-expiry.js";
import { ensureMcpGranteeRegistered } from "./builder-registration.js";
import type {
  McpConnectionStore,
  McpOAuthAuthorizationStore,
} from "./types.js";

const PUBLIC_ORIGIN = "https://example-session.relay.test";
const REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback";
const GATEWAY_CONFIG = {
  chainId: 14800,
  contracts: {
    dataRegistry: "0x0000000000000000000000000000000000000001",
    dataPortabilityPermissions: "0x0000000000000000000000000000000000000002",
    dataPortabilityServer: "0x0000000000000000000000000000000000000003",
    dataPortabilityGrantees: "0x0000000000000000000000000000000000000004",
  },
} as const;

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

describe("mcp/connection-api", () => {
  it("creates a pending connection with grantee + raw token + mcpUrl", async () => {
    const store = createInMemoryMcpConnectionStore();
    const result = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: PUBLIC_ORIGIN },
    );

    expect(result.connectionId).toMatch(/.+/);
    expect(result.granteeAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(result.connectionToken).toMatch(/^[A-Za-z0-9_-]{20,}$/);
    expect(result.mcpUrl).toBe(
      `${PUBLIC_ORIGIN}/mcp/${encodeURIComponent(result.connectionToken)}`,
    );

    const stored = await store.getById(result.connectionId);
    expect(stored).not.toBeNull();
    expect(stored?.status).toBe("pending");
    expect(stored?.grants).toEqual([]);
    // The store keeps the hash, not the raw token.
    expect(stored?.tokenHash).toBe(
      await hashConnectionToken(result.connectionToken),
    );
    // Raw token must never be persisted on the record.
    expect(JSON.stringify(stored)).not.toContain(result.connectionToken);
  });

  it("rejects token lookup until approve runs", async () => {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: PUBLIC_ORIGIN },
    );
    const hash = await hashConnectionToken(created.connectionToken);
    expect(await store.getByTokenHash(hash)).toBeNull();

    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["instagram.*"] }],
      },
      { store },
    );

    const looked = await store.getByTokenHash(hash);
    expect(looked).not.toBeNull();
    expect(looked?.status).toBe("approved");
    expect(looked?.grants).toEqual([
      { grantId: "g1", scopes: ["instagram.*"] },
    ]);
  });

  it("requires at least one grant on approve", async () => {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: PUBLIC_ORIGIN },
    );
    await expect(
      approveMcpConnection(
        { connectionId: created.connectionId, grants: [] },
        { store },
      ),
    ).rejects.toThrow(/at least one grant/i);
  });

  it("approve on a revoked connection throws state error", async () => {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: PUBLIC_ORIGIN },
    );
    await revokeMcpConnection(created.connectionId, { store });
    await expect(
      approveMcpConnection(
        {
          connectionId: created.connectionId,
          grants: [{ grantId: "g1", scopes: ["instagram.*"] }],
        },
        { store },
      ),
    ).rejects.toBeInstanceOf(McpConnectionStateError);
  });

  it("approve on unknown id throws not-found", async () => {
    const store = createInMemoryMcpConnectionStore();
    await expect(
      approveMcpConnection(
        {
          connectionId: "does-not-exist",
          grants: [{ grantId: "g1", scopes: ["instagram.*"] }],
        },
        { store },
      ),
    ).rejects.toBeInstanceOf(McpConnectionNotFoundError);
  });

  it("revoke makes the token lookup return null even with a valid hash", async () => {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      {},
      { store, publicOrigin: PUBLIC_ORIGIN },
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

    const revoked = await revokeMcpConnection(created.connectionId, { store });
    expect(revoked.status).toBe("revoked");
    expect(revoked.revokedAt).toBeDefined();

    expect(await store.getByTokenHash(hash)).toBeNull();
  });

  it("listMcpConnectionViews omits private fields", async () => {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: PUBLIC_ORIGIN },
    );
    const views = await listMcpConnectionViews(store);
    expect(views).toHaveLength(1);
    const [view] = views;
    expect(view.id).toBe(created.connectionId);
    expect(view.displayName).toBe("Claude");
    expect(view.granteeAddress).toBe(created.granteeAddress);
    expect("encryptedGranteePrivateKey" in view).toBe(false);
    expect("tokenHash" in view).toBe(false);
  });

  it("persists an owner-reviewable scope request and clears fulfilled scopes on widening", async () => {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: PUBLIC_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["instagram.profile"] }],
      },
      { store },
    );

    await requestMcpScopeAccess(
      {
        connectionId: created.connectionId,
        scopes: ["chatgpt.history", "spotify.profile"],
        reason: "Answer from prior chats and music.",
      },
      { store, now: () => new Date("2026-09-17T20:30:00.000Z") },
    );
    expect(
      (await listMcpConnectionViews(store))[0]?.scopeAccessRequest,
    ).toEqual({
      scopes: ["chatgpt.history", "spotify.profile"],
      reason: "Answer from prior chats and music.",
      requestedAt: "2026-09-17T20:30:00.000Z",
    });

    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [
          { grantId: "g1", scopes: ["instagram.profile"] },
          { grantId: "g2", scopes: ["chatgpt.*"] },
        ],
      },
      { store },
    );
    expect(
      (await listMcpConnectionViews(store))[0]?.scopeAccessRequest,
    ).toEqual({
      scopes: ["spotify.profile"],
      reason: "Answer from prior chats and music.",
      requestedAt: "2026-09-17T20:30:00.000Z",
    });

    await requestMcpScopeAccess(
      {
        connectionId: created.connectionId,
        scopes: ["chatgpt.history", "github.profile"],
      },
      { store, now: () => new Date("2026-09-17T20:31:00.000Z") },
    );
    expect(
      (await listMcpConnectionViews(store))[0]?.scopeAccessRequest,
    ).toEqual({
      scopes: ["github.profile", "spotify.profile"],
      reason: "Answer from prior chats and music.",
      requestedAt: "2026-09-17T20:31:00.000Z",
    });

    await revokeMcpConnection(created.connectionId, { store });
    await expect(
      requestMcpScopeAccess(
        { connectionId: created.connectionId, scopes: ["github.repositories"] },
        { store },
      ),
    ).rejects.toBeInstanceOf(McpConnectionStateError);
  });

  it("keeps the existing request unchanged when the aggregate scope limit would be exceeded", async () => {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: PUBLIC_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["instagram.profile"] }],
      },
      { store },
    );
    const firstScopes = Array.from(
      { length: 20 },
      (_, index) => `source.scope-${String(index).padStart(2, "0")}`,
    );
    await expect(
      requestMcpScopeAccess(
        { connectionId: created.connectionId, scopes: firstScopes },
        { store },
      ),
    ).resolves.toMatchObject({
      requestRecorded: true,
      connection: { scopeAccessRequest: { scopes: firstScopes } },
    });

    await expect(
      requestMcpScopeAccess(
        {
          connectionId: created.connectionId,
          scopes: ["source.scope-overflow"],
        },
        { store },
      ),
    ).resolves.toMatchObject({ requestRecorded: false });
    expect(
      (await store.getById(created.connectionId))?.scopeAccessRequest,
    ).toMatchObject({ scopes: firstScopes });
  });

  it("buildMcpUrl trims trailing slash on origin", () => {
    expect(buildMcpUrl("https://x.relay.test/", "abc")).toBe(
      "https://x.relay.test/mcp/abc",
    );
  });

  it("builds one resource metadata URL for either trailing-slash form", () => {
    const origin = "https://example.invalid";
    const expected = origin + "/.well-known/oauth-protected-resource/mcp";
    expect(buildMcpProtectedResourceMetadataUrl(origin)).toBe(expected);
    expect(buildMcpProtectedResourceMetadataUrl(origin + "/")).toBe(expected);
  });

  it("omits an absent scope request reason but retains a supplied one", () => {
    const request = {
      scopes: ["sample.records"],
      requestedAt: "2026-01-02T00:00:00Z",
    };
    expect(toMcpScopeAccessRequestView(request)).toStrictEqual(request);
    expect(
      toMcpScopeAccessRequestView({ ...request, reason: "Example task" }),
    ).toStrictEqual({
      ...request,
      reason: "Example task",
    });
  });

  it("buildStableMcpUrl trims trailing slash on origin", () => {
    expect(buildStableMcpUrl("https://x.relay.test/")).toBe(
      "https://x.relay.test/mcp",
    );
  });

  it("creates, approves, and redeems an OAuth authorization for stable /mcp", async () => {
    const connectionStore = createInMemoryMcpConnectionStore();
    const authorizationStore = createInMemoryMcpOAuthAuthorizationStore();
    const codeVerifier = "correct-horse-battery-staple";
    const created = await createMcpOAuthAuthorization(
      {
        clientId: "claude-client",
        redirectUri: REDIRECT_URI,
        codeChallenge: await pkceChallenge(codeVerifier),
        codeChallengeMethod: "S256",
        scope: "vana:read",
        state: "state-123",
      },
      {
        connectionStore,
        authorizationStore,
        publicOrigin: PUBLIC_ORIGIN,
      },
    );

    const pending = await authorizationStore.getById(created.authorizationId);
    expect(pending?.status).toBe("pending");
    expect(JSON.stringify(pending)).not.toContain("connectionToken");
    expect(await connectionStore.getById(created.connectionId)).toMatchObject({
      status: "pending",
      granteeAddress: created.granteeAddress,
    });

    const approved = await approveMcpOAuthAuthorization(
      {
        authorizationId: created.authorizationId,
        grants: [{ grantId: "grant-1", scopes: ["chatgpt.history"] }],
      },
      { connectionStore, authorizationStore },
    );
    const redirect = new URL(approved.redirectTo);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(REDIRECT_URI);
    expect(redirect.searchParams.get("state")).toBe("state-123");
    expect(redirect.searchParams.get("code")).toBe(approved.authorizationCode);

    const token = await redeemMcpOAuthAuthorizationCode(
      {
        authorizationCode: approved.authorizationCode,
        codeVerifier,
        clientId: "claude-client",
        redirectUri: REDIRECT_URI,
      },
      { authorizationStore, connectionStore },
    );
    expect(token.scope).toBe("vana:read");
    expect(token.accessToken).toMatch(/^[A-Za-z0-9_-]{20,}$/);
    expect(
      JSON.stringify(await authorizationStore.getById(created.authorizationId)),
    ).not.toContain(token.accessToken);

    const tokenHash = await hashConnectionToken(token.accessToken);
    const connection = await connectionStore.getByTokenHash(tokenHash);
    expect(connection?.status).toBe("approved");
    expect(connection?.grants).toEqual([
      { grantId: "grant-1", scopes: ["chatgpt.history"] },
    ]);

    await expect(
      redeemMcpOAuthAuthorizationCode(
        {
          authorizationCode: approved.authorizationCode,
          codeVerifier,
          clientId: "claude-client",
          redirectUri: REDIRECT_URI,
        },
        { authorizationStore, connectionStore },
      ),
    ).rejects.toThrow(/already been used/i);
  });

  it("expires the redeemed bearer after the TTL and fails closed without one", async () => {
    const connectionStore = createInMemoryMcpConnectionStore();
    const authorizationStore = createInMemoryMcpOAuthAuthorizationStore();
    const codeVerifier = "correct-horse-battery-staple";

    // Redeem far enough in the past that the minted expiry has already passed.
    const stale = await redeemAt(
      new Date(Date.now() - MCP_TOKEN_TTL_MS - 60_000),
    );
    expect(stale.token.expiresIn).toBe(MCP_TOKEN_TTL_MS / 1000);
    expect(
      await connectionStore.getByTokenHash(
        await hashConnectionToken(stale.token.accessToken),
      ),
    ).toBeNull();

    // A fresh redeem stamps issue + TTL and resolves.
    const issuedAt = new Date();
    const fresh = await redeemAt(issuedAt);
    const hash = await hashConnectionToken(fresh.token.accessToken);
    expect(await connectionStore.getByTokenHash(hash)).toMatchObject({
      tokenExpiresAt: new Date(
        issuedAt.getTime() + MCP_TOKEN_TTL_MS,
      ).toISOString(),
    });

    // A record from before the field existed is expired on read, not forever.
    await connectionStore.update(fresh.connectionId, {
      tokenExpiresAt: undefined,
    });
    expect(await connectionStore.getByTokenHash(hash)).toBeNull();

    async function redeemAt(now: Date) {
      const created = await createMcpOAuthAuthorization(
        {
          clientId: "claude-client",
          redirectUri: REDIRECT_URI,
          codeChallenge: await pkceChallenge(codeVerifier),
          codeChallengeMethod: "S256",
        },
        { connectionStore, authorizationStore, publicOrigin: PUBLIC_ORIGIN },
      );
      const approved = await approveMcpOAuthAuthorization(
        {
          authorizationId: created.authorizationId,
          grants: [{ grantId: "grant-1", scopes: ["chatgpt.history"] }],
        },
        { connectionStore, authorizationStore },
      );
      const token = await redeemMcpOAuthAuthorizationCode(
        {
          authorizationCode: approved.authorizationCode,
          codeVerifier,
          clientId: "claude-client",
          redirectUri: REDIRECT_URI,
        },
        { authorizationStore, connectionStore, now: () => now },
      );
      return { token, connectionId: created.connectionId };
    }
  });

  it("self-registers the generated MCP grantee when it is missing", async () => {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      { displayName: "MCP client" },
      { store, publicOrigin: PUBLIC_ORIGIN },
    );
    const connection = await store.getById(created.connectionId);
    expect(connection).not.toBeNull();

    const getBuilder = vi.fn().mockResolvedValue(null);
    const fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ success: true, builderId: "0xbuilder" }), {
        status: 201,
      }),
    );

    await ensureMcpGranteeRegistered({
      connection: connection!,
      gateway: { getBuilder },
      gatewayConfig: GATEWAY_CONFIG,
      gatewayUrl: "https://gateway.test/",
      appUrl: "https://mcp-client.test",
      fetch,
    });

    expect(getBuilder).toHaveBeenCalledWith(connection!.granteeAddress);
    expect(fetch).toHaveBeenCalledOnce();
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("https://gateway.test/v1/builders");
    expect((init as RequestInit).method).toBe("POST");
    expect(
      ((init as RequestInit).headers as Record<string, string>).authorization,
    ).toMatch(/^Web3Signed 0x[0-9a-fA-F]{130}$/);
    expect(JSON.parse((init as RequestInit).body as string)).toEqual({
      ownerAddress: connection!.granteeAddress,
      granteeAddress: connection!.granteeAddress,
      publicKey: connection!.granteePublicKey,
      appUrl: "https://mcp-client.test",
    });
  });
});

describe("mcp/connection-api refresh grant", () => {
  const CLIENT_ID = "claude-client";
  const CODE_VERIFIER = "correct-horse-battery-staple";

  it("redeem issues an access/refresh pair with a 1 h access TTL", async () => {
    const { token } = await connect();

    expect(token.expiresIn).toBe(3600);
    expect(MCP_TOKEN_TTL_MS).toBe(3600 * 1000);
    expect(token.refreshToken).toMatch(/^[A-Za-z0-9_-]{20,}$/);
    expect(token.refreshToken).not.toBe(token.accessToken);
  });

  it("rotates the pair and retires the presented refresh token", async () => {
    const { connectionStore, token } = await connect();

    const rotated = await refreshMcpOAuthToken(
      { refreshToken: token.refreshToken, clientId: CLIENT_ID },
      { connectionStore },
    );
    expect(rotated.accessToken).not.toBe(token.accessToken);
    expect(rotated.refreshToken).not.toBe(token.refreshToken);

    // The new bearer resolves, and the new refresh token rotates again.
    expect(
      await connectionStore.getByTokenHash(
        await hashConnectionToken(rotated.accessToken),
      ),
    ).toMatchObject({ status: "approved" });
    await expect(
      refreshMcpOAuthToken(
        { refreshToken: rotated.refreshToken, clientId: CLIENT_ID },
        { connectionStore },
      ),
    ).resolves.toMatchObject({ expiresIn: 3600 });
  });

  it("revokes the whole family when a rotated-out refresh token is replayed", async () => {
    const { connectionStore, token } = await connect();

    const rotated = await refreshMcpOAuthToken(
      { refreshToken: token.refreshToken, clientId: CLIENT_ID },
      { connectionStore },
    );
    await expect(
      refreshMcpOAuthToken(
        { refreshToken: token.refreshToken, clientId: CLIENT_ID },
        { connectionStore },
      ),
    ).rejects.toThrow(/already rotated/i);

    // Reuse detection kills the live refresh token too...
    await expect(
      refreshMcpOAuthToken(
        { refreshToken: rotated.refreshToken, clientId: CLIENT_ID },
        { connectionStore },
      ),
    ).rejects.toThrow(/unknown/i);

    // ...but leaves the access token to its own expiry.
    expect(
      await connectionStore.getByTokenHash(
        await hashConnectionToken(rotated.accessToken),
      ),
    ).toMatchObject({ status: "approved" });
  });

  it("rejects a refresh token that is mismatched, expired, or revoked", async () => {
    const { connectionStore, connectionId, token } = await connect();

    await expect(
      refreshMcpOAuthToken(
        { refreshToken: token.refreshToken, clientId: "someone-else" },
        { connectionStore },
      ),
    ).rejects.toThrow(/client_id does not match/i);

    const afterTtl = new Date(Date.now() + MCP_REFRESH_TTL_MS + 60_000);
    await expect(
      refreshMcpOAuthToken(
        { refreshToken: token.refreshToken, clientId: CLIENT_ID },
        { connectionStore, now: () => afterTtl },
      ),
    ).rejects.toThrow(/expired/i);

    await revokeMcpConnection(connectionId, { store: connectionStore });
    await expect(
      refreshMcpOAuthToken(
        { refreshToken: token.refreshToken, clientId: CLIENT_ID },
        { connectionStore },
      ),
    ).rejects.toThrow(/unknown/i);
  });

  /** Full authorize → approve → redeem, returning the first token pair. */
  async function connect() {
    const connectionStore = createInMemoryMcpConnectionStore();
    const authorizationStore = createInMemoryMcpOAuthAuthorizationStore();
    const created = await createMcpOAuthAuthorization(
      {
        clientId: CLIENT_ID,
        redirectUri: REDIRECT_URI,
        codeChallenge: await pkceChallenge(CODE_VERIFIER),
        codeChallengeMethod: "S256",
      },
      { connectionStore, authorizationStore, publicOrigin: PUBLIC_ORIGIN },
    );
    const approved = await approveMcpOAuthAuthorization(
      {
        authorizationId: created.authorizationId,
        grants: [{ grantId: "grant-1", scopes: ["chatgpt.history"] }],
      },
      { connectionStore, authorizationStore },
    );
    const token = await redeemMcpOAuthAuthorizationCode(
      {
        authorizationCode: approved.authorizationCode,
        codeVerifier: CODE_VERIFIER,
        clientId: CLIENT_ID,
        redirectUri: REDIRECT_URI,
      },
      { authorizationStore, connectionStore },
    );
    return { connectionStore, connectionId: created.connectionId, token };
  }
});

describe("mcp/connection-api scope request answers", () => {
  const OWNER = "0x00000000000000000000000000000000000000aa" as const;
  const REQUESTED_AT = "2026-10-07T10:00:00.000Z";
  const DECIDED_AT = "2026-10-07T10:05:00.000Z";

  function liveGrant(overrides: Record<string, unknown> = {}) {
    return {
      id: "0xgrant1",
      granteeId: "0xbuilder",
      scopes: ["instagram.profile"],
      grantVersion: "3",
      expiresAt: null,
      revokedAt: null,
      ...overrides,
    };
  }

  function gatewayMock(live: Record<string, unknown> | null = liveGrant()) {
    return {
      getBuilder: vi.fn(async () => ({ id: "0xbuilder" })),
      getGrant: vi.fn(async () => live),
      createGrant: vi.fn(async () => ({ grantId: "0xgrant2" })),
    };
  }

  const serverSigner = {
    signGrantRegistration: vi.fn(async () => "0xsig" as `0x${string}`),
  };

  async function connectionWithRequest(
    grants = [{ grantId: "0xgrant1", scopes: ["instagram.profile"] }],
    requested = ["chatgpt.conversations", "spotify.profile"],
  ) {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: PUBLIC_ORIGIN },
    );
    // Seeded straight into the store: some tests need a grant approval refuses.
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "seed", scopes: ["instagram.profile"] }],
      },
      { store },
    );
    await store.update(created.connectionId, { grants });
    await requestMcpScopeAccess(
      {
        connectionId: created.connectionId,
        scopes: requested,
        reason: "Answer from chats and music.",
      },
      { store, now: () => new Date(REQUESTED_AT) },
    );
    return { store, id: created.connectionId, grantee: created.granteeAddress };
  }

  function approveOptions(
    store: ReturnType<typeof createInMemoryMcpConnectionStore>,
    gateway: ReturnType<typeof gatewayMock>,
  ) {
    return {
      store,
      gateway: gateway as never,
      serverOwner: OWNER,
      serverSigner,
      now: () => new Date(DECIDED_AT),
    };
  }

  it("re-signs the stored scopes the gateway still holds plus the approved ones, never a gateway-only scope", async () => {
    const { store, id, grantee } = await connectionWithRequest();
    // The gateway grant holds a scope this record never saw (a write whose
    // local commit was lost, possibly denied since). It must not be re-signed:
    // reads already never serve it, and approval must not bring it back.
    const gateway = gatewayMock(
      liveGrant({ scopes: ["instagram.profile", "github.profile"] }),
    );

    const result = await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      approveOptions(store, gateway),
    );

    expect(gateway.getGrant).toHaveBeenCalledWith("0xgrant1");
    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        grantorAddress: OWNER,
        granteeId: "0xbuilder",
        scopes: ["instagram.profile", "spotify.profile"],
        grantVersion: "4",
        expiresAt: "0",
      }),
    );
    expect(gateway.getBuilder).toHaveBeenCalledWith(grantee);
    expect(result.grantedScopes).toEqual([
      "instagram.profile",
      "spotify.profile",
    ]);
    expect(result.approvedScopes).toEqual(["spotify.profile"]);
    expect(result.deniedScopes).toEqual(["chatgpt.conversations"]);

    const [view] = await listMcpConnectionViews(store);
    expect(view?.grants).toEqual([
      {
        grantId: "0xgrant2",
        scopes: ["instagram.profile", "spotify.profile"],
      },
    ]);
    expect(view?.grantedScopes).toEqual(result.grantedScopes);
    expect(view?.scopeAccessRequest).toBeUndefined();
    expect(view?.scopeAccessDecision).toEqual({
      decision: "approved",
      approvedScopes: ["spotify.profile"],
      deniedScopes: ["chatgpt.conversations"],
      requestedAt: REQUESTED_AT,
      decidedAt: DECIDED_AT,
    });
  });

  it("keeps every grant's scopes when the connection holds several", async () => {
    const { store, id } = await connectionWithRequest([
      { grantId: "0xgrant1", scopes: ["instagram.profile"] },
      { grantId: "0xgrant1b", scopes: ["chatgpt.*"] },
    ]);
    const gateway = gatewayMock();
    gateway.getGrant.mockImplementation(async (grantId: string) =>
      grantId === "0xgrant1b"
        ? liveGrant({ id: grantId, scopes: ["chatgpt.*"], grantVersion: "7" })
        : liveGrant(),
    );

    const result = await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      approveOptions(store, gateway),
    );

    expect(result.grantedScopes).toEqual([
      "chatgpt.*",
      "instagram.profile",
      "spotify.profile",
    ]);
    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({ grantVersion: "8" }),
    );
  });

  it("does not resurrect scopes of a grant the owner already revoked", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock(
      liveGrant({ revokedAt: "2026-10-01T00:00:00.000Z", grantVersion: "5" }),
    );

    const result = await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      approveOptions(store, gateway),
    );

    expect(result.grantedScopes).toEqual(["spotify.profile"]);
    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        scopes: ["spotify.profile"],
        grantVersion: "6",
      }),
    );
  });

  it("keeps the live grant's expiry instead of making it perpetual", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock(liveGrant({ expiresAt: "1900000000" }));

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      approveOptions(store, gateway),
    );

    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAt: "1900000000" }),
    );
  });

  it("keeps a perpetual live grant perpetual instead of adding a configured expiry", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock(liveGrant({ expiresAt: "0" }));

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      { ...approveOptions(store, gateway), grantTtlSeconds: 365 * 24 * 3600 },
    );

    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAt: "0" }),
    );
  });

  it("keeps perpetual when any live grant is perpetual, never shortening it", async () => {
    const { store, id } = await connectionWithRequest([
      { grantId: "0xgrant1", scopes: ["instagram.profile"] },
      { grantId: "0xgrant1b", scopes: ["chatgpt.*"] },
    ]);
    const gateway = gatewayMock();
    gateway.getGrant.mockImplementation(async (grantId: string) =>
      grantId === "0xgrant1b"
        ? liveGrant({ id: grantId, scopes: ["chatgpt.*"], expiresAt: null })
        : liveGrant({ expiresAt: "1900000000" }),
    );

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      approveOptions(store, gateway),
    );

    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAt: "0" }),
    );
  });

  it("does not carry an expired grant's scopes into the new grant when a perpetual one is live", async () => {
    const { store, id } = await connectionWithRequest([
      { grantId: "0xgrant1", scopes: ["instagram.profile"] },
      { grantId: "0xgrant-old", scopes: ["youtube.history"] },
    ]);
    const gateway = gatewayMock();
    gateway.getGrant.mockImplementation(async (grantId: string) =>
      grantId === "0xgrant-old"
        ? liveGrant({
            id: grantId,
            scopes: ["youtube.history"],
            expiresAt: "1000",
            expired: true,
          })
        : liveGrant({ expiresAt: null }),
    );

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      approveOptions(store, gateway),
    );

    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        scopes: ["instagram.profile", "spotify.profile"],
        expiresAt: "0",
      }),
    );
  });

  it("judges an inherited grant's expiry by the clock after its lookup returns", async () => {
    const { store, id } = await connectionWithRequest([
      { grantId: "0xgrant1", scopes: ["instagram.profile"] },
      { grantId: "0xgrant-a", scopes: ["youtube.history"] },
    ]);
    let clockMs = Date.parse(DECIDED_AT);
    const expiresAt = String(Math.floor(clockMs / 1000) + 1);
    const gateway = gatewayMock();
    gateway.getGrant.mockImplementation(async (grantId: string) => {
      if (grantId !== "0xgrant-a") return liveGrant();
      clockMs += 2000; // the lookup takes two seconds
      return liveGrant({ id: grantId, scopes: ["youtube.history"], expiresAt });
    });

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      { ...approveOptions(store, gateway), now: () => new Date(clockMs) },
    );

    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        scopes: ["instagram.profile", "spotify.profile"],
      }),
    );
  });

  it("drops a grant that expired while a later grant's lookup ran, so its scopes are not signed", async () => {
    const { store, id } = await connectionWithRequest([
      { grantId: "0xgrant-a", scopes: ["youtube.history"] },
      { grantId: "0xgrant-b", scopes: ["instagram.profile"] },
    ]);
    let clockMs = Date.parse(DECIDED_AT);
    const expiresAt = String(Math.floor(clockMs / 1000) + 1);
    const gateway = gatewayMock();
    gateway.getGrant.mockImplementation(async (grantId: string) => {
      if (grantId === "0xgrant-a") {
        // A answers at once, still live.
        return liveGrant({
          id: grantId,
          scopes: ["youtube.history"],
          expiresAt,
        });
      }
      clockMs += 2000; // B's lookup runs past A's expiry
      return liveGrant({ id: grantId, expiresAt: null });
    });

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      { ...approveOptions(store, gateway), now: () => new Date(clockMs) },
    );

    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        scopes: ["instagram.profile", "spotify.profile"],
        expiresAt: "0",
      }),
    );
  });

  it("signs a perpetual grant by default when there is no live grant to inherit from", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock(null);

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      approveOptions(store, gateway),
    );

    expect(DEFAULT_MCP_GRANT_TTL_SECONDS).toBe(0);
    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAt: "0" }),
    );
  });

  it("signs a configured 365-day expiry when there is no live grant to inherit from", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock(null);

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      { ...approveOptions(store, gateway), grantTtlSeconds: 365 * 24 * 3600 },
    );

    const expected =
      Math.floor(Date.parse(DECIDED_AT) / 1000) + 365 * 24 * 3600;
    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAt: String(expected) }),
    );
  });

  it("signs the configured expiry when the only live grant was revoked", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock(
      liveGrant({
        revokedAt: "2026-10-01T00:00:00.000Z",
        expiresAt: "0",
        grantVersion: "5",
      }),
    );

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      { ...approveOptions(store, gateway), grantTtlSeconds: 3600 },
    );

    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        expiresAt: String(Math.floor(Date.parse(DECIDED_AT) / 1000) + 3600),
      }),
    );
  });

  it("honors grantTtlSeconds 0 as perpetual for a connection with no live grant", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock(null);

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      { ...approveOptions(store, gateway), grantTtlSeconds: 0 },
    );

    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAt: "0" }),
    );
  });

  it("never applies the default TTL over a live grant's expiry", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock(liveGrant({ expiresAt: "1900000000" }));

    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      { ...approveOptions(store, gateway), grantTtlSeconds: 10 },
    );

    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAt: "1900000000" }),
    );
  });

  it("rejects scopes outside the pending request or malformed, without signing", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock();

    for (const [scopes, code] of [
      [["github.profile"], "SCOPE_NOT_REQUESTED"],
      [["not a scope"], "INVALID_SCOPE"],
      [[], "SCOPES_REQUIRED"],
      [undefined, "SCOPES_REQUIRED"],
    ] as const) {
      await expect(
        approveMcpScopeAccessRequest(
          { connectionId: id, scopes },
          approveOptions(store, gateway),
        ),
      ).rejects.toMatchObject({ code, status: 400 });
    }
    expect(gateway.createGrant).not.toHaveBeenCalled();
    expect((await store.getById(id))?.scopeAccessRequest?.scopes).toEqual([
      "chatgpt.conversations",
      "spotify.profile",
    ]);
  });

  it("refuses a bare wildcard, an empty scope or a source wildcard at scope-request approval", async () => {
    const { store, id } = await connectionWithRequest(
      [{ grantId: "0xgrant1", scopes: ["chatgpt.conversations"] }],
      ["*", "youtube.*"],
    );
    const gateway = gatewayMock();
    for (const scopes of [["*"], [""], ["youtube.*"]]) {
      await expect(
        approveMcpScopeAccessRequest(
          { connectionId: id, scopes },
          approveOptions(store, gateway),
        ),
      ).rejects.toMatchObject({ status: 400 });
    }
    expect(gateway.createGrant).not.toHaveBeenCalled();
  });

  it("records an exact write: request when only a write wildcard is held", async () => {
    // remember ignores write wildcards, so the exact grant must stay requestable.
    const { store, id } = await connectionWithRequest(
      [{ grantId: "0xgrant1", scopes: ["write:memory.*"] }],
      ["write:memory.claude"],
    );

    expect((await store.getById(id))?.scopeAccessRequest?.scopes).toEqual([
      "write:memory.claude",
    ]);
  });

  it("never approves a write: scope while the live grant holds a bare wildcard, and never a write wildcard", async () => {
    // A read grant of "*" must not count as covering a write request.
    const { store, id } = await connectionWithRequest(
      [{ grantId: "0xgrant1", scopes: ["*"] }],
      ["write:memory.claude", "write:memory.*"],
    );
    expect((await store.getById(id))?.scopeAccessRequest?.scopes).toEqual([
      "write:memory.*",
      "write:memory.claude",
    ]);
    const gateway = gatewayMock(liveGrant({ scopes: ["*"] }));

    await expect(
      approveMcpScopeAccessRequest(
        { connectionId: id, scopes: ["write:memory.*"] },
        approveOptions(store, gateway),
      ),
    ).rejects.toMatchObject({ code: "INVALID_SCOPE", status: 400 });
    // MCP clients only write agent memory.
    await expect(
      approveMcpScopeAccessRequest(
        { connectionId: id, scopes: ["write:notes.daily"] },
        approveOptions(store, gateway),
      ),
    ).rejects.toMatchObject({ status: 400 });
    expect(gateway.createGrant).not.toHaveBeenCalled();

    // The merged array keeps the gateway's "*", which is never storable.
    await expect(
      approveMcpScopeAccessRequest(
        { connectionId: id, scopes: ["write:memory.claude"] },
        approveOptions(store, gateway),
      ),
    ).rejects.toMatchObject({ code: "INVALID_SCOPE", status: 400 });
    expect(gateway.createGrant).not.toHaveBeenCalled();
  });

  it("never re-signs a gateway wildcard the record does not hold, and keeps the scope reads serve under it", async () => {
    const { store, id } = await connectionWithRequest(
      [{ grantId: "0xgrant1", scopes: ["chatgpt.conversations"] }],
      ["write:memory.app"],
    );
    // The live gateway grant holds "*", whatever the record says.
    const gateway = gatewayMock(liveGrant({ scopes: ["*"] }));
    const result = await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["write:memory.app"] },
      approveOptions(store, gateway),
    );
    expect(gateway.createGrant).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        scopes: ["chatgpt.conversations", "write:memory.app"],
      }),
    );
    expect(result.grantedScopes).not.toContain("*");
    expect(
      (await store.getById(id))!.grants.flatMap((grant) => grant.scopes),
    ).not.toContain("*");
  });

  it("leaves the request pending when the gateway refuses the grant", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock();
    gateway.createGrant.mockRejectedValue(new Error("gateway down"));

    await expect(
      approveMcpScopeAccessRequest(
        { connectionId: id, scopes: ["spotify.profile"] },
        approveOptions(store, gateway),
      ),
    ).rejects.toMatchObject({ code: "GRANT_CREATION_FAILED", status: 502 });
    const stored = await store.getById(id);
    expect(stored?.scopeAccessRequest).toBeDefined();
    expect(stored?.grants).toEqual([
      { grantId: "0xgrant1", scopes: ["instagram.profile"] },
    ]);
  });

  it("refuses to store a grant signed over grants that changed meanwhile", async () => {
    const { store, id } = await connectionWithRequest();
    const gateway = gatewayMock();
    gateway.createGrant.mockImplementation(async () => {
      // Another approval widened the connection during the gateway call.
      await store.update(id, {
        grants: [{ grantId: "0xgrant1", scopes: ["github.profile"] }],
      });
      return { grantId: "0xgrant2" };
    });

    await expect(
      approveMcpScopeAccessRequest(
        { connectionId: id, scopes: ["spotify.profile"] },
        approveOptions(store, gateway),
      ),
    ).rejects.toMatchObject({ code: "CONCURRENT_UPDATE", status: 409 });
    expect((await store.getById(id))?.grants).toEqual([
      { grantId: "0xgrant1", scopes: ["github.profile"] },
    ]);
  });

  it("deny clears the request and records the denial", async () => {
    const { store, id } = await connectionWithRequest();

    const denied = await denyMcpScopeAccessRequest(
      { connectionId: id },
      { store, now: () => new Date(DECIDED_AT) },
    );

    expect(denied.scopeAccessRequest).toBeUndefined();
    expect(denied.grants).toEqual([
      { grantId: "0xgrant1", scopes: ["instagram.profile"] },
    ]);
    expect(denied.scopeAccessDecision).toEqual({
      decision: "denied",
      approvedScopes: [],
      deniedScopes: ["chatgpt.conversations", "spotify.profile"],
      requestedAt: REQUESTED_AT,
      decidedAt: DECIDED_AT,
    });
  });

  it("never takes a held scope when the owner declines it on Desktop or PS-Lite", async () => {
    const { store, id } = await connectionWithRequest();
    // The Gateway did not answer, so a scope the client holds was asked for.
    await requestMcpScopeAccess(
      {
        connectionId: id,
        scopes: ["instagram.profile"],
        liveGrants: [],
      },
      { store },
    );
    const denied = await denyMcpScopeAccessRequest(
      { connectionId: id },
      { store },
    );
    expect(denied.scopeAccessDecision?.deniedScopes).toContain(
      "instagram.profile",
    );
    expect(denied.grants).toEqual([
      { grantId: "0xgrant1", scopes: ["instagram.profile"] },
    ]);
  });

  it("answers requests on Desktop and PS-Lite without the always-on rules", async () => {
    const { store, id } = await connectionWithRequest();
    const ask = async (scopes: string[], reason: string, at: string) => {
      const { connection } = await requestMcpScopeAccess(
        { connectionId: id, scopes, reason },
        { store, now: () => new Date(at) },
      );
      return connection.scopeAccessRequest;
    };
    const scopes = ["chatgpt.conversations", "spotify.profile"];
    const repeatedAt = "2027-01-01T00:00:00.000Z";
    expect(await ask(scopes, "Other words.", repeatedAt)).toMatchObject({
      reason: "Other words.",
      requestedAt: repeatedAt,
    });
    await denyMcpScopeAccessRequest({ connectionId: id }, { store });
    await ask(["reddit.profile"], "More.", REQUESTED_AT);
    const { scopeAccessDecision } = await denyMcpScopeAccessRequest(
      { connectionId: id },
      { store },
    );
    expect(scopeAccessDecision).toMatchObject({
      deniedScopes: ["reddit.profile"],
      requestedAt: REQUESTED_AT,
    });
    const approved = await approveMcpConnection(
      {
        connectionId: id,
        grants: [
          { grantId: "0xgrant1", scopes: ["instagram.profile"] },
          { grantId: "0xgrant2", scopes: ["reddit.profile"] },
        ],
      },
      { store },
    );
    expect(approved.scopeAccessDecision).toEqual(scopeAccessDecision);
  });

  it("keeps out what a host that records no decisions left on the connection", async () => {
    const { store, id } = await connectionWithRequest();
    // It kept a scope the owner had removed, and that the client asked for.
    await store.mutate(id, (record) => ({
      ...record,
      grants: [
        {
          grantId: "0xgrant1",
          scopes: ["instagram.profile", "spotify.profile", "chatgpt.*"],
        },
      ],
    }));
    const readable = async () => {
      const record = (await store.getById(id))!;
      return withoutUnapprovedScopes(record.grants, record);
    };
    const kept = [{ grantId: "0xgrant1", scopes: ["instagram.profile"] }];
    expect(await readable()).toEqual(kept);
    const denied = await denyMcpScopeAccessRequest(
      { connectionId: id },
      { store, isAlwaysOn: true },
    );
    expect(denied.grants[0]!.scopes).not.toContain("spotify.profile");
    expect(await readable()).toEqual(kept);
  });

  it("refuses to answer when nothing is pending", async () => {
    const { store, id } = await connectionWithRequest();
    await denyMcpScopeAccessRequest({ connectionId: id }, { store });
    const gateway = gatewayMock();

    await expect(
      denyMcpScopeAccessRequest({ connectionId: id }, { store }),
    ).rejects.toMatchObject({ code: "NO_PENDING_REQUEST", status: 409 });
    const approve = approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      approveOptions(store, gateway),
    );
    await expect(approve).rejects.toBeInstanceOf(McpScopeRequestError);
    await expect(approve).rejects.toMatchObject({ code: "NO_PENDING_REQUEST" });
    expect(gateway.createGrant).not.toHaveBeenCalled();
  });

  it("throws not-found for an unknown connection", async () => {
    const store = createInMemoryMcpConnectionStore();
    await expect(
      approveMcpScopeAccessRequest(
        { connectionId: "nope", scopes: ["spotify.profile"] },
        approveOptions(store, gatewayMock()),
      ),
    ).rejects.toBeInstanceOf(McpConnectionNotFoundError);
    await expect(
      denyMcpScopeAccessRequest({ connectionId: "nope" }, { store }),
    ).rejects.toBeInstanceOf(McpConnectionNotFoundError);
  });

  it("does not re-sign a stored scope the gateway no longer holds", async () => {
    const { store, id } = await connectionWithRequest([
      {
        grantId: "0xgrant1",
        scopes: ["instagram.profile", "youtube.history"],
      },
    ]);
    const gateway = gatewayMock(liveGrant({ scopes: ["instagram.profile"] }));
    await approveMcpScopeAccessRequest(
      { connectionId: id, scopes: ["spotify.profile"] },
      approveOptions(store, gateway),
    );
    expect(gateway.createGrant).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        scopes: ["instagram.profile", "spotify.profile"],
      }),
    );
  });

  it.each([
    {
      stored: ["chatgpt.*"],
      live: ["chatgpt.conversations"],
      kept: ["chatgpt.conversations"],
    },
    {
      stored: ["chatgpt.conversations"],
      live: ["chatgpt.*"],
      kept: ["chatgpt.conversations"],
    },
    { stored: ["chatgpt.*"], live: ["chatgpt.*"], kept: ["chatgpt.*"] },
  ])(
    "approve keeps what reads serve: stored $stored, gateway $live keeps $kept",
    async ({ stored, live, kept }) => {
      const { store, id } = await connectionWithRequest([
        { grantId: "0xgrant1", scopes: stored },
      ]);
      const gateway = gatewayMock(liveGrant({ scopes: live }));
      await approveMcpScopeAccessRequest(
        { connectionId: id, scopes: ["spotify.profile"] },
        approveOptions(store, gateway),
      );
      expect(gateway.createGrant).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ scopes: [...kept, "spotify.profile"] }),
      );
    },
  );

  describe("client traffic during an owner write", () => {
    const USED_AT = "2030-01-01T00:00:00.000Z";
    const heldScopes = ["instagram.profile", "youtube.history"];

    it("approve commits locally when only lastUsedAt changed during the gateway write", async () => {
      const { store, id } = await connectionWithRequest([
        { grantId: "0xgrant1", scopes: heldScopes },
      ]);
      const gateway = gatewayMock(liveGrant({ scopes: heldScopes }));
      // Every MCP request stamps lastUsedAt.
      gateway.createGrant.mockImplementation(async () => {
        await store.update(id, { lastUsedAt: USED_AT });
        return { grantId: "0xgrant2" };
      });
      const result = await approveMcpScopeAccessRequest(
        { connectionId: id, scopes: ["spotify.profile"] },
        approveOptions(store, gateway),
      );
      const stored = (await store.getById(id))!;
      expect(stored.grants).toEqual([
        {
          grantId: "0xgrant2",
          scopes: ["instagram.profile", "spotify.profile", "youtube.history"],
        },
      ]);
      expect(stored.scopeAccessRequest).toBeUndefined();
      expect(stored.lastUsedAt).toBe(USED_AT);
      expect(result.approvedScopes).toEqual(["spotify.profile"]);
    });

    it("edit commits locally when only lastUsedAt changed during the gateway write", async () => {
      const { store, id } = await connectionWithRequest([
        { grantId: "0xgrant1", scopes: heldScopes },
      ]);
      const gateway = gatewayMock(liveGrant({ scopes: heldScopes }));
      gateway.createGrant.mockImplementation(async () => {
        await store.update(id, { lastUsedAt: USED_AT });
        return { grantId: "0xgrant2" };
      });
      const result = await editMcpConnectionAccess(
        { connectionId: id, scopes: ["instagram.profile"] },
        approveOptions(store, gateway),
      );
      const grants = [{ grantId: "0xgrant2", scopes: ["instagram.profile"] }];
      expect(result.grants).toEqual(grants);
      expect((await store.getById(id))!.grants).toEqual(grants);
    });

    it("still refuses the local commit when the record really changed", async () => {
      const { store, id } = await connectionWithRequest();
      const gateway = gatewayMock();
      gateway.createGrant.mockImplementation(async () => {
        await requestMcpScopeAccess(
          { connectionId: id, scopes: ["linkedin.profile"] },
          { store },
        );
        return { grantId: "0xgrant2" };
      });
      await expect(
        approveMcpScopeAccessRequest(
          { connectionId: id, scopes: ["spotify.profile"] },
          approveOptions(store, gateway),
        ),
      ).rejects.toMatchObject({ code: "CONCURRENT_UPDATE", status: 409 });
    });
  });
});

describe("mcp/connection-api scope request read token", () => {
  const T0 = new Date("2026-10-07T10:00:00.000Z");
  const grantState = (overrides: Record<string, unknown> = {}) => ({
    id: "g1",
    granteeId: "0xbuilder",
    scopes: ["instagram.profile"],
    grantVersion: "1",
    expiresAt: null,
    revokedAt: null,
    ...overrides,
  });
  const liveG1 = { getGrant: async () => grantState() } as never;

  it("names only the scopes the gateway still holds for a live grant id", async () => {
    const { store, connectionId, requested } = await connectionWithRequest();
    await store.update(connectionId, {
      grants: [
        { grantId: "g1", scopes: ["instagram.profile", "youtube.history"] },
      ],
    });
    const gateway = {
      getGrant: async () =>
        grantState({ scopes: ["instagram.profile", "spotify.library"] }),
    } as never;
    const view = await readMcpScopeRequestWithToken(
      { connectionId, token: requested.readToken },
      { store, gateway, now: () => T0 },
    );
    // youtube.history was narrowed away; spotify.library was never stored.
    expect(view?.grantedScopes).toEqual(["instagram.profile"]);
  });

  it("judges expiry by the clock after the lookup returns, not before it started", async () => {
    const { store, connectionId } = await connectionWithRequest();
    const connection = (await store.getById(connectionId))!;
    let nowMs = Date.parse("2026-10-07T10:00:00.000Z");
    const expiresAt = String(Math.floor(nowMs / 1000) + 1);
    const gateway = {
      getGrant: async () => {
        nowMs += 2000; // the lookup takes two seconds
        return grantState({ expiresAt });
      },
    } as never;
    expect(
      await liveMcpGrants(connection, gateway, () => new Date(nowMs)),
    ).toEqual([]);
  });

  it("does not return a grant that expired while a later grant's lookup ran", async () => {
    const { store, connectionId } = await connectionWithRequest();
    await store.update(connectionId, {
      grants: [
        { grantId: "ga", scopes: ["instagram.profile"] },
        { grantId: "gb", scopes: ["spotify.profile"] },
      ],
    });
    const connection = (await store.getById(connectionId))!;
    let nowMs = Date.parse("2026-10-07T10:00:00.000Z");
    const expiresAt = String(Math.floor(nowMs / 1000) + 1);
    const gateway = {
      getGrant: async (grantId: string) => {
        if (grantId === "ga") return grantState({ id: "ga", expiresAt });
        // gb answers later, after ga already came back, and the clock has
        // passed ga's expiry by then.
        await new Promise((resolve) => setTimeout(resolve, 5));
        nowMs += 2000;
        return grantState({ id: "gb", scopes: ["spotify.profile"] });
      },
    } as never;
    expect(
      await liveMcpGrants(connection, gateway, () => new Date(nowMs)),
    ).toEqual([{ grantId: "gb", scopes: ["spotify.profile"] }]);
  });

  it("names no scope from a revoked, expired, missing or unverifiable grant", async () => {
    const { store, connectionId, requested } = await connectionWithRequest();
    const names = async (gateway: unknown) =>
      (
        await readMcpScopeRequestWithToken(
          { connectionId, token: requested.readToken },
          { store, gateway: gateway as never, now: () => T0 },
        )
      )?.grantedScopes;
    expect(await names(liveG1)).toEqual(["instagram.profile"]);
    for (const dead of [
      { getGrant: async () => grantState({ revokedAt: "2026-10-01" }) },
      { getGrant: async () => grantState({ expired: true }) },
      { getGrant: async () => null },
      {
        getGrant: async () => {
          throw new Error("down");
        },
      },
      undefined,
    ]) {
      expect(await names(dead)).toEqual([]);
    }
  });

  async function connectionWithRequest() {
    const store = createInMemoryMcpConnectionStore();
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store, publicOrigin: PUBLIC_ORIGIN },
    );
    await approveMcpConnection(
      {
        connectionId: created.connectionId,
        grants: [{ grantId: "g1", scopes: ["instagram.profile"] }],
      },
      { store },
    );
    const requested = await requestMcpScopeAccess(
      {
        connectionId: created.connectionId,
        scopes: ["chatgpt.history", "spotify.profile"],
        reason: "Answer from prior chats and music.",
      },
      { store, now: () => T0 },
    );
    return { store, connectionId: created.connectionId, requested };
  }

  it("mints a 256-bit token, returns it once and stores only its hash", async () => {
    const { store, connectionId, requested } = await connectionWithRequest();
    expect(requested.readToken).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    const record = await store.getById(connectionId);
    expect(record?.scopeAccessRequest?.readTokenHash).toBe(
      await hashConnectionToken(requested.readToken ?? ""),
    );
    expect(record?.scopeAccessRequest?.readTokenExpiresAt).toBe(
      new Date(
        T0.getTime() + MCP_SCOPE_REQUEST_READ_TOKEN_TTL_MS,
      ).toISOString(),
    );
    expect(JSON.stringify(record)).not.toContain(requested.readToken);
    // Owner views never carry the hash or expiry.
    expect(toMcpConnectionView(record!).scopeAccessRequest).not.toHaveProperty(
      "readTokenHash",
    );
  });

  it("reads a minimal view with the token until it expires", async () => {
    const { store, connectionId, requested } = await connectionWithRequest();
    const read = (at: number, token = requested.readToken) =>
      readMcpScopeRequestWithToken(
        { connectionId, token },
        { store, gateway: liveG1, now: () => new Date(at) },
      );
    const view = await read(T0.getTime());
    expect(view).toEqual({
      id: connectionId,
      displayName: "Claude",
      scopeAccessRequest: {
        scopes: ["chatgpt.history", "spotify.profile"],
        reason: "Answer from prior chats and music.",
        requestedAt: T0.toISOString(),
      },
      grantedScopes: ["instagram.profile"],
    });
    const expiry = T0.getTime() + MCP_SCOPE_REQUEST_READ_TOKEN_TTL_MS;
    expect(await read(expiry - 1)).not.toBeNull();
    expect(await read(expiry)).toBeNull();
    expect(await read(T0.getTime(), "")).toBeNull();
    expect(await read(T0.getTime(), null as unknown as string)).toBeNull();
    expect(await read(T0.getTime(), "wrong")).toBeNull();
  });

  it("dies when the request is denied, narrowed, replaced, or the connection is revoked", async () => {
    const denied = await connectionWithRequest();
    await denyMcpScopeAccessRequest(
      { connectionId: denied.connectionId },
      { store: denied.store },
    );
    expect(
      await readMcpScopeRequestWithToken(
        {
          connectionId: denied.connectionId,
          token: denied.requested.readToken,
        },
        { store: denied.store, gateway: liveG1, now: () => T0 },
      ),
    ).toBeNull();

    const narrowed = await connectionWithRequest();
    await approveMcpConnection(
      {
        connectionId: narrowed.connectionId,
        grants: [
          { grantId: "g1", scopes: ["instagram.profile"] },
          { grantId: "g2", scopes: ["chatgpt.*"] },
        ],
      },
      { store: narrowed.store },
    );
    const narrowedRecord = await narrowed.store.getById(narrowed.connectionId);
    expect(narrowedRecord?.scopeAccessRequest?.scopes).toEqual([
      "spotify.profile",
    ]);
    expect(narrowedRecord?.scopeAccessRequest?.readTokenHash).toBeUndefined();

    const replaced = await connectionWithRequest();
    const again = await requestMcpScopeAccess(
      { connectionId: replaced.connectionId, scopes: ["github.profile"] },
      { store: replaced.store, gateway: liveG1, now: () => T0 },
    );
    expect(again.readToken).toBeDefined();
    expect(again.readToken).not.toBe(replaced.requested.readToken);
    const readReplaced = (token?: string) =>
      readMcpScopeRequestWithToken(
        { connectionId: replaced.connectionId, token },
        { store: replaced.store, gateway: liveG1, now: () => T0 },
      );
    expect(await readReplaced(replaced.requested.readToken)).toBeNull();
    expect(await readReplaced(again.readToken)).not.toBeNull();

    await revokeMcpConnection(replaced.connectionId, { store: replaced.store });
    expect(await readReplaced(again.readToken)).toBeNull();
  });

  it("returns no token when the request is not rewritten, and the old one keeps working", async () => {
    const { store, connectionId, requested } = await connectionWithRequest();
    const tooMany = Array.from({ length: 30 }, (_, i) => `github.repo${i}`);
    const outcome = await requestMcpScopeAccess(
      { connectionId, scopes: tooMany },
      { store, now: () => T0 },
    );
    expect(outcome.requestRecorded).toBe(false);
    expect(outcome.readToken).toBeUndefined();
    expect(
      await readMcpScopeRequestWithToken(
        { connectionId, token: requested.readToken },
        { store, gateway: liveG1, now: () => T0 },
      ),
    ).not.toBeNull();
  });
});

describe("mcpGrantDefaultExpiry", () => {
  const now = () => new Date("2026-10-08T00:00:00.000Z");
  const nowSeconds = Math.floor(now().getTime() / 1000);

  it("defaults to perpetual (no expiry), as before the option existed", () => {
    expect(mcpGrantDefaultExpiry(undefined, now)).toBeUndefined();
  });

  it("gives 365 days from now when configured for a year", () => {
    expect(mcpGrantDefaultExpiry(365 * 24 * 60 * 60, now)).toBe(
      nowSeconds + 365 * 24 * 60 * 60,
    );
  });

  it("uses a configured TTL, and 0 means perpetual", () => {
    expect(mcpGrantDefaultExpiry(60, now)).toBe(nowSeconds + 60);
    expect(mcpGrantDefaultExpiry(0, now)).toBeUndefined();
  });

  it("rejects a negative or non-finite TTL", () => {
    expect(() => mcpGrantDefaultExpiry(-1, now)).toThrow(RangeError);
    expect(() => mcpGrantDefaultExpiry(Number.NaN, now)).toThrow(RangeError);
  });
});

describe("mcp/connection-api superseded OAuth authorizations", () => {
  const START = new Date("2026-10-24T10:00:00.000Z");
  const PAST_TTL = new Date("2026-10-24T10:11:00.000Z");

  async function authorize(
    stores: {
      connectionStore: McpConnectionStore;
      authorizationStore: McpOAuthAuthorizationStore;
    },
    clientId: string,
    now = START,
  ) {
    return createMcpOAuthAuthorization(
      {
        clientId,
        redirectUri: REDIRECT_URI,
        codeChallenge: await pkceChallenge("verifier"),
        codeChallengeMethod: "S256",
      },
      { ...stores, publicOrigin: PUBLIC_ORIGIN, now: () => now },
    );
  }

  function newStores() {
    return {
      connectionStore: createInMemoryMcpConnectionStore(),
      authorizationStore: createInMemoryMcpOAuthAuthorizationStore(),
    };
  }

  it("drops another client's pending connection once its authorization expired", async () => {
    const stores = newStores();
    const stale = await authorize(stores, "client-a");
    await authorize(stores, "client-b", PAST_TTL);

    expect(
      (await stores.connectionStore.getById(stale.connectionId))?.status,
    ).toBe("revoked");
  });

  it("keeps an unexpired pending connection of another client", async () => {
    const stores = newStores();
    const other = await authorize(stores, "client-a");
    await authorize(stores, "client-b");

    expect(
      (await stores.connectionStore.getById(other.connectionId))?.status,
    ).toBe("pending");
  });

  it("keeps exactly one pending connection after concurrent registrations", async () => {
    const stores = newStores();
    const registrations = await Promise.all(
      Array.from({ length: 100 }, () => authorize(stores, "same-client")),
    );

    const connections = await stores.connectionStore.list();
    expect(
      connections.filter(
        (connection) =>
          connection.clientId === "same-client" &&
          connection.status === "pending",
      ),
    ).toHaveLength(1);
    expect(connections).toHaveLength(100);
    expect(registrations).toHaveLength(100);
  });

  it("preserves an approval that races with a replacement", async () => {
    const stores = newStores();
    const first = await authorize(stores, "client-a");
    const originalList = stores.connectionStore.list.bind(
      stores.connectionStore,
    );
    let replacementStarted!: () => void;
    let continueReplacement!: () => void;
    const started = new Promise<void>((resolve) => {
      replacementStarted = resolve;
    });
    const gate = new Promise<void>((resolve) => {
      continueReplacement = resolve;
    });
    const fallbackStore: McpConnectionStore = {
      ...stores.connectionStore,
      replacePendingOAuthConnections: undefined,
      list: async () => {
        const snapshot = await originalList();
        replacementStarted();
        await gate;
        return snapshot;
      },
    };
    const raceStores = { ...stores, connectionStore: fallbackStore };

    const replacing = authorize(raceStores, "client-a");
    await started;
    await approveMcpOAuthAuthorization(
      {
        authorizationId: first.authorizationId,
        grants: [{ grantId: "grant-1", scopes: ["chatgpt.history"] }],
      },
      { ...raceStores, now: () => START },
    );
    continueReplacement();
    await replacing;

    expect(
      await stores.connectionStore.getById(first.connectionId),
    ).toMatchObject({
      status: "approved",
      grants: [{ grantId: "grant-1", scopes: ["chatgpt.history"] }],
    });
  });

  it("creates one pending connection and authorization for a single registration", async () => {
    const stores = newStores();
    const created = await authorize(stores, "client-a");

    expect(await stores.connectionStore.list()).toMatchObject([
      { id: created.connectionId, clientId: "client-a", status: "pending" },
    ]);
    expect(
      await stores.authorizationStore.getById(created.authorizationId),
    ).toMatchObject({
      id: created.authorizationId,
      connectionId: created.connectionId,
      clientId: "client-a",
      status: "pending",
    });
  });

  it("signs no grant for a wildcard write scope", async () => {
    const stores = newStores();
    const created = await authorize(stores, "client-a");
    const gateway = {
      getBuilder: vi.fn(async () => ({ id: "0xbuilder" })),
      createGrant: vi.fn(async () => ({ grantId: "0xgrant" })),
    };

    for (const writeScope of ["write:*", "write:memory.*"]) {
      await expect(
        approveMcpOAuthAuthorizationWithScopes(
          {
            authorizationId: created.authorizationId,
            scopes: ["chatgpt.history", writeScope],
          },
          {
            ...stores,
            gateway: gateway as never,
            gatewayConfig: GATEWAY_CONFIG as never,
            gatewayUrl: "https://gateway.test",
            serverOwner: "0x00000000000000000000000000000000000000aa",
            serverSigner: {
              signGrantRegistration: vi.fn(
                async () => "0xsig" as `0x${string}`,
              ),
            },
          },
        ),
      ).rejects.toMatchObject({ code: "invalid_scope", status: 400 });
    }
    expect(gateway.createGrant).not.toHaveBeenCalled();
  });

  it("signs no grant for a bare wildcard or an empty scope", async () => {
    const stores = newStores();
    const created = await authorize(stores, "client-a");
    const gateway = {
      getBuilder: vi.fn(async () => ({ id: "0xbuilder" })),
      createGrant: vi.fn(async () => ({ grantId: "0xgrant" })),
    };

    for (const scopes of [["*"], [""], ["chatgpt.history", "*"], ["  "]]) {
      await expect(
        approveMcpOAuthAuthorizationWithScopes(
          { authorizationId: created.authorizationId, scopes },
          {
            ...stores,
            gateway: gateway as never,
            gatewayConfig: GATEWAY_CONFIG as never,
            gatewayUrl: "https://gateway.test",
            serverOwner: "0x00000000000000000000000000000000000000aa",
            serverSigner: {
              signGrantRegistration: vi.fn(
                async () => "0xsig" as `0x${string}`,
              ),
            },
          },
        ),
      ).rejects.toMatchObject({ code: "invalid_scope", status: 400 });
    }
    expect(gateway.createGrant).not.toHaveBeenCalled();
  });

  it("signs no grant for a superseded authorization", async () => {
    const stores = newStores();
    const first = await authorize(stores, "client-a");
    await authorize(stores, "client-a");
    const gateway = {
      getBuilder: vi.fn(async () => ({ id: "0xbuilder" })),
      createGrant: vi.fn(async () => ({ grantId: "0xgrant" })),
    };

    await expect(
      approveMcpOAuthAuthorizationWithScopes(
        { authorizationId: first.authorizationId, scopes: ["chatgpt.history"] },
        {
          ...stores,
          gateway: gateway as never,
          gatewayConfig: GATEWAY_CONFIG as never,
          gatewayUrl: "https://gateway.test",
          serverOwner: "0x00000000000000000000000000000000000000aa",
          serverSigner: {
            signGrantRegistration: vi.fn(async () => "0xsig" as `0x${string}`),
          },
        },
      ),
    ).rejects.toMatchObject({ code: "invalid_state" });
    expect(gateway.createGrant).not.toHaveBeenCalled();
  });

  it("signs the expiry at the gateway but stores no expiresAt on the grant", async () => {
    const stores = newStores();
    const created = await authorize(stores, "client-a");
    const gateway = {
      getBuilder: vi.fn(async () => ({ id: "0xbuilder" })),
      createGrant: vi.fn(async () => ({ grantId: "0xgrant" })),
    };
    await approveMcpOAuthAuthorizationWithScopes(
      { authorizationId: created.authorizationId, scopes: ["chatgpt.history"] },
      {
        ...stores,
        gateway: gateway as never,
        gatewayConfig: GATEWAY_CONFIG as never,
        gatewayUrl: "https://gateway.test",
        serverOwner: "0x00000000000000000000000000000000000000aa",
        serverSigner: {
          signGrantRegistration: vi.fn(async () => "0xsig" as `0x${string}`),
        },
        grantTtlSeconds: 3600,
        now: () => START,
      },
    );
    expect(gateway.createGrant).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAt: expect.any(String) }),
    );
    const grants = (await stores.connectionStore.getById(created.connectionId))
      ?.grants;
    expect(grants).toEqual([
      { grantId: "0xgrant", scopes: ["chatgpt.history"] },
    ]);
    expect(Object.keys(grants![0]!)).not.toContain("expiresAt");
  });
});

describe("mcp/connection-api grants never resurrect and never store a bare wildcard", () => {
  const T0 = new Date("2026-10-07T10:00:00.000Z");
  const PUBLIC_ORIGIN = "https://ps.example";
  const dead = [
    ["revoked", { revokedAt: "2026-10-01T00:00:00Z" }],
    ["expired", { expired: true }],
    ["past its expiry", { expiresAt: "1000" }],
  ] as const;

  it.each(dead)(
    "approving a new scope does not carry the scopes of a %s grant",
    async (_name, state) => {
      const store = createInMemoryMcpConnectionStore();
      const created = await createMcpConnection(
        { displayName: "Claude" },
        { store, publicOrigin: PUBLIC_ORIGIN },
      );
      await approveMcpConnection(
        {
          connectionId: created.connectionId,
          grants: [{ grantId: "g-old", scopes: ["youtube.history"] }],
        },
        { store },
      );
      await requestMcpScopeAccess(
        { connectionId: created.connectionId, scopes: ["spotify.profile"] },
        { store, publicOrigin: PUBLIC_ORIGIN, now: () => T0 },
      );
      const gateway = {
        getBuilder: vi.fn(async () => ({ id: "0xbuilder" })),
        getGrant: vi.fn(async () => ({
          id: "g-old",
          granteeId: "0xbuilder",
          scopes: ["youtube.history"],
          grantVersion: "3",
          expiresAt: null,
          revokedAt: null,
          ...state,
        })),
        createGrant: vi.fn(async () => ({ grantId: "g-new" })),
      };
      const out = await approveMcpScopeAccessRequest(
        { connectionId: created.connectionId, scopes: ["spotify.profile"] },
        {
          store,
          gateway: gateway as never,
          serverOwner: "0xowner" as `0x${string}`,
          serverSigner: {
            signGrantRegistration: vi.fn(async () => "0xsig" as `0x${string}`),
          } as never,
          now: () => T0,
        },
      );
      expect(out.grantedScopes).toEqual(["spotify.profile"]);
      expect((await store.getById(created.connectionId))?.grants).toEqual([
        { grantId: "g-new", scopes: ["spotify.profile"] },
      ]);
    },
  );

  it("the owner approve refuses a bare wildcard, an empty scope and a wildcard write", async () => {
    for (const scopes of [["*"], [""], ["write:memory.*"], ["ok.scope", "*"]]) {
      const store = createInMemoryMcpConnectionStore();
      const created = await createMcpConnection(
        { displayName: "Claude" },
        { store, publicOrigin: PUBLIC_ORIGIN },
      );
      await expect(
        approveMcpConnection(
          {
            connectionId: created.connectionId,
            grants: [{ grantId: "g", scopes }],
          },
          { store },
        ),
      ).rejects.toMatchObject({ code: "invalid_scope", status: 400 });
      expect((await store.getById(created.connectionId))?.grants).toEqual([]);
    }
  });
});

describe("mcp/connection-api narrowGrants", () => {
  const stored = [{ grantId: "g", scopes: ["a.one", "b.two", "c.*"] }];
  it.each([
    [
      [{ grantId: "g", scopes: ["a.one", "b.two", "c.*"] }],
      ["a.one", "b.two", "c.*"],
    ],
    [[{ grantId: "g", scopes: ["a.one"] }], ["a.one"]],
    // A narrower gateway scope under a stored wildcard stands; the wildcard does not.
    [[{ grantId: "g", scopes: ["c.x"] }], ["c.x"]],
    // A scope only the gateway names is never added.
    [[{ grantId: "g", scopes: ["a.one", "z.new"] }], ["a.one"]],
    [[{ grantId: "g", scopes: ["z.new"] }], undefined],
    [[], undefined],
  ])("gateway %j leaves %j", (live, expected) => {
    const out = narrowGrants(stored, live);
    expect(out.flatMap((grant) => grant.scopes)).toEqual(expected ?? []);
    expect(out).toHaveLength(expected ? 1 : 0);
  });
});
