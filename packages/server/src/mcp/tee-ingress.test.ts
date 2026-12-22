import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createMcpOAuthAuthorization,
  handleMcpStreamableHttpRequest,
  MCP_TOKEN_TTL_MS,
  READ_ONLY_MCP_PROFILE,
  revokeMcpConnection,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  buildWeb3SignedHeader,
  createTestWallet,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import { openMcpDurableState } from "./durable-state.js";
import {
  createTeeMcpIngress,
  McpOwnerAccessRevokedError,
  OWNER_ACCESS_REVOKED_CODE,
  type TeeMcpIngressDeps,
} from "./tee-ingress.js";
import { McpGrantRejectedError } from "./grants.js";

const dirs: string[] = [];
const OWNER = "0x1111111111111111111111111111111111111111";
afterEach(async () => {
  await Promise.all(
    dirs.splice(0).map((path) => rm(path, { recursive: true, force: true })),
  );
});
describe("TEE MCP ingress", () => {
  it("keeps OAuth pending until the owner identity and sealed secret are available", async () => {
    const dir = await mkdtemp(join(tmpdir(), "tee-ready-"));
    dirs.push(dir);
    const state = await openMcpDurableState({
      path: join(dir, "state"),
      key: randomBytes(32),
    });
    const authorization = await createMcpOAuthAuthorization(
      {
        clientId: "claude",
        redirectUri: "https://claude.ai/api/mcp/auth_callback",
        codeChallenge: "a".repeat(43),
        codeChallengeMethod: "S256",
      },
      {
        connectionStore: state.connections,
        authorizationStore: state.authorizations,
        publicOrigin: "https://mcp-dev.vana.org",
      },
    );
    const ownerReady = vi.fn().mockResolvedValue(false);
    const app = createTeeMcpIngress({
      state,
      origin: "https://mcp-dev.vana.org",
      approvalUrl: "https://vana.example/mcp",
      allowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
      gateway: {} as never,
      verifyGrants: vi.fn(),
      registerGrantee: vi.fn(),
      dispatch: vi.fn(),
      ownerReady,
    });
    const approve = () =>
      app.request(
        `/v1/mcp/oauth/authorizations/${authorization.authorizationId}/approve`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            owner: OWNER,
            chainId: 14800,
            grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
          }),
        },
      );
    const unavailable = await approve();
    expect(unavailable.status).toBe(503);
    expect(await unavailable.json()).toEqual({
      error: "OWNER_NOT_READY",
      message: "Owner access is unavailable. Try approving MCP again later.",
    });
    const record = await state.authorizations.getById(
      authorization.authorizationId,
    );
    expect(record?.status).toBe("pending");
    expect(await state.getOwner(record!.connectionId)).toBeNull();
    ownerReady.mockResolvedValue(true);
    expect((await approve()).status).toBe(200);
    expect(ownerReady).toHaveBeenLastCalledWith({
      owner: OWNER,
      chainId: 14800,
    });
    expect(
      (await state.connections.getById(record!.connectionId))?.status,
    ).toBe("approved");
  });
  it("redeems PKCE once and keeps the bearer owner binding after restart", async () => {
    const dir = await mkdtemp(join(tmpdir(), "tee-oauth-"));
    dirs.push(dir);
    const path = join(dir, "state");
    const key = randomBytes(32);
    let state = await openMcpDurableState({ path, key });
    const redirectUri = "https://claude.ai/api/mcp/auth_callback";
    const verifier = "v".repeat(48);
    const authorization = await createMcpOAuthAuthorization(
      {
        clientId: "claude",
        redirectUri,
        codeChallenge: createHash("sha256")
          .update(verifier)
          .digest("base64url"),
        codeChallengeMethod: "S256",
      },
      {
        connectionStore: state.connections,
        authorizationStore: state.authorizations,
        publicOrigin: "https://mcp-dev.vana.org",
      },
    );
    const dispatch = vi
      .fn()
      .mockResolvedValue(
        Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } }),
      );
    const verifyGrants = vi.fn().mockResolvedValue(undefined);
    const create = () =>
      createTeeMcpIngress({
        state,
        origin: "https://mcp-dev.vana.org",
        approvalUrl: "https://vana.example/mcp",
        allowedRedirectUris: [redirectUri],
        gateway: {} as never,
        verifyGrants,
        registerGrantee: vi.fn(),
        dispatch,
      });
    let app = create();
    const approved = await app.request(
      `/v1/mcp/oauth/authorizations/${authorization.authorizationId}/approve`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          owner: OWNER,
          chainId: 14800,
          grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
        }),
      },
    );
    expect(approved.status).toBe(200);
    const redirect = new URL((await approved.json()).redirectTo);
    const tokenBody = new URLSearchParams({
      grant_type: "authorization_code",
      code: redirect.searchParams.get("code")!,
      client_id: "claude",
      redirect_uri: redirectUri,
      code_verifier: verifier,
    });
    const tokens = await Promise.all(
      [0, 1].map(() =>
        app.request("/mcp/oauth/token", {
          method: "POST",
          body: tokenBody.toString(),
        }),
      ),
    );
    expect(tokens.map((response) => response.status).sort()).toEqual([
      200, 400,
    ]);
    const issued = await tokens
      .find((response) => response.status === 200)!
      .json();
    expect(issued.expires_in).toBe(MCP_TOKEN_TTL_MS / 1000);
    const token = issued.access_token;
    state = await openMcpDurableState({ path, key });
    app = create();
    const response = await app.request("/mcp", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", method: "tools/call", id: 1 }),
    });
    expect(response.status).toBe(200);
    expect(dispatch.mock.calls[0]?.[2]).toEqual({
      owner: OWNER,
      chainId: 14800,
    });
    const replay = await app.request("/mcp/oauth/token", {
      method: "POST",
      body: tokenBody.toString(),
    });
    expect(replay.status).toBe(400);
    const callAgain = () =>
      app.request("/mcp", {
        method: "POST",
        headers: { authorization: `Bearer ${token}` },
        body: "{}",
      });
    verifyGrants.mockRejectedValue(new Error("Gateway error: 503"));
    const outage = await callAgain();
    expect(outage.status).toBe(503);
    expect(await outage.json()).toMatchObject({ retryable: true });
    verifyGrants.mockRejectedValue(new McpGrantRejectedError("revoked"));
    expect((await callAgain()).status).toBe(403);
    expect(dispatch).toHaveBeenCalledTimes(1);
  });

  it("refreshes the bearer at the hosted ingress and keeps the owner binding", async () => {
    const dir = await mkdtemp(join(tmpdir(), "tee-refresh-"));
    dirs.push(dir);
    const state = await openMcpDurableState({
      path: join(dir, "state"),
      key: randomBytes(32),
    });
    const redirectUri = "https://claude.ai/api/mcp/auth_callback";
    const verifier = "v".repeat(48);
    const authorization = await createMcpOAuthAuthorization(
      {
        clientId: "claude",
        redirectUri,
        codeChallenge: createHash("sha256")
          .update(verifier)
          .digest("base64url"),
        codeChallengeMethod: "S256",
      },
      {
        connectionStore: state.connections,
        authorizationStore: state.authorizations,
        publicOrigin: "https://mcp-dev.vana.org",
      },
    );
    const dispatch = vi
      .fn()
      .mockResolvedValue(
        Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } }),
      );
    const app = createTeeMcpIngress({
      state,
      origin: "https://mcp-dev.vana.org",
      approvalUrl: "https://vana.example/mcp",
      allowedRedirectUris: [redirectUri],
      gateway: {} as never,
      verifyGrants: vi.fn().mockResolvedValue(undefined),
      registerGrantee: vi.fn(),
      dispatch,
    });
    const approved = await app.request(
      `/v1/mcp/oauth/authorizations/${authorization.authorizationId}/approve`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          owner: OWNER,
          chainId: 14800,
          grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
        }),
      },
    );
    expect(approved.status).toBe(200);
    const code = new URL((await approved.json()).redirectTo).searchParams.get(
      "code",
    )!;

    const redeemed = await app.request("/mcp/oauth/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: "claude",
        redirect_uri: redirectUri,
        code_verifier: verifier,
      }).toString(),
    });
    expect(redeemed.status).toBe(200);
    const issued = await redeemed.json();
    expect(issued.expires_in).toBe(MCP_TOKEN_TTL_MS / 1000);

    const refreshed = await app.request("/mcp/oauth/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: issued.refresh_token,
        client_id: "claude",
      }).toString(),
    });
    expect(refreshed.status).toBe(200);
    const renewed = await refreshed.json();
    expect(renewed.access_token).not.toBe(issued.access_token);

    // The refreshed bearer resolves the same connection, so the owner binding
    // survives the rotation and the tool call needs no re-consent.
    const response = await app.request("/mcp", {
      method: "POST",
      headers: {
        authorization: `Bearer ${renewed.access_token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", method: "tools/call", id: 1 }),
    });
    expect(response.status).toBe(200);
    expect(dispatch.mock.calls[0]?.[2]).toEqual({
      owner: OWNER,
      chainId: 14800,
    });
  });

  it("answers a revoked owner with a specific non-retryable code and keeps 503 for unrelated failures", async () => {
    const dir = await mkdtemp(join(tmpdir(), "tee-revoked-"));
    dirs.push(dir);
    const state = await openMcpDurableState({
      path: join(dir, "state"),
      key: randomBytes(32),
    });
    const token = randomBytes(32).toString("hex");
    const connection = {
      id: "connection-1",
      displayName: "Claude",
      granteeAddress: OWNER,
      granteePublicKey: "0x02",
      encryptedGranteePrivateKey: { kind: "plaintext", privateKey: "0x01" },
      tokenHash: createHash("sha256").update(token).digest("hex"),
      tokenExpiresAt: new Date(Date.now() + MCP_TOKEN_TTL_MS).toISOString(),
      status: "approved",
      grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
      createdAt: new Date().toISOString(),
    } as never;
    await state.connections.create(connection);
    await state.bindOwner("connection-1", { owner: OWNER, chainId: 14800 });
    const dispatch = vi
      .fn()
      .mockRejectedValue(new McpOwnerAccessRevokedError());
    const app = createTeeMcpIngress({
      state,
      origin: "https://mcp-dev.vana.org",
      approvalUrl: "https://vana.example/mcp",
      allowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
      gateway: {} as never,
      verifyGrants: vi.fn(),
      registerGrantee: vi.fn(),
      dispatch,
    });
    const call = () =>
      app.request("/mcp", {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", method: "tools/call", id: 1 }),
      });
    const revoked = await call();
    expect(revoked.status).toBe(403);
    const body = await revoked.json();
    expect(body.error).toBe(OWNER_ACCESS_REVOKED_CODE);
    expect(JSON.stringify(body)).not.toContain(OWNER);
    dispatch.mockRejectedValue(new Error("worker unavailable"));
    const unavailable = await call();
    expect(unavailable.status).toBe(503);
    expect((await unavailable.json()).error).toBe("MCP request unavailable");
  });
  it("stops resolving a bearer once its TTL passes, when it has no TTL, and after a revoke", async () => {
    const dir = await mkdtemp(join(tmpdir(), "tee-ttl-"));
    dirs.push(dir);
    const state = await openMcpDurableState({
      path: join(dir, "state"),
      key: randomBytes(32),
    });
    const dispatch = vi.fn().mockResolvedValue(new Response("{}"));
    const app = createTeeMcpIngress({
      state,
      origin: "https://mcp-dev.vana.org",
      approvalUrl: "https://vana.example/mcp",
      allowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
      gateway: {} as never,
      verifyGrants: vi.fn(),
      registerGrantee: vi.fn(),
      dispatch,
    });

    const seed = async (id: string, tokenExpiresAt: string | undefined) => {
      const token = randomBytes(32).toString("hex");
      await state.connections.create({
        id,
        displayName: "Claude",
        granteeAddress: OWNER,
        granteePublicKey: "0x02",
        encryptedGranteePrivateKey: { kind: "plaintext", privateKey: "0x01" },
        tokenHash: createHash("sha256").update(token).digest("hex"),
        ...(tokenExpiresAt ? { tokenExpiresAt } : {}),
        status: "approved",
        grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
        createdAt: new Date().toISOString(),
      } as never);
      await state.bindOwner(id, { owner: OWNER, chainId: 14800 });
      return token;
    };
    const call = (token: string) =>
      app.request("/mcp", {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", method: "tools/call", id: 1 }),
      });

    const live = await seed(
      "live",
      new Date(Date.now() + MCP_TOKEN_TTL_MS).toISOString(),
    );
    expect((await call(live)).status).toBe(200);

    // Same bearer, TTL now behind us: the unknown-token answer, not a 403.
    await state.connections.update("live", {
      tokenExpiresAt: new Date(Date.now() - 1000).toISOString(),
    });
    const expired = await call(live);
    expect(expired.status).toBe(401);
    expect(await expired.json()).toEqual({
      error: "MCP authorization required",
    });
    expect(expired.headers.get("WWW-Authenticate")).toContain(
      "resource_metadata=",
    );

    // Pre-TTL records carry no proven lifetime, so they read as expired.
    const legacy = await seed("legacy", undefined);
    expect((await call(legacy)).status).toBe(401);

    const revocable = await seed(
      "revocable",
      new Date(Date.now() + MCP_TOKEN_TTL_MS).toISOString(),
    );
    expect((await call(revocable)).status).toBe(200);
    await revokeMcpConnection("revocable", { store: state.connections });
    expect((await call(revocable)).status).toBe(401);

    expect(dispatch).toHaveBeenCalledTimes(2);
  });

  it("does not bind an owner or approve OAuth when signed grant verification fails", async () => {
    const dir = await mkdtemp(join(tmpdir(), "tee-mcp-"));
    dirs.push(dir);
    const state = await openMcpDurableState({
      path: join(dir, "state"),
      key: randomBytes(32),
    });
    const authorization = await createMcpOAuthAuthorization(
      {
        clientId: "claude",
        redirectUri: "https://claude.ai/api/mcp/auth_callback",
        codeChallenge: "a".repeat(43),
        codeChallengeMethod: "S256",
      },
      {
        connectionStore: state.connections,
        authorizationStore: state.authorizations,
        publicOrigin: "https://mcp-dev.vana.org",
      },
    );
    const verifyGrants = vi
      .fn()
      .mockRejectedValueOnce(new Error("Gateway error: 503"))
      .mockRejectedValue(new McpGrantRejectedError("wrong owner"));
    const dispatch = vi.fn();
    const app = createTeeMcpIngress({
      state,
      origin: "https://mcp-dev.vana.org",
      approvalUrl: "https://vana.example/mcp",
      allowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
      gateway: {} as never,
      verifyGrants,
      registerGrantee: vi.fn(),
      dispatch,
    });
    const approve = () =>
      app.request(
        `/v1/mcp/oauth/authorizations/${authorization.authorizationId}/approve`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            owner: "0x1111111111111111111111111111111111111111",
            chainId: 14800,
            grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
          }),
        },
      );
    const outage = await approve();
    expect(outage.status).toBe(503);
    expect(await outage.json()).toMatchObject({ retryable: true });
    const response = await approve();
    expect(response.status).toBe(403);
    expect(await state.getOwner(authorization.connectionId)).toBeNull();
    expect(
      (await state.authorizations.getById(authorization.authorizationId))
        ?.status,
    ).toBe("pending");
    expect(dispatch).not.toHaveBeenCalled();
  });

  it("answers the handshake itself, byte for byte, and dispatches everything else", async () => {
    const dir = await mkdtemp(join(tmpdir(), "tee-handshake-"));
    dirs.push(dir);
    const state = await openMcpDurableState({
      path: join(dir, "state"),
      key: randomBytes(32),
    });
    const token = randomBytes(32).toString("hex");
    await state.connections.create({
      id: "connection-1",
      displayName: "Claude",
      granteeAddress: OWNER,
      granteePublicKey: "0x02",
      encryptedGranteePrivateKey: { kind: "plaintext", privateKey: "0x01" },
      tokenHash: createHash("sha256").update(token).digest("hex"),
      tokenExpiresAt: new Date(Date.now() + MCP_TOKEN_TTL_MS).toISOString(),
      status: "approved",
      grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
      createdAt: new Date().toISOString(),
    } as never);
    await state.bindOwner("connection-1", { owner: OWNER, chainId: 14800 });
    const dispatch = vi.fn().mockResolvedValue(new Response("{}"));
    const verifyGrants = vi.fn().mockResolvedValue(undefined);
    const deps: TeeMcpIngressDeps = {
      state,
      origin: "https://mcp-dev.vana.org",
      approvalUrl: "https://vana.example/mcp",
      allowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
      gateway: {} as never,
      verifyGrants,
      registerGrantee: vi.fn(),
      dispatch,
    };
    const app = createTeeMcpIngress(deps);
    const post = (body: unknown, bearer = token) =>
      new Request("https://mcp-dev.vana.org/mcp", {
        method: "POST",
        headers: {
          authorization: `Bearer ${bearer}`,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify(body),
      });
    const initialize = {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "claude-ai", version: "1.0.0" },
      },
    };
    const list = { jsonrpc: "2.0", id: 2, method: "tools/list" };

    // The ingress answer has to be the one the owner's engine would have sent,
    // or a client that handshakes here and calls tools there sees two servers.
    for (const message of [
      initialize,
      list,
      { ...list, id: 3, method: "ping" },
      { jsonrpc: "2.0", method: "notifications/initialized" },
    ]) {
      const ingress = await app.fetch(post(message));
      const engine = await handleMcpStreamableHttpRequest(post(message), {
        connection: {} as never,
        readClient: {} as never,
        verifyGrantsLive: async () => [],
      });
      expect(ingress.status).toBe(engine.status);
      expect(ingress.headers.get("content-type")).toBe(
        engine.headers.get("content-type"),
      );
      expect(await ingress.text()).toBe(await engine.text());
    }
    expect(dispatch).not.toHaveBeenCalled();
    expect(verifyGrants).not.toHaveBeenCalled();

    const readOnly = createTeeMcpIngress({
      ...deps,
      profile: READ_ONLY_MCP_PROFILE,
    });
    for (const message of [initialize, list]) {
      const engine = await handleMcpStreamableHttpRequest(post(message), {
        profile: READ_ONLY_MCP_PROFILE,
        connection: {} as never,
        readClient: {} as never,
        verifyGrantsLive: async () => [],
      });
      expect(await (await readOnly.fetch(post(message))).text()).toBe(
        await engine.text(),
      );
    }

    // Reject batches even when every message is a handshake.
    const ping = { ...list, id: 3, method: "ping" };
    expect((await app.fetch(post([ping, list]))).status).toBe(400);
    expect(dispatch).not.toHaveBeenCalled();
    const fellThrough = { ...list, method: "tools/call" };
    await app.fetch(post(fellThrough));
    expect(dispatch).toHaveBeenCalledTimes(1);
    // Reading the body to classify it must leave the dispatched one readable.
    expect(await dispatch.mock.calls[0][0].json()).toEqual(fellThrough);

    const scopeRequest = {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "request_scope_access",
        arguments: {
          scopes: ["chatgpt.history", "chatgpt.history"],
          reason: "  Answer from prior chats.  ",
        },
      },
    };
    await app.fetch(post(scopeRequest));
    expect(
      (await state.connections.getById("connection-1"))?.scopeAccessRequest,
    ).toEqual({
      scopes: ["chatgpt.history"],
      reason: "Answer from prior chats.",
      requestedAt: expect.any(String),
      // Only the hash of the approval link's read token is stored.
      readTokenHash: expect.stringMatching(/^[0-9a-f]{64}$/),
      readTokenExpiresAt: expect.any(String),
    });
    expect(dispatch.mock.calls[1]?.[1]).toMatchObject({
      scopeAccessRequest: { scopes: ["chatgpt.history"] },
    });
    expect(await dispatch.mock.calls[1][0].json()).toEqual(scopeRequest);

    const malformed = {
      ...scopeRequest,
      id: 5,
      params: {
        ...scopeRequest.params,
        arguments: { scopes: [42] },
      },
    };
    await app.fetch(post(malformed));
    expect(dispatch.mock.calls[2]?.[1]).toMatchObject({
      scopeAccessRequest: { scopes: ["chatgpt.history"] },
    });
    expect(
      (await state.connections.getById("connection-1"))?.scopeAccessRequest,
    ).toMatchObject({ scopes: ["chatgpt.history"] });

    // A server that only reads does not ask the owner to let it save. Its
    // tool says so, and one that does save records the same request.
    const asking = (id: number, scopes: string[]) => ({
      ...scopeRequest,
      id,
      params: { ...scopeRequest.params, arguments: { scopes } },
    });
    const recorded = async () =>
      (await state.connections.getById("connection-1"))?.scopeAccessRequest
        ?.scopes;
    for (const scopes of [
      ["write:memory.claude"],
      [" write:memory.claude", "chatgpt.memories"],
    ]) {
      const message = asking(6, scopes);
      await readOnly.fetch(post(message));
      expect(await recorded()).toEqual(["chatgpt.history"]);
      const [sent, dispatched] = dispatch.mock.lastCall!;
      expect(await sent.json()).toEqual(message);
      expect(dispatched.scopeAccessRequest.scopes).toEqual(["chatgpt.history"]);
    }
    await readOnly.fetch(post(asking(7, ["chatgpt.memories"])));
    expect(await recorded()).toContain("chatgpt.memories");
    await app.fetch(post(asking(8, ["write:memory.claude"])));
    expect(await recorded()).toContain("write:memory.claude");
    expect((await app.fetch(post(initialize, "unknown"))).status).toBe(401);
  });

  describe("owner connection management", () => {
    const origin = "https://mcp-dev.vana.org";
    const path = "/v1/mcp/connections";
    const owner = createTestWallet(1);
    const stranger = createTestWallet(2);

    /** The fixture keeps multiple owners in one sealed store. */
    async function sharedIngress() {
      const dir = await mkdtemp(join(tmpdir(), "tee-connections-"));
      dirs.push(dir);
      const state = await openMcpDurableState({
        path: join(dir, "state"),
        key: randomBytes(32),
      });
      const seed = async (id: string, boundTo?: `0x${string}`) => {
        await state.connections.create({
          id,
          displayName: `Claude ${id}`,
          granteeAddress: OWNER,
          granteePublicKey: "0x02",
          encryptedGranteePrivateKey: { kind: "plaintext", privateKey: "0x01" },
          tokenHash: createHash("sha256").update(id).digest("hex"),
          refreshTokenHash: createHash("sha256").update(`${id}r`).digest("hex"),
          tokenExpiresAt: new Date(Date.now() + MCP_TOKEN_TTL_MS).toISOString(),
          status: "approved",
          grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
          createdAt: new Date().toISOString(),
        } as never);
        if (boundTo)
          await state.bindOwner(id, { owner: boundTo, chainId: 14800 });
      };
      await seed("mine-1", owner.address);
      await seed("theirs-1", stranger.address);
      await seed("unbound-1");
      const verifyGrants = vi.fn();
      const app = createTeeMcpIngress({
        state,
        origin,
        approvalUrl: "https://vana.example/mcp",
        allowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
        gateway: {} as never,
        verifyGrants,
        registerGrantee: vi.fn(),
        dispatch: vi.fn(),
      });
      return { app, state, verifyGrants };
    }

    const claim = (method: string, uri: string, lifetimeSeconds?: number) => {
      const iat = Math.floor(Date.now() / 1000);
      return buildWeb3SignedHeader({
        wallet: owner,
        aud: origin,
        method,
        uri,
        ...(lifetimeSeconds ? { iat, exp: iat + lifetimeSeconds } : {}),
      });
    };

    it("lists the signing owner's connections, and nothing private", async () => {
      const { app } = await sharedIngress();

      const listed = await app.request(path, {
        headers: { authorization: await claim("GET", path) },
      });

      expect(listed.status).toBe(200);
      const { capabilities, connections } = await listed.json();
      expect(capabilities).toEqual({ widen: true });
      // An unbound connection belongs to nobody; a bound one only to its owner.
      expect(connections).toEqual([
        {
          id: "mine-1",
          displayName: "Claude mine-1",
          granteeAddress: OWNER,
          status: "approved",
          grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
          grantedScopes: ["spotify.profile"],
          createdAt: expect.any(String),
        },
      ]);
    });

    it("widens the owner's approved connection after verifying every grant", async () => {
      const { app, state, verifyGrants } = await sharedIngress();
      const uri = `${path}/mine-1/approve`;
      const grants = [
        { grantId: "0xabc", scopes: ["spotify.profile"] },
        { grantId: "0xdef", scopes: ["chatgpt.conversations"] },
      ];
      const body = JSON.stringify({ grants });
      const authorization = await buildWeb3SignedHeader({
        wallet: owner,
        aud: origin,
        method: "POST",
        uri,
        body: new TextEncoder().encode(body),
      });

      const widened = await app.request(uri, {
        method: "POST",
        headers: {
          authorization,
          "content-type": "application/json",
        },
        body,
      });

      expect(widened.status).toBe(200);
      expect((await widened.json()).grants).toEqual(grants);
      expect((await state.connections.getById("mine-1"))?.grants).toEqual(
        grants,
      );
      expect(verifyGrants).toHaveBeenCalledWith(
        expect.objectContaining({ id: "mine-1" }),
        { owner: owner.address, chainId: 14800 },
        grants,
      );
    });

    it.each([
      ["an outage retryably", new Error("Gateway error: 503"), 503, true],
      ["a rejection", new McpGrantRejectedError("revoked"), 403, undefined],
    ])(
      "keeps the grants and reports %s",
      async (_what, error, status, retryable) => {
        const { app, state, verifyGrants } = await sharedIngress();
        verifyGrants.mockRejectedValue(error);
        const uri = `${path}/mine-1/approve`;
        const body = JSON.stringify({
          grants: [
            { grantId: "0xabc", scopes: ["spotify.profile"] },
            { grantId: "0xdef", scopes: ["chatgpt.conversations"] },
          ],
        });
        const authorization = await buildWeb3SignedHeader({
          wallet: owner,
          aud: origin,
          method: "POST",
          uri,
          body: new TextEncoder().encode(body),
        });
        const response = await app.request(uri, {
          method: "POST",
          headers: { authorization, "content-type": "application/json" },
          body,
        });
        expect(response.status).toBe(status);
        expect((await response.json()).retryable).toBe(retryable);
        expect((await state.connections.getById("mine-1"))?.grants).toEqual([
          { grantId: "0xabc", scopes: ["spotify.profile"] },
        ]);
      },
    );

    it("does not let another owner decline a request", async () => {
      const { app, state } = await sharedIngress();
      const scopeAccessRequest = {
        scopes: ["chatgpt.history"],
        requestedAt: new Date().toISOString(),
      };
      for (const id of ["mine-1", "theirs-1"])
        await state.connections.mutate(id, (record) => ({
          ...record,
          scopeAccessRequest,
        }));
      const deny = async (id: string) => {
        const uri = `${path}/${id}/scope-request/deny`;
        return app.request(uri, {
          method: "POST",
          headers: { authorization: await claim("POST", uri) },
        });
      };
      expect((await deny("theirs-1")).status).toBe(404);
      expect((await deny("unbound-1")).status).toBe(404);
      expect(
        (await state.connections.getById("theirs-1"))?.scopeAccessRequest,
      ).toEqual(scopeAccessRequest);
      expect((await deny("mine-1")).status).toBe(200);
      expect((await deny("mine-1")).status).toBe(409);
    });

    it("records what the owner reviewed and left out as not granted", async () => {
      const { app, state } = await sharedIngress();
      await state.connections.mutate("mine-1", (record) => ({
        ...record,
        scopeAccessRequest: {
          scopes: ["github.profile", "reddit.profile"],
          requestedAt: new Date().toISOString(),
        },
      }));
      const uri = `${path}/mine-1/approve`;
      const current = (await state.connections.getById("mine-1"))!.grants;
      const approve = async (reviewedScopes: unknown) => {
        const body = JSON.stringify({
          grants: [
            ...current,
            { grantId: "0xdef", scopes: ["github.profile"] },
          ],
          reviewedScopes,
        });
        return app.request(uri, {
          method: "POST",
          headers: {
            authorization: await buildWeb3SignedHeader({
              wallet: owner,
              aud: origin,
              method: "POST",
              uri,
              body: new TextEncoder().encode(body),
            }),
            "content-type": "application/json",
          },
          body,
        });
      };
      expect((await approve("github.profile")).status).toBe(400);
      const approved = await approve(["github.profile", "reddit.profile"]);
      expect(approved.status).toBe(200);
      const connection = await approved.json();
      expect(connection.scopeAccessRequest).toBeUndefined();
      expect(connection.scopeAccessDecision).toMatchObject({
        approvedScopes: ["github.profile"],
        deniedScopes: ["reddit.profile"],
      });
    });

    it("refuses an approval of a request that is no longer the open one", async () => {
      const { app, state } = await sharedIngress();
      const grants = [
        ...(await state.connections.getById("mine-1"))!.grants,
        { grantId: "0xdef", scopes: ["github.profile"] },
      ];
      const requestedAt = "2026-12-22T10:00:00.000Z";
      const decidedAt = "2026-12-22T10:01:00.000Z";
      await state.connections.mutate("mine-1", (record) => ({
        ...record,
        scopeAccessDecision: {
          decision: "denied",
          approvedScopes: [],
          deniedScopes: ["github.profile"],
          requestedAt,
          decidedAt,
        },
      }));
      const uri = `${path}/mine-1/approve`;
      const approve = async (seen: object) => {
        const body = JSON.stringify({ grants, ...seen });
        const authorization = await buildWeb3SignedHeader({
          wallet: owner,
          aud: origin,
          method: "POST",
          uri,
          body: new TextEncoder().encode(body),
        });
        const headers = { authorization, "content-type": "application/json" };
        return (await app.request(uri, { method: "POST", headers, body }))
          .status;
      };
      expect(await approve({ requestedAt: 1 })).toBe(400);
      expect(await approve({ decidedAt: 1 })).toBe(400);
      expect(await approve({ requestedAt })).toBe(409);
      expect(await approve({})).toBe(409);
      expect(await approve({ decidedAt: null })).toBe(409);
      expect(await approve({ decidedAt })).toBe(200);
      await state.connections.mutate("mine-1", (record) => ({
        ...record,
        scopeAccessRequest: { scopes: ["reddit.profile"], requestedAt },
      }));
      const seen = { requestedAt, reviewedScopes: ["reddit.profile"] };
      grants[1]!.scopes.push("reddit.profile");
      expect(await approve(seen)).toBe(200);
      const later = { scopes: ["x.y"], requestedAt: decidedAt };
      await state.connections.mutate("mine-1", (record) => ({
        ...record,
        scopeAccessRequest: later,
      }));
      const before = await state.connections.getById("mine-1");
      expect(await approve({ ...seen, reviewedScopes: ["x.y"] })).toBe(200);
      expect(await state.connections.getById("mine-1")).toEqual(before);
    });

    it("refuses a replacement that drops an existing grant", async () => {
      const { app, state, verifyGrants } = await sharedIngress();
      const uri = `${path}/mine-1/approve`;
      const body = JSON.stringify({
        grants: [{ grantId: "0xdef", scopes: ["chatgpt.conversations"] }],
      });
      const authorization = await buildWeb3SignedHeader({
        wallet: owner,
        aud: origin,
        method: "POST",
        uri,
        body: new TextEncoder().encode(body),
      });

      const response = await app.request(uri, {
        method: "POST",
        headers: {
          authorization,
          "content-type": "application/json",
        },
        body,
      });

      expect(response.status).toBe(400);
      expect((await state.connections.getById("mine-1"))?.grants).toEqual([
        { grantId: "0xabc", scopes: ["spotify.profile"] },
      ]);
      expect(verifyGrants).not.toHaveBeenCalled();
    });

    it("refuses an unsigned request and a long-lived claim", async () => {
      const { app } = await sharedIngress();

      expect((await app.request(path)).status).toBe(401);
      // The signer picks `exp`; an hour-long management claim is not honoured.
      const longLived = await app.request(path, {
        headers: { authorization: await claim("GET", path, 3600) },
      });
      expect(longLived.status).toBe(401);
    });

    it("answers a foreign, unbound or unknown connection identically", async () => {
      const { app, state } = await sharedIngress();

      const answers = [];
      for (const id of ["theirs-1", "unbound-1", "no-such-connection"]) {
        const uri = `${path}/${id}`;
        const response = await app.request(uri, {
          method: "DELETE",
          headers: { authorization: await claim("DELETE", uri) },
        });
        answers.push([response.status, await response.text()]);
      }

      // One answer for all three: which ids exist is not the caller's to learn.
      expect(new Set(answers.map(String)).size).toBe(1);
      expect(answers[0]?.[0]).toBe(404);
      expect((await state.connections.getById("theirs-1"))!.status).toBe(
        "approved",
      );
    });

    it("revokes the owner's own connection, and replaying the header changes nothing", async () => {
      const { app, state } = await sharedIngress();
      const uri = `${path}/mine-1`;
      const authorization = await claim("DELETE", uri);

      const revoked = await app.request(uri, {
        method: "DELETE",
        headers: { authorization },
      });

      expect(revoked.status).toBe(200);
      expect((await revoked.json()).status).toBe("revoked");
      const stored = (await state.connections.getById("mine-1"))!;
      expect(stored.status).toBe("revoked");
      // The refresh family goes with it, or the holder mints a fresh bearer.
      expect(stored.refreshTokenHash).toBeUndefined();

      const replayed = await app.request(uri, {
        method: "DELETE",
        headers: { authorization },
      });
      expect(replayed.status).toBe(200);
      expect((await state.connections.getById("mine-1"))!.revokedAt).toBe(
        stored.revokedAt,
      );
    });
  });
});
