import {
  McpOAuthAuthorizationError,
  McpOAuthConflictError,
  type McpOAuthTransactions,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  buildWeb3SignedHeader,
  createTestWallet,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import { describe, expect, it, vi } from "vitest";
import { createTeeMcpIngress } from "./tee-ingress.js";

const ORIGIN = "https://mcp-dev.vana.org";
const REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback";
const owner = createTestWallet(1);
const grants = [{ grantId: "0xabc", scopes: ["spotify.profile"] }];
const binding = { owner: owner.address, chainId: 14800 };
const connection = {
  id: "connection-1",
  displayName: "Claude",
  status: "approved",
  grants,
  createdAt: "2026-01-01T00:00:00.000Z",
};

function ingress(overrides: Partial<McpOAuthTransactions>) {
  const dispatch = vi.fn().mockResolvedValue(new Response("{}"));
  const app = createTeeMcpIngress({
    transactions: {
      getAuthorization: async () => ({
        status: "pending",
        connectionId: connection.id,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      }),
      getConnection: async () => ({ connection, binding }),
      clients: { create: async () => {}, getById: async () => null },
      ...overrides,
    } as McpOAuthTransactions,
    origin: ORIGIN,
    approvalUrl: "https://vana.example/mcp",
    allowedRedirectUris: [REDIRECT_URI],
    gateway: {} as never,
    verifyGrants: vi.fn(),
    registerGrantee: vi.fn(),
    dispatch,
  });
  return { app, dispatch };
}

const token = (grantType: string) => ({
  method: "POST",
  body: new URLSearchParams({
    grant_type: grantType,
    client_id: "claude",
    code: "the-code",
    code_verifier: "the-verifier",
    redirect_uri: REDIRECT_URI,
    refresh_token: "the-refresh-token",
  }).toString(),
});
const authorize = `/mcp/oauth/authorize?${new URLSearchParams({
  response_type: "code",
  client_id: "claude",
  redirect_uri: REDIRECT_URI,
  code_challenge: "challenge",
  code_challenge_method: "S256",
})}`;
const call = {
  method: "POST",
  headers: { authorization: "Bearer the-access-token" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call" }),
};
const outage = async () => {
  throw new Error("table timeout, the-refresh-token");
};

describe("TEE MCP ingress with shared sign-in state", () => {
  it("rejects JSON-RPC batches before dispatching any owner reads", async () => {
    const { app, dispatch } = ingress({
      resolve: vi.fn().mockResolvedValue({ connection, binding }),
    });
    const response = await app.request("/mcp", {
      ...call,
      body: JSON.stringify(
        [1, 2].map((id) => ({ jsonrpc: "2.0", id, method: "tools/call" })),
      ),
    });
    expect(response.status).toBe(400);
    expect(dispatch).not.toHaveBeenCalled();
  });

  it("sends authorize, token and bearer requests to the transactions", async () => {
    const pair = { accessToken: "a", refreshToken: "r", expiresIn: 42 };
    const createPending = vi.fn().mockResolvedValue({ authorizationId: "id" });
    const redeem = vi.fn().mockResolvedValue(pair);
    const refresh = vi.fn().mockResolvedValue(pair);
    const resolve = vi.fn().mockResolvedValue({ connection, binding });
    const { app, dispatch } = ingress({
      createPending,
      redeem,
      refresh,
      resolve,
    });

    const started = await app.request(authorize);
    expect(started.status).toBe(302);
    expect(started.headers.get("location")).toContain("mcp_authorization=id");
    expect(createPending.mock.calls[0]?.[0]).toMatchObject({
      clientId: "claude",
      redirectUri: REDIRECT_URI,
      codeChallenge: "challenge",
    });
    const answer = {
      access_token: "a",
      refresh_token: "r",
      expires_in: 42,
    };
    expect(
      await (
        await app.request("/mcp/oauth/token", token("authorization_code"))
      ).json(),
    ).toMatchObject(answer);
    expect(redeem).toHaveBeenCalledWith({
      authorizationCode: "the-code",
      codeVerifier: "the-verifier",
      clientId: "claude",
      redirectUri: REDIRECT_URI,
    });
    expect(
      await (
        await app.request("/mcp/oauth/token", token("refresh_token"))
      ).json(),
    ).toMatchObject(answer);
    expect(refresh).toHaveBeenCalledWith({
      refreshToken: "the-refresh-token",
      clientId: "claude",
    });
    expect((await app.request("/mcp", call)).status).toBe(200);
    expect(resolve).toHaveBeenCalledWith("the-access-token");
    expect(dispatch.mock.calls[0]?.slice(1)).toEqual([connection, binding]);
  });

  it("tells a refused token from state that cannot be reached", async () => {
    const refused = async () => {
      throw new McpOAuthAuthorizationError("invalid_grant", "No longer works");
    };
    const { app } = ingress({ refresh: refused, resolve: async () => null });
    const answer = await app.request(
      "/mcp/oauth/token",
      token("refresh_token"),
    );
    expect(answer.status).toBe(400);
    expect((await answer.json()).error).toBe("invalid_grant");
    expect((await app.request("/mcp", call)).status).toBe(401);

    const down = ingress({
      createPending: outage,
      redeem: outage,
      refresh: outage,
      resolve: outage,
    }).app;
    for (const response of [
      await down.request(authorize),
      await down.request("/mcp/oauth/token", token("authorization_code")),
      await down.request("/mcp/oauth/token", token("refresh_token")),
      await down.request("/mcp", call),
    ]) {
      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({
        error: "MCP request unavailable",
      });
    }
  });

  it("answers 409 when someone else approved or widened first", async () => {
    const lost = async () => {
      throw new McpOAuthConflictError("lost");
    };
    const { app } = ingress({ approve: lost, widen: lost });
    const approved = await app.request(
      "/v1/mcp/oauth/authorizations/id/approve",
      { method: "POST", body: JSON.stringify({ ...binding, grants }) },
    );
    expect(approved.status).toBe(409);

    const uri = "/v1/mcp/connections/connection-1/approve";
    const body = JSON.stringify({ grants });
    const widened = await app.request(uri, {
      method: "POST",
      headers: {
        authorization: await buildWeb3SignedHeader({
          wallet: owner,
          aud: ORIGIN,
          method: "POST",
          uri,
          body: new TextEncoder().encode(body),
        }),
      },
      body,
    });
    expect(widened.status).toBe(409);
  });
});
