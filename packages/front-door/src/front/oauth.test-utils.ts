import {
  auth,
  type OAuthClientProvider,
} from "@modelcontextprotocol/sdk/client/auth.js";
import type {
  OAuthClientInformationMixed,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import type { privateKeyToAccount } from "viem/accounts";
import { expect } from "vitest";
import {
  gatewayConfig,
  signedGrant,
} from "../../../server/src/mcp/signed-grants.test-utils.js";
import type { FakeGateway } from "./gateway.test-utils.js";

export const redirectUri = "https://claude.ai/api/mcp/auth_callback";
export const origin = "https://mcp.example.org";
export const settings = {
  origin,
  approvalUrl: "https://approval.example/mcp",
  allowedRedirectUris: [redirectUri],
  gatewayConfig,
  gatewayUrl: "https://gateway.example",
  storageUrl: "https://storage.example",
  tokenSha256: "ab".repeat(32),
  minimumEra: 1,
  spare: 2,
};

/** The header an owner signs for one management request. */
export async function ownerHeader(
  owner: ReturnType<typeof privateKeyToAccount>,
  url: string,
  method: string,
  body?: string,
) {
  const { origin: aud, pathname: uri } = new URL(url);
  const iat = Math.floor(Date.now() / 1000);
  return buildWeb3SignedHeader({
    signMessage: (message) => owner.signMessage({ message }),
    aud,
    method,
    uri,
    iat,
    exp: iat + 60,
    body: body ? new TextEncoder().encode(body) : undefined,
  });
}

export async function signIn(
  fetchFn: typeof fetch,
  gateway: FakeGateway,
  owner: ReturnType<typeof privateKeyToAccount>,
  scopes = ["github.profile"],
  expiresAt = 0n,
  serverOrigin = origin,
  callback = redirectUri,
  savedClient?: OAuthClientInformationMixed,
) {
  let client = savedClient;
  let pair: OAuthTokens | undefined;
  let verifier: string;
  let location!: URL;
  const provider: OAuthClientProvider = {
    redirectUrl: callback,
    clientMetadata: {
      redirect_uris: [callback],
      client_name: "client-marker",
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    },
    clientInformation: () => client,
    saveClientInformation: (c) => {
      client = c;
    },
    invalidateCredentials: (scope) => {
      if (scope === "all" || scope === "client") client = undefined;
      if (scope === "all" || scope === "tokens") pair = undefined;
    },
    tokens: () => pair,
    saveTokens: (p) => {
      pair = p;
    },
    redirectToAuthorization: (url) => {
      location = url;
    },
    saveCodeVerifier: (v) => {
      verifier = v;
    },
    codeVerifier: () => verifier,
  };
  const params = { serverUrl: serverOrigin + "/mcp", fetchFn };
  expect(await auth(provider, params)).toBe("REDIRECT");
  const started = await fetchFn(location, { redirect: "manual" });
  expect(started.status).toBe(302);
  const id = new URL(started.headers.get("location")!).searchParams.get(
    "mcp_authorization",
  );
  const path = serverOrigin + "/v1/mcp/oauth/authorizations/" + id;
  const consent = await fetchFn(path);
  expect(consent.status).toBe(200);
  const { connectionId, granteeAddress } = await consent.json();
  const builder = gateway.builders.get(granteeAddress.toLowerCase())!;
  const grants = [];
  for (const scope of scopes) {
    const grant = await signedGrant(
      gateway.grants.size + 1,
      owner,
      builder,
      [scope],
      expiresAt,
    );
    gateway.grants.set(grant.id, grant);
    grants.push({ grantId: grant.id, scopes: [scope] });
  }
  const body = JSON.stringify({
    owner: owner.address,
    chainId: gatewayConfig.chainId,
    grants,
  });
  // No grant names the owner, so an approval without one is signed.
  const authorization = scopes.length
    ? undefined
    : await ownerHeader(owner, path + "/approve", "POST", body);
  const approved = await fetchFn(path + "/approve", {
    method: "POST",
    body,
    ...(authorization ? { headers: { authorization } } : {}),
  });
  expect(approved.status).toBe(200);
  const code = new URL((await approved.json()).redirectTo).searchParams.get(
    "code",
  )!;
  expect(await auth(provider, { ...params, authorizationCode: code })).toBe(
    "AUTHORIZED",
  );
  const token = pair!.access_token;
  return {
    provider,
    connectionId,
    token,
    grants,
    call: (scope = "github.profile") =>
      fetchFn(serverOrigin + "/mcp", {
        method: "POST",
        headers: {
          authorization: "Bearer " + token,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "read_scope", arguments: { scope } },
        }),
      }),
    refresh: () =>
      fetchFn(serverOrigin + "/mcp/oauth/token", {
        method: "POST",
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client!.client_id,
          refresh_token: pair!.refresh_token!,
        }),
      }),
  };
}
