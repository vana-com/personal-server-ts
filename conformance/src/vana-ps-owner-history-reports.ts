// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// `tokens.openOwnerLifecycle().ownerHistory`: the members the authority cases (7-1739-2, 7.22-9b) use, each read
// from the server's ordinary routes and returned exactly as the server answered.
//
// Supplied (ordinary routes):
//   - issue, with the token response captured on the wire as `issuanceCapture` (POST /pdpp/v1/token)
//   - recoverWithCapture: the owner's recovery approval and the code exchange, captured (POST /pdpp/v1/token)
//   - introspect: the server's owner-authenticated token inspection (POST /pdpp/v1/introspect)
//   - read: the ordinary records read (GET /v1/streams/<stream>/records)
//   - disableLifecycle: the owner's route that disables a grant's tokens (POST /pdpp/v1/owner/lifecycle/disable-tokens)
//   - unknownToken: a token of the shape this server issues that it never issued
//   - clients: the two ordinary clients the launcher registered, when the target names a second one
// Not supplied (each stops with the control named): instruction and view("erasure"|...) and securityEnd. The server's
// owner routes answer in the product's own wire shape (GET /pdpp/v1/grants, `lifecycle.erasure`), not the suite's
// `{ grantId, instruction, firstReturnedAt, reports }` and `{ grants: [{ grantId, stage, ... }] }`; the suite compares
// each reply with the bytes on the wire, so a reply rebuilt into another shape cannot serve. No route ends a grant for
// security (packages/core/src/pdpp/lifecycle.ts securityRevoke is reached by no route).

import { randomBytes } from "node:crypto";
import type {
  LifecycleGrantFixture,
  OwnerLifecycleFixture,
  OwnerLifecycleHistory,
  PdppResponse,
} from "@pdpp/conformance-suite";
import { pdppRequest, requestCore, stop } from "@pdpp/conformance-suite";

type OwnerLifecycleGrant = NonNullable<Awaited<ReturnType<OwnerLifecycleFixture["issue"]>>>;
type Json = Record<string, unknown>;
const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};

const FORM = { "content-type": "application/x-www-form-urlencoded" } as const;
const JSON_BODY = { "content-type": "application/json" } as const;
const LIFECYCLE_RECOVERY_TYPE = "https://pdpp.dev/grant-lifecycle";

export interface OwnerHistoryDeps {
  readonly baseUrl: string;
  readonly clientId: string;
  readonly otherClientId?: string;
  readonly redirectUri: string;
  readonly stream: string;
  readonly detail: Readonly<Record<string, unknown>>;
  readonly pkce: { readonly verifier: string; readonly challenge: string };
  /** Read at each use: a restart gives the server a new boot credential. */
  readonly ownerToken: () => Promise<string | null>;
  readonly introspect: (token: string) => Promise<PdppResponse | null>;
  readonly disableToken: (token: string) => Promise<void>;
  readonly bindToken: (token: string, client: string) => void;
}

/**
 * The owner's authorize, review and approval, then the code exchange, every step through the suite's own HTTP
 * capture. Returns the last reply the server gave: the token response, or the step that refused.
 */
async function approveAndExchange(
  deps: OwnerHistoryDeps,
  clientId: string,
  details: readonly Json[]
): Promise<PdppResponse> {
  const owner = await deps.ownerToken();
  if (!owner) throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
  const opened = await pdppRequest(deps.baseUrl, "/pdpp/v1/authorize", {
    method: "POST",
    token: owner,
    headers: JSON_BODY,
    body: JSON.stringify({
      client_id: clientId,
      redirect_uri: deps.redirectUri,
      code_challenge: deps.pkce.challenge,
      code_challenge_method: "S256",
      client_display: { name: "pdpp-conformance-suite" },
      authorization_details: details,
    }),
  });
  const sessionId = object(opened.json).session_id;
  if (opened.status !== 201 || typeof sessionId !== "string") return opened;
  const session = encodeURIComponent(sessionId);
  const reviewed = await pdppRequest(deps.baseUrl, `/pdpp/v1/authorize/${session}/review`, { token: owner });
  if (reviewed.status !== 200) return reviewed;
  const review = object(reviewed.json);
  const digest = object(review.review ?? review.recovery).review_digest;
  const approved = await pdppRequest(deps.baseUrl, `/pdpp/v1/authorize/${session}/approve`, {
    method: "POST",
    token: owner,
    headers: JSON_BODY,
    body: JSON.stringify(typeof digest === "string" ? { review_digest: digest } : {}),
  });
  const redirect = object(approved.json).redirect_uri;
  const code = approved.status === 200 && typeof redirect === "string" ? new URL(redirect).searchParams.get("code") : null;
  if (!code) return approved;
  return await pdppRequest(deps.baseUrl, "/pdpp/v1/token", {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: clientId,
      redirect_uri: deps.redirectUri,
      code_verifier: deps.pkce.verifier,
    }).toString(),
  });
}

/** A token of the shape this server issues, drawn fresh: same prefix, same length, same character classes. */
function lookalike(sample: string): string {
  const pools = { lower: "abcdefghijklmnopqrstuvwxyz", upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", digit: "0123456789" };
  const keep = Math.max(sample.lastIndexOf("_"), sample.lastIndexOf(".")) + 1;
  const bytes = randomBytes(sample.length);
  return [...sample]
    .map((char, index) => {
      if (index < keep) return char;
      const pool = /[a-z]/u.test(char) ? pools.lower : /[A-Z]/u.test(char) ? pools.upper : /\d/u.test(char) ? pools.digit : undefined;
      return pool ? pool[(bytes[index] ?? 0) % pool.length] : char;
    })
    .join("");
}

/**
 * The fixture with `ownerHistory` and the two captured members. A request the captured issue cannot meet (other
 * than a public, continuous grant with the server's own lifetimes) goes to the fixture's ordinary issue unchanged.
 */
export function withOwnerHistory(base: OwnerLifecycleFixture, deps: OwnerHistoryDeps): OwnerLifecycleFixture {
  let lastIssued: string | undefined;

  const issue: OwnerLifecycleFixture["issue"] = async (options) => {
    const plain =
      options.clientAuthentication !== "confidential" &&
      options.accessMode !== "single_use" &&
      options.expiresAt === undefined &&
      options.tokenExpiresAt === undefined &&
      options.retentionDays === undefined &&
      options.fields === undefined &&
      options.refresh === undefined &&
      options.ownerId === undefined;
    const client = options.client === undefined || options.client === deps.clientId
      ? deps.clientId
      : options.client === deps.otherClientId ? deps.otherClientId : undefined;
    if (!plain || client === undefined) return await base.issue(options);

    const reply = await approveAndExchange(deps, client, [deps.detail]);
    const token = object(reply.json);
    const details: unknown[] = Array.isArray(token.authorization_details) ? token.authorization_details : [];
    const grant = object(object(details[0]).grant);
    const accessToken = token.access_token;
    if (reply.status !== 200 || typeof accessToken !== "string" || typeof grant.grant_id !== "string") return null;
    const inspection = object((await deps.introspect(accessToken))?.json);
    const expires = typeof grant.expires_at === "string" ? Date.parse(grant.expires_at) : Number.NaN;
    if (inspection.active !== true || typeof inspection.exp !== "number" || !Number.isFinite(expires))
      throw stop.fixture("disposable-lifecycle-expiry", "Independently observed grant and token expiry on the clocked server");
    deps.bindToken(accessToken, client);
    if (typeof token.refresh_token === "string") deps.bindToken(token.refresh_token, client);
    lastIssued = accessToken;
    const issued: OwnerLifecycleGrant = {
      accessToken,
      clientId: client,
      expiresAt: expires,
      grantId: grant.grant_id,
      issuedGrant: grant,
      tokenExpiresAt: inspection.exp * 1000,
      tokenResponseBody: reply.json,
      tokenRequest: reply.evidence.request,
      issuanceCapture: reply,
      ...(typeof token.refresh_token === "string" && { refreshToken: token.refresh_token }),
    };
    return issued;
  };

  const ownerHistory: OwnerLifecycleHistory = {
    captures: {
      endpoints: {
        issuance: `${deps.baseUrl}/pdpp/v1/token`,
        introspection: `${deps.baseUrl}/pdpp/v1/introspect`,
        read: `${deps.baseUrl}/v1/streams/${encodeURIComponent(deps.stream)}/records`,
      },
    },
    ...(deps.otherClientId !== undefined && { clients: [deps.clientId, deps.otherClientId] as const }),
    disableLifecycle: deps.disableToken,
    endingSurfaces: [],
    instruction: () => {
      throw stop.control(
        "tokens.openOwnerLifecycle.ownerHistory.instruction",
        "A readback of the stored erasure instruction and its report ledger. The server's owner routes answer in the product's own shape (GET /pdpp/v1/grants, lifecycle.erasure) and none returns the instruction with its acceptance, first-return and report times as stored."
      );
    },
    introspect: async (token) => {
      const reply = await deps.introspect(token);
      if (!reply) throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
      return reply;
    },
    read: (grant: LifecycleGrantFixture) =>
      requestCore(deps.baseUrl, `/v1/streams/${encodeURIComponent(deps.stream)}/records`, {
        token: grant.accessToken,
        query: { limit: "1" },
      }),
    securityEnd: () => {
      throw stop.control(
        "tokens.openOwnerLifecycle.ownerHistory.securityEnd",
        "An owner or operator route that ends a grant for security. The server has none."
      );
    },
    unknownToken: async () => {
      if (lastIssued === undefined)
        throw stop.fixture("issued-token-shape", "An issued token whose shape an unissued token can match");
      return lookalike(lastIssued);
    },
    view: (view) => {
      throw stop.control(
        `tokens.openOwnerLifecycle.ownerHistory.view.${view}`,
        "The owner's own display of this history in the suite's grant rows. The server's owner routes answer in the product's own shape."
      );
    },
  };

  return {
    ...base,
    issue,
    ownerHistory,
    recoverWithCapture: (clientId, grants) =>
      approveAndExchange(deps, clientId, [{ type: LIFECYCLE_RECOVERY_TYPE, grant_ids: [...grants] }]),
  };
}
