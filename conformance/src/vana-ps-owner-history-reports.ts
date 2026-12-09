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
 * capture. Returns the token route's reply, or the earlier step that did not lead to a code: that step's reply is on
 * another route, so it is never returned where a token-route capture is expected.
 */
type Exchange =
  | { readonly step: "token"; readonly reply: PdppResponse }
  | { readonly step: "authorize" | "review" | "approve"; readonly reply: PdppResponse };

async function approveAndExchange(
  deps: OwnerHistoryDeps,
  clientId: string,
  details: readonly Json[]
): Promise<Exchange> {
  const owner = await deps.ownerToken();
  if (!owner) throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
  const state = randomBytes(24).toString("base64url");
  const opened = await pdppRequest(deps.baseUrl, "/pdpp/v1/authorize", {
    method: "POST",
    token: owner,
    headers: JSON_BODY,
    body: JSON.stringify({
      client_id: clientId,
      redirect_uri: deps.redirectUri,
      state,
      code_challenge: deps.pkce.challenge,
      code_challenge_method: "S256",
      client_display: { name: "pdpp-conformance-suite" },
      authorization_details: details,
    }),
  });
  const sessionId = object(opened.json).session_id;
  if (opened.status !== 201 || typeof sessionId !== "string") return { step: "authorize", reply: opened };
  const session = encodeURIComponent(sessionId);
  const reviewed = await pdppRequest(deps.baseUrl, `/pdpp/v1/authorize/${session}/review`, { token: owner });
  if (reviewed.status !== 200) return { step: "review", reply: reviewed };
  const review = object(reviewed.json);
  const digest = object(review.review ?? review.recovery).review_digest;
  const approved = await pdppRequest(deps.baseUrl, `/pdpp/v1/authorize/${session}/approve`, {
    method: "POST",
    token: owner,
    headers: JSON_BODY,
    body: JSON.stringify(typeof digest === "string" ? { review_digest: digest } : {}),
  });
  const redirect = object(approved.json).redirect_uri;
  const registered = URL.parse(deps.redirectUri);
  const callback = approved.status === 200 && typeof redirect === "string" ? URL.parse(redirect) : null;
  if (
    !callback ||
    !registered ||
    callback.origin !== registered.origin ||
    callback.pathname !== registered.pathname ||
    callback.searchParams.has("error") ||
    callback.searchParams.getAll("state").length !== 1 ||
    callback.searchParams.get("state") !== state
  ) return { step: "approve", reply: approved };
  const codes = callback.searchParams.getAll("code");
  const [code] = codes;
  if (codes.length !== 1 || !code) return { step: "approve", reply: approved };
  const reply = await pdppRequest(deps.baseUrl, "/pdpp/v1/token", {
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
  return { step: "token", reply };
}

/** The owner's approval did not lead to a code exchange: no token-route answer exists to decide on. */
function stepStop(exchange: Exchange): never {
  throw stop.fixture(
    "disposable-lifecycle-approval",
    `The owner's ${exchange.step} step answered ${exchange.reply.status} before any code exchange, so the token route was never asked`
  );
}

/** A token of the shape this server issues, drawn fresh: same prefix, same length, same character classes. */
function drawLookalike(sample: string): string {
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

/** A lookalike that equals no token the fixture has seen; a shape with too little random suffix stops. */
function lookalike(sample: string, issued: ReadonlySet<string>): string {
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const drawn = drawLookalike(sample);
    if (!issued.has(drawn)) return drawn;
  }
  throw stop.fixture("issued-token-shape", "An issued token whose shape leaves enough random characters to draw an unissued one");
}

/**
 * The fixture with `ownerHistory` and the two captured members. A request the captured issue cannot meet (other
 * than a public, continuous grant with the server's own lifetimes) goes to the fixture's ordinary issue unchanged.
 */
export function withOwnerHistory(base: OwnerLifecycleFixture, deps: OwnerHistoryDeps): OwnerLifecycleFixture {
  let lastIssued: string | undefined;
  const issuedTokens = new Set<string>();
  const remember = (access: unknown, refresh: unknown) => {
    if (typeof access === "string" && access.length > 0) {
      issuedTokens.add(access);
      lastIssued = access;
    }
    if (typeof refresh === "string" && refresh.length > 0) issuedTokens.add(refresh);
  };
  const decodedTokens = (replyBody: unknown) => {
    const tokens = object(replyBody);
    remember(tokens.access_token, tokens.refresh_token);
    return tokens;
  };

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
    if (!plain || client === undefined) {
      const ordinary = await base.issue(options);
      if (ordinary) {
        decodedTokens(ordinary.tokenResponseBody);
        remember(ordinary.accessToken, ordinary.refreshToken);
      }
      return ordinary;
    }

    const exchange = await approveAndExchange(deps, client, [deps.detail]);
    if (exchange.step !== "token") stepStop(exchange);
    const reply = exchange.reply;
    const token = decodedTokens(reply.json);
    const details: unknown[] = Array.isArray(token.authorization_details) ? token.authorization_details : [];
    const grant = object(object(details[0]).grant);
    const accessToken = token.access_token;
    if (reply.status !== 200 || typeof accessToken !== "string" || typeof grant.grant_id !== "string") return null;
    const inspection = object((await deps.introspect(accessToken))?.json);
    const expires = typeof grant.expires_at === "string" ? Date.parse(grant.expires_at) : Number.NaN;
    const tokenExpiresAt = typeof inspection.exp === "number" ? inspection.exp * 1000 : Number.NaN;
    if (inspection.active !== true || !Number.isFinite(tokenExpiresAt) || !Number.isFinite(expires))
      throw stop.fixture("disposable-lifecycle-expiry", "Independently observed grant and token expiry on the clocked server");
    deps.bindToken(accessToken, client);
    if (typeof token.refresh_token === "string") deps.bindToken(token.refresh_token, client);
    const issued: OwnerLifecycleGrant = {
      accessToken,
      clientId: client,
      expiresAt: expires,
      grantId: grant.grant_id,
      issuedGrant: grant,
      tokenExpiresAt,
      tokenResponseBody: reply.json,
      tokenRequest: reply.evidence.request,
      issuanceCapture: reply,
      ...(typeof token.refresh_token === "string" && { refreshToken: token.refresh_token }),
    };
    return issued;
  };

  // The lifecycle deployment's own ownerHistory (the ending row: read and the owner's ending route) stays; this adds
  // the authority members beside it.
  const prior = base.ownerHistory;
  const ownerHistory: OwnerLifecycleHistory = {
    captures: {
      endpoints: {
        ...prior?.captures?.endpoints,
        issuance: `${deps.baseUrl}/pdpp/v1/token`,
        introspection: `${deps.baseUrl}/pdpp/v1/introspect`,
        read: prior?.captures?.endpoints.read ?? `${deps.baseUrl}/v1/streams/${encodeURIComponent(deps.stream)}/records`,
      },
    },
    ...(deps.otherClientId !== undefined && { clients: [deps.clientId, deps.otherClientId] as const }),
    disableLifecycle: deps.disableToken,
    endingSurfaces: prior?.endingSurfaces ?? [],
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
    read: prior?.read ?? ((grant: LifecycleGrantFixture) =>
      requestCore(deps.baseUrl, `/v1/streams/${encodeURIComponent(deps.stream)}/records`, {
        token: grant.accessToken,
        query: { limit: "1" },
      })),
    securityEnd: () => {
      throw stop.control(
        "tokens.openOwnerLifecycle.ownerHistory.securityEnd",
        "An owner or operator route that ends a grant for security. The server has none."
      );
    },
    unknownToken: async () => {
      if (lastIssued === undefined)
        throw stop.fixture("issued-token-shape", "An issued token whose shape an unissued token can match");
      return lookalike(lastIssued, issuedTokens);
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
    recoverWithCapture: async (clientId, grants) => {
      const exchange = await approveAndExchange(deps, clientId, [{ type: LIFECYCLE_RECOVERY_TYPE, grant_ids: [...grants] }]);
      if (exchange.step !== "token") stepStop(exchange);
      decodedTokens(exchange.reply.json);
      return exchange.reply;
    },
  };
}
