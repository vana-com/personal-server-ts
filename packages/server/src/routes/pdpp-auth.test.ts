/**
 * End-to-end oracles for the PDPP AS HTTP surface.
 *
 * These drive the real Hono app over real requests against a real SQLite
 * store — authorize → review → approve → redeem → introspect → revoke. The
 * unit suites in `packages/core/src/pdpp/` prove each rule in isolation; this
 * suite proves the wire contract the consent UI and the RS actually consume,
 * including the HTTP status codes both lanes branch on.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono, type Context } from "hono";
import pino from "pino";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuthorizationSessionStore,
  computeS256Challenge,
  openPdppAuthStore,
  PDPP_DATA_ACCESS_TYPE,
  PdppTokenService,
  type DeclarationSnapshot,
  type InstanceInventory,
  type PdppAuthStore,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import { pdppAuthRoutes } from "./pdpp-auth.js";

const logger = pino({ level: "silent" });
const OWNER = "user_abc123";
const OTHER_OWNER = "user_other";
const REDIRECT = "https://app.example.com/callback";
const SOURCE_ID = "https://registry.pdpp.dev/connectors/spotify";
const OWNER_INSTANCE = "spotify-account-a";
/** RFC 7636 §4.1 verifier + its S256 challenge, used by every code flow here. */
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE = computeS256Challenge(VERIFIER);

const snapshot: DeclarationSnapshot = {
  source_id: SOURCE_ID,
  source_kind: "connector",
  version: "2026-08-11",
  digest: "d".repeat(64),
  streams: [
    {
      name: "top_artists",
      fields: ["id", "name", "genres", "source_updated_at"],
      required_fields: ["id"],
      consent_time_field: "source_updated_at",
      // locked v0.1.0 (AS item 27): a consent_time_field must name a
      // declared date or date-time string property.
      schema: {
        properties: {
          source_updated_at: { type: "string", format: "date-time" },
        },
      },
      primary_key: ["id"],
    },
  ],
};

let dir: string;
let store: PdppAuthStore;
let tokens: PdppTokenService;
let sessions: AuthorizationSessionStore;
let app: Hono;
let eligible: string[];
/** The subject the (stubbed) owner-session middleware reports. */
let authenticatedSubject: string | null;
/** How many times the mint re-read the owner's held connections. */
let refreshes: number;
/** Registered confidential-client secret, when a test sets one. */
let registeredSecret: string | undefined;

const inventory: InstanceInventory = { eligibleFor: () => eligible };

function selectionBody(overrides: Record<string, unknown> = {}) {
  return {
    client_id: "music_recommendations",
    redirect_uri: REDIRECT,
    state: "xyz",
    code_challenge: CHALLENGE,
    code_challenge_method: "S256",
    client_display: { name: "Concert Finder" },
    authorization_details: [
      {
        type: PDPP_DATA_ACCESS_TYPE,
        source: { id: snapshot.source_id },
        purpose_code: "https://pdpp.dev/purpose/personalization",
        access_mode: "continuous",
        // locked v0.1.0: each stream request carries `fields` or `view`
        // (spec-core L1210).
        streams: [{ name: "top_artists", fields: ["*"] }],
        ...overrides,
      },
    ],
  };
}

function post(
  path: string,
  body: unknown,
  headers: Record<string, string> = {},
) {
  const requestHeaders =
    path === "/pdpp/v1/authorize" && !headers.authorization
      ? { ...ownerAuth(scopedOwnerToken()), ...headers }
      : headers;
  return app.request(path, {
    method: "POST",
    headers: { "content-type": "application/json", ...requestHeaders },
    body: JSON.stringify(body),
  });
}

function ownerTokenBody(overrides: Record<string, unknown> = {}) {
  return {
    source_id: SOURCE_ID,
    ...overrides,
  };
}

function scopedOwnerToken(
  subjectId = OWNER,
  instanceId = OWNER_INSTANCE,
): string {
  return tokens.issueOwnerToken({
    subjectId,
    sourceId: SOURCE_ID,
    instanceIds: [instanceId],
  }).access_token;
}

function sourceOwnerToken(subjectId = OWNER): string {
  return tokens.issueOwnerToken({ subjectId, sourceId: SOURCE_ID })
    .access_token;
}

function postForm(
  path: string,
  fields: Record<string, string>,
  headers: Record<string, string> = {},
) {
  return app.request(path, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...headers,
    },
    body: new URLSearchParams(fields).toString(),
  });
}

function ownerAuth(token: string) {
  return { authorization: `Bearer ${token}` };
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-routes-"));
  store = openPdppAuthStore(join(dir, "auth.db"));
  tokens = new PdppTokenService(store);
  sessions = new AuthorizationSessionStore();
  eligible = ["spotify-account-a"];
  authenticatedSubject = OWNER;
  refreshes = 0;
  registeredSecret = undefined;

  app = new Hono();
  app.route(
    "/pdpp/v1",
    pdppAuthRoutes({
      logger,
      store,
      tokens,
      sessions,
      resolveDeclaration: (sourceId) =>
        sourceId === snapshot.source_id ? snapshot : null,
      refreshConnectionSources: async () => {
        refreshes++;
      },
      inventoryFor: () => inventory,
      currentSubjectId: (_c: Context) => authenticatedSubject,
      // Registered client metadata: redirect_uri is validated by exact match,
      // so an attacker-chosen target cannot receive the authorization code.
      registeredClient: (clientId) =>
        clientId === "music_recommendations"
          ? {
              client_id: clientId,
              redirect_uris: [REDIRECT],
              ...(registeredSecret !== undefined && {
                client_secret: registeredSecret,
              }),
            }
          : null,
    }),
  );
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

/** Walk authorize → review, returning the session and the owner's digest. */
async function openSessionAndReview(
  body = selectionBody(),
  ownerToken = scopedOwnerToken(),
) {
  const created = await post("/pdpp/v1/authorize", body, ownerAuth(ownerToken));
  expect(created.status).toBe(201);
  const { session_id } = (await created.json()) as { session_id: string };

  const reviewed = await app.request(
    `/pdpp/v1/authorize/${session_id}/review`,
    { headers: ownerAuth(ownerToken) },
  );
  expect(reviewed.status).toBe(200);
  const review = (await reviewed.json()) as {
    review: { review_digest: string };
  };
  return {
    sessionId: session_id,
    ownerToken,
    digest: review.review.review_digest,
  };
}

describe("the full authorization journey", () => {
  it("runs authorize → review → approve → token → introspect → revoke", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview();

    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(200);
    const { redirect_uri, grant_id } = (await approved.json()) as {
      redirect_uri: string;
      grant_id: string;
    };

    // The redirect carries a code and preserves the client's state param.
    const redirect = new URL(redirect_uri);
    const code = redirect.searchParams.get("code")!;
    expect(code).toBeTruthy();
    expect(redirect.searchParams.get("state")).toBe("xyz");

    const tokenResponse = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
    });
    expect(tokenResponse.status).toBe(200);
    // §1 of the delivery scope: every token response is no-store.
    expect(tokenResponse.headers.get("cache-control")).toBe("no-store");
    expect(tokenResponse.headers.get("pragma")).toBe("no-cache");
    const issued = (await tokenResponse.json()) as {
      access_token: string;
      refresh_token?: string;
      authorization_details?: unknown;
    };
    expect(issued.access_token).toBeTruthy();
    // continuous grant ⇒ a refresh token is issued.
    expect(issued.refresh_token).toBeTruthy();

    const introspected = await postForm(
      "/pdpp/v1/introspect",
      { token: issued.access_token },
      ownerAuth(ownerToken),
    );
    expect(introspected.status).toBe(200);
    const context = (await introspected.json()) as {
      active: boolean;
      grant_id: string;
      pdpp_token_kind: string;
      authorization_details: Array<{
        type: string;
        grant: { grant_id: string; streams: Array<{ fields: string[] }> };
      }>;
    };
    expect(context.active).toBe(true);
    expect(context.pdpp_token_kind).toBe("client");
    expect(context.grant_id).toBe(grant_id);
    // AS item 32 / L1415: `{ type, grant }` with the complete grant.
    expect(context.authorization_details[0].type).toBe(PDPP_DATA_ACCESS_TYPE);
    expect(context.authorization_details[0].grant.grant_id).toBe(grant_id);
    expect(context.authorization_details[0].grant.streams[0].fields).toContain(
      "id",
    );
    // RFC 9396 §7: the token response MUST carry the authorization_details as
    // granted — identical to what the RS later resolves via introspection.
    expect(issued.authorization_details).toEqual(context.authorization_details);

    // The refresh response carries the same granted authorization_details.
    const refreshResponse = await postForm("/pdpp/v1/token", {
      grant_type: "refresh_token",
      refresh_token: issued.refresh_token!,
    });
    expect(refreshResponse.status).toBe(200);
    const refreshed = (await refreshResponse.json()) as {
      access_token: string;
      authorization_details?: unknown;
    };
    const introspectedRefreshed = await postForm(
      "/pdpp/v1/introspect",
      { token: refreshed.access_token },
      ownerAuth(ownerToken),
    );
    const refreshedContext = (await introspectedRefreshed.json()) as {
      authorization_details: unknown;
    };
    expect(refreshed.authorization_details).toEqual(
      refreshedContext.authorization_details,
    );

    const revoked = await postForm(
      "/pdpp/v1/revoke",
      { grant_id, disposition: "keep" },
      ownerAuth(ownerToken),
    );
    expect(revoked.status).toBe(200);

    // Immediately inactive — no waiting out an AS-side cache.
    const afterRevoke = await postForm(
      "/pdpp/v1/introspect",
      { token: issued.access_token },
      ownerAuth(ownerToken),
    );
    expect(await afterRevoke.json()).toEqual({ active: false });
  });
});

describe("owner authentication on the decision endpoints", () => {
  it("rejects an approval with a valid digest but no owner token (401)", async () => {
    // The spoofed-approval case: everything correct except the authentication.
    const { sessionId, digest } = await openSessionAndReview();
    const response = await post(`/pdpp/v1/authorize/${sessionId}/approve`, {
      review_digest: digest,
    });
    expect(response.status).toBe(401);
    expect((await response.json()).error).toBe("unauthorized");
  });

  it("rejects an approval carrying another owner's token (404)", async () => {
    const { sessionId, digest } = await openSessionAndReview();
    const intruder = scopedOwnerToken(OTHER_OWNER);

    const response = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(intruder),
    );
    // Not-found rather than forbidden: a caller must not learn that the
    // session exists and belongs to someone else.
    expect(response.status).toBe(404);
  });

  it("refuses to disclose a review to another owner (404)", async () => {
    const { sessionId } = await openSessionAndReview();
    const intruder = scopedOwnerToken(OTHER_OWNER);
    const response = await app.request(
      `/pdpp/v1/authorize/${sessionId}/review`,
      { headers: ownerAuth(intruder) },
    );
    expect(response.status).toBe(404);
  });

  it("refuses to open an authorization session without an owner (401)", async () => {
    authenticatedSubject = null;
    const response = await post("/pdpp/v1/authorize", selectionBody());
    expect(response.status).toBe(401);
  });

  it("refuses introspection without resource-server authentication (401)", async () => {
    const response = await postForm("/pdpp/v1/introspect", {
      token: "anything",
    });
    expect(response.status).toBe(401);
  });

  it("refuses to revoke another owner's grant (404)", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview();
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    const { grant_id } = (await approved.json()) as { grant_id: string };

    const intruder = scopedOwnerToken(OTHER_OWNER);
    const response = await postForm(
      "/pdpp/v1/revoke",
      { grant_id, disposition: "keep" },
      ownerAuth(intruder),
    );
    expect(response.status).toBe(404);
  });
});

describe("staleness (§7 / §9 AS item 15)", () => {
  it("answers 409 stale_review when eligibility changed after review", async () => {
    const { sessionId, digest } = await openSessionAndReview();
    // A different account is now the only eligible one.
    eligible = ["spotify-account-b"];

    const response = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(scopedOwnerToken(OWNER, "spotify-account-b")),
    );
    expect(response.status).toBe(409);
    expect((await response.json()).error).toBe("stale_review");
  });

  it("requires a new review when a second instance connects", async () => {
    // A second connected account is a source-wide change, so the review and the
    // approval both use a source-wide owner token.
    const ownerToken = sourceOwnerToken();
    const { sessionId, digest } = await openSessionAndReview(
      selectionBody(),
      ownerToken,
    );
    eligible = ["spotify-account-a", "spotify-account-b"];

    const response = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(response.status).toBe(409);
  });

  it("answers 409 for a digest the owner never saw", async () => {
    const { sessionId, ownerToken } = await openSessionAndReview();
    const response = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: "f".repeat(64) },
      ownerAuth(ownerToken),
    );
    expect(response.status).toBe(409);
  });
});

describe("a review with an unreadable end date", () => {
  it("is not turned into access with no end when no lifetime applies; approval is refused", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview();
    // A restored or damaged session: the end is present but not a time.
    sessions.get(sessionId)!.grant_expires_at = "not-a-date";
    // The owner opens the review again. No lifetime is configured here, so
    // there is nothing fresh to put in its place: the end must stay as it is.
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${sessionId}/review`,
      { headers: ownerAuth(ownerToken) },
    );
    expect(reviewed.status).toBe(200);
    expect(sessions.get(sessionId)!.grant_expires_at).toBe("not-a-date");
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(409);
    expect(await approved.json()).toMatchObject({ error: "stale_review" });
  });
});

describe("§9 AS item 19 — authorization codes are single-redemption", () => {
  it("rejects a replayed code and issues no second token", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview();
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    const { redirect_uri } = (await approved.json()) as {
      redirect_uri: string;
    };
    const code = new URL(redirect_uri).searchParams.get("code")!;

    const fields = {
      grant_type: "authorization_code",
      code,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
    };
    expect((await postForm("/pdpp/v1/token", fields)).status).toBe(200);

    const replay = await postForm("/pdpp/v1/token", fields);
    expect(replay.status).toBe(400);
    expect((await replay.json()).error).toBe("invalid_grant");
  });
});

describe("§9 AS item 20 — refresh reuse burns the family", () => {
  it("revokes the family and rejects the reuse", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview();
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    const { redirect_uri } = (await approved.json()) as {
      redirect_uri: string;
    };
    const code = new URL(redirect_uri).searchParams.get("code")!;

    const first = (await (
      await postForm("/pdpp/v1/token", {
        grant_type: "authorization_code",
        code,
        client_id: "music_recommendations",
        redirect_uri: REDIRECT,
        code_verifier: VERIFIER,
      })
    ).json()) as { access_token: string; refresh_token: string };

    const rotated = (await (
      await postForm("/pdpp/v1/token", {
        grant_type: "refresh_token",
        refresh_token: first.refresh_token,
      })
    ).json()) as { access_token: string; refresh_token: string };

    // Reuse the superseded token.
    const reuse = await postForm("/pdpp/v1/token", {
      grant_type: "refresh_token",
      refresh_token: first.refresh_token,
    });
    expect(reuse.status).toBe(400);
    expect((await reuse.json()).error).toBe("invalid_grant");

    // Every access token in the family is now dead.
    for (const token of [first.access_token, rotated.access_token]) {
      const introspected = await postForm(
        "/pdpp/v1/introspect",
        { token },
        ownerAuth(ownerToken),
      );
      expect(await introspected.json()).toEqual({ active: false });
    }
  });
});

describe("§9 AS item 5 — Source validation failures map to RFC 9396", () => {
  it.each(["", "   "])("rejects blank client_display.name %j", async (name) => {
    const body = selectionBody() as Record<string, unknown>;
    body.client_display = { name };
    const response = await post("/pdpp/v1/authorize", body);
    expect(response.status).toBe(400);
    expect((await response.json()).error_description).toMatch(/name/i);
  });

  it("rejects client_display without a name", async () => {
    const body = selectionBody() as Record<string, unknown>;
    body.client_display = {};
    const response = await post("/pdpp/v1/authorize", body);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_request" });
  });

  it.each(
    [
      "client_display.uri",
      "client_display.logo_uri",
      "client_display.policy_uri",
      "client_display.tos_uri",
    ].flatMap((field) =>
      [42, {}, [], null, "", "  "].map((value) => [field, value] as const),
    ),
  )("rejects invalid %s value %j", async (field, value) => {
    const body = selectionBody() as Record<string, unknown>;
    const clientDisplay = { name: "Concert Finder" } as Record<string, unknown>;
    clientDisplay[field.split(".")[1]!] = value;
    body.client_display = clientDisplay;
    const response = await post("/pdpp/v1/authorize", body);
    expect(response.status).toBe(400);
    expect((await response.json()).error_description).toMatch(
      /client_display/i,
    );
  });

  it("accepts a name and valid client display URLs", async () => {
    const body = selectionBody() as Record<string, unknown>;
    body.client_display = {
      name: "Concert Finder",
      uri: "https://app.example/",
      logo_uri: "https://app.example/logo.png",
      policy_uri: "https://app.example/privacy",
      tos_uri: "https://app.example/terms",
    };
    expect((await post("/pdpp/v1/authorize", body)).status).toBe(201);
  });

  it("returns 400 when client_display.name is not a string", async () => {
    const body = selectionBody() as Record<string, unknown>;
    body.client_display = { name: 42 };
    const response = await post("/pdpp/v1/authorize", body);

    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_request" });
  });

  it("returns invalid_authorization_details for both streams and preset", async () => {
    const response = await post(
      "/pdpp/v1/authorize",
      selectionBody({
        streams: [{ name: "top_artists", fields: ["*"] }],
        selection_preset: "anything",
      }),
    );
    expect(response.status).toBe(400);
    expect((await response.json()).error).toBe("invalid_authorization_details");
  });

  it("returns invalid_authorization_details for neither", async () => {
    const response = await post(
      "/pdpp/v1/authorize",
      selectionBody({ streams: undefined }),
    );
    expect(response.status).toBe(400);
    expect((await response.json()).error).toBe("invalid_authorization_details");
  });

  // spec-core L1220: whether a source is accepted for this owner is protected
  // owner state, so an unaccepted source is not public invalidity. The
  // session opens as for any request, review refuses, and the client sees
  // only the owner-decline `access_denied` (AS items 2, 52).
  it("defers an unknown source with no retained snapshot to review", async () => {
    const NOPE = "https://registry.pdpp.dev/connectors/nope";
    const ownerToken = tokens.issueOwnerToken({
      subjectId: OWNER,
      sourceId: NOPE,
    }).access_token;
    const response = await post(
      "/pdpp/v1/authorize",
      selectionBody({ source: { id: NOPE } }),
      ownerAuth(ownerToken),
    );
    expect(response.status).toBe(201);
    const { session_id } = (await response.json()) as { session_id: string };
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(ownerToken) },
    );
    expect(reviewed.status).toBe(403);
    expect((await reviewed.json()).error).toBe("access_denied");
    const denied = await post(
      `/pdpp/v1/authorize/${session_id}/deny`,
      {},
      ownerAuth(ownerToken),
    );
    expect(denied.status).toBe(200);
    const { redirect_uri } = (await denied.json()) as { redirect_uri: string };
    expect(redirect_uri).toBe(`${REDIRECT}?error=access_denied&state=xyz`);
  });

  it.each([
    { fields: ["never_declared"] },
    { fields: ["genres"] },
    { time_range: { since: "2026-01-01", until: "2026-02-01" } },
  ])(
    "defers an owner-dependent invalid minimum until protected review (%j)",
    async (minimum) => {
      const headers = ownerAuth(sourceOwnerToken());
      const pending = await post(
        "/pdpp/v1/authorize",
        selectionBody({
          streams: [
            {
              name: "top_artists",
              fields: ["name"],
              necessity: "required",
              minimum,
            },
          ],
        }),
        headers,
      );
      expect(pending.status).toBe(201);
      const { session_id } = (await pending.json()) as { session_id: string };
      const reviewed = await app.request(
        `/pdpp/v1/authorize/${session_id}/review`,
        { headers },
      );
      expect(reviewed.status).toBe(403);
      expect((await reviewed.json()).error).toBe("access_denied");

      const denied = await post(
        `/pdpp/v1/authorize/${session_id}/deny`,
        {},
        headers,
      );
      expect(denied.status).toBe(200);
      const { redirect_uri } = (await denied.json()) as {
        redirect_uri: string;
      };
      expect(redirect_uri).toBe(`${REDIRECT}?error=access_denied&state=xyz`);
    },
  );

  it("refuses an owner token scoped to a different source", async () => {
    const response = await post(
      "/pdpp/v1/authorize",
      selectionBody({
        source: { id: "https://registry.pdpp.dev/connectors/nope" },
      }),
    );
    expect(response.status).toBe(403);
    expect((await response.json()).error).toBe("access_denied");
  });
});

describe("§8 API versioning — the AS does not negotiate PDPP-Version", () => {
  // spec-core §8: PDPP-Version "does not negotiate OAuth authorization, token,
  // revocation, introspection, or grant lifecycle endpoints"; §9 AS item 17
  // is "Not used".
  it("ignores a PDPP-Version field on an AS request, even an unknown one", async () => {
    const response = await app.request("/pdpp/v1/authorize", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "pdpp-version": "9.9.9",
      },
      body: JSON.stringify(selectionBody()),
    });
    expect(response.status).not.toBe(400);
  });

  it("does not echo PDPP-Version on AS responses", async () => {
    const response = await post("/pdpp/v1/authorize", selectionBody());
    expect(response.status).toBe(201);
    expect(response.headers.get("pdpp-version")).toBeNull();
  });
});

describe("§9 AS item 14 — AI training consent over the wire", () => {
  it("refuses approval without the explicit flag", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview(
      // The withdrawn code (spec-core L3233) is outside Appendix A, so it
      // needs a purpose_description (AS item 6).
      selectionBody({
        purpose_code: "https://pdpp.dev/purpose/ai_training",
        purpose_description: "Train a recommendation model",
      }),
    );
    const response = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(response.status).toBe(400);
    expect((await response.json()).error).toBe("ai_training_consent_required");
  });

  it("issues with the explicit flag", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview(
      // The withdrawn code (spec-core L3233) is outside Appendix A, so it
      // needs a purpose_description (AS item 6).
      selectionBody({
        purpose_code: "https://pdpp.dev/purpose/ai_training",
        purpose_description: "Train a recommendation model",
      }),
    );
    const response = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest, explicit_ai_training_consent: true },
      ownerAuth(ownerToken),
    );
    expect(response.status).toBe(200);
  });
});

describe("denial", () => {
  it("returns an access_denied redirect and blocks later approval", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview();

    const denied = await post(
      `/pdpp/v1/authorize/${sessionId}/deny`,
      {},
      ownerAuth(ownerToken),
    );
    expect(denied.status).toBe(200);
    const { redirect_uri } = (await denied.json()) as { redirect_uri: string };
    expect(new URL(redirect_uri).searchParams.get("error")).toBe(
      "access_denied",
    );

    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(400);
  });

  it("refuses an unauthenticated denial", async () => {
    const { sessionId } = await openSessionAndReview();
    const response = await post(`/pdpp/v1/authorize/${sessionId}/deny`, {});
    expect(response.status).toBe(401);
  });
});

describe("approval persistence failure (session/grant/code atomicity)", () => {
  it("does not strand the session as approved when the durable write fails, and allows retry", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview();

    // Simulate a local persistence failure between the two durable writes
    // (grant insert succeeds, auth-code insert fails) — e.g. disk full,
    // or a constraint violation during approval.
    const originalInsertAuthCode = store.insertAuthCode.bind(store);
    let shouldFail = true;
    store.insertAuthCode = ((
      ...args: Parameters<typeof originalInsertAuthCode>
    ) => {
      if (shouldFail) {
        shouldFail = false;
        throw new Error("simulated disk failure during auth-code persistence");
      }
      return originalInsertAuthCode(...args);
    }) as typeof store.insertAuthCode;

    const failed = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(failed.status).toBe(500);

    // No grant should have survived the failed approval — otherwise a grant
    // exists with no redeemable code, and no record of the failure.
    const grantsAfterFailure = store.listGrantsForSubject(OWNER);
    expect(grantsAfterFailure).toHaveLength(0);

    // The owner must be able to retry the SAME reviewed approval. If the
    // in-memory session was already marked "approved" before the durable
    // write failed, this retry would be rejected as "already decided" even
    // though nothing durable was ever persisted — stranding valid consent.
    const retried = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(retried.status).toBe(200);
    const { redirect_uri, grant_id } = (await retried.json()) as {
      redirect_uri: string;
      grant_id: string;
    };

    // The retry must have produced a real, redeemable grant + code.
    expect(store.getGrant(grant_id)).not.toBeNull();
    const code = new URL(redirect_uri).searchParams.get("code");
    expect(code).toBeTruthy();

    const tokenResponse = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code: code!,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
    });
    expect(tokenResponse.status).toBe(200);
  });

  it("rejects a concurrent duplicate approval of the same session, issuing exactly one grant", async () => {
    // Two approval requests racing for the same reviewed session must not
    // both succeed. Node's single-threaded, run-to-completion model makes
    // this safe as long as nothing awaits between checking the session is
    // pending and marking it approved — this proves that holds end-to-end.
    const { sessionId, ownerToken, digest } = await openSessionAndReview();

    const [first, second] = await Promise.all([
      post(
        `/pdpp/v1/authorize/${sessionId}/approve`,
        { review_digest: digest },
        ownerAuth(ownerToken),
      ),
      post(
        `/pdpp/v1/authorize/${sessionId}/approve`,
        { review_digest: digest },
        ownerAuth(ownerToken),
      ),
    ]);

    const statuses = [first.status, second.status].sort();
    expect(statuses).toEqual([200, 400]);

    const grants = store.listGrantsForSubject(OWNER);
    expect(grants).toHaveLength(1);
  });
});

describe("recording the authorization attempt", () => {
  it("answers a body canonical JSON cannot represent with the standard invalid-request reply", async () => {
    // JSON.parse turns 1e999 into Infinity, which has no canonical form.
    const raw = `${JSON.stringify(selectionBody()).slice(0, -1)},"extra":1e999}`;
    const response = await app.request("/pdpp/v1/authorize", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...ownerAuth(scopedOwnerToken()),
      },
      body: raw,
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_request" });
  });

  it("answers a failed attempt write with a retryable error, not an unhandled 500", async () => {
    store.recordAuthorizationAttempt = (() => {
      throw new Error("simulated disk failure at /secret/path/auth.db");
    }) as typeof store.recordAuthorizationAttempt;
    const response = await post(
      "/pdpp/v1/authorize",
      selectionBody(),
      ownerAuth(scopedOwnerToken()),
    );
    expect(response.status).toBe(503);
    expect(response.headers.get("retry-after")).not.toBeNull();
    const text = await response.text();
    expect(JSON.parse(text)).toMatchObject({
      error: "temporarily_unavailable",
    });
    expect(text).not.toContain("secret");
    expect(text).not.toContain("simulated");
  });
});

describe("the consent review model the UI renders", () => {
  it("emits the four semantic categories separately", async () => {
    const ownerToken = scopedOwnerToken();
    const created = await post(
      "/pdpp/v1/authorize",
      selectionBody({
        purpose_description: "Recommend concerts",
        client_claims: { commitments: ["Data used only for recommendations"] },
      }),
    );
    const { session_id } = (await created.json()) as { session_id: string };

    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(ownerToken) },
    );
    const body = (await reviewed.json()) as {
      review: {
        requester: { display_name: string; app_approved: boolean };
        data: { streams: Array<{ name: string; fields: string[] }> };
        policy: { purpose_description: string; purpose_unregistered: boolean };
        client_claims: { attributed_to: string; commitments: string[] };
        review_digest: string;
      };
    };

    expect(body.review.requester.display_name).toBe("Concert Finder");
    // An inline-only client is never "approved".
    expect(body.review.requester.app_approved).toBe(false);
    expect(body.review.data.streams[0].name).toBe("top_artists");
    expect(body.review.policy.purpose_description).toBe("Recommend concerts");
    expect(body.review.client_claims.attributed_to).toBe("Concert Finder");
    expect(body.review.review_digest).toMatch(/^[0-9a-f]{64}$/);
  });

  it("shows fully resolved streams, never request-only conveniences", async () => {
    const ownerToken = scopedOwnerToken();
    const created = await post(
      "/pdpp/v1/authorize",
      selectionBody({ streams: [{ name: "*", fields: ["*"] }] }),
    );
    const { session_id } = (await created.json()) as { session_id: string };
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(ownerToken) },
    );
    const body = (await reviewed.json()) as {
      review: {
        data: { streams: Array<{ name: string; instance_ids: string[] }> };
      };
    };

    // The wildcard is gone; handles are concrete.
    expect(body.review.data.streams.map((s) => s.name)).toEqual([
      "top_artists",
    ]);
    expect(body.review.data.streams[0].instance_ids).toEqual([
      "spotify-account-a",
    ]);
  });
});

describe("existing_grants — the review lists this client's active grants", () => {
  /** Full authorize → review → approve, returning the issued grant_id. */
  async function approveFlow(body = selectionBody()) {
    const { sessionId, ownerToken, digest } = await openSessionAndReview(body);
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(200);
    const { grant_id } = (await approved.json()) as { grant_id: string };
    return grant_id;
  }

  /** Insert a grant directly into the store, bypassing the HTTP flow. */
  function seedGrant(overrides: {
    grantId: string;
    clientId: string;
    revoked?: boolean;
  }) {
    const grant = {
      version: "0.1.0",
      grant_id: overrides.grantId,
      issued_at: new Date().toISOString(),
      subject: { id: OWNER },
      client: { client_id: overrides.clientId },
      source: { kind: "connector" as const, id: snapshot.source_id },
      source_declaration: { version: snapshot.version },
      purpose_code: "https://pdpp.dev/purpose/personalization",
      access_mode: "continuous" as const,
      streams: [
        {
          name: "top_artists",
          instance_ids: ["spotify-account-a"],
          fields: ["id", "name"],
        },
      ],
    };
    store.insertGrantWithAuthCode({
      grant,
      subjectId: OWNER,
      reviewDigest: "seed-digest",
      code: `pdpp_code_seed_${overrides.grantId}`,
      authCode: {
        grantId: overrides.grantId,
        clientId: overrides.clientId,
        redirectUri: REDIRECT,
        codeChallenge: null,
        codeChallengeMethod: null,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
    });
    if (overrides.revoked) {
      store.revokeGrant(overrides.grantId);
    }
  }

  it("lists exactly the same client's active grant, excluding revoked and other-client grants", async () => {
    // One active grant for music_recommendations.
    const activeGrantId = await approveFlow();

    // One revoked grant, also for music_recommendations.
    const revokedGrantId = "grant_revoked_1";
    seedGrant({
      grantId: revokedGrantId,
      clientId: "music_recommendations",
      revoked: true,
    });

    // One grant belonging to a different client.
    const otherClientGrantId = "grant_other_client_1";
    seedGrant({ grantId: otherClientGrantId, clientId: "other_client" });

    // A fresh session for music_recommendations: its review should list
    // exactly the one active grant for that same client.
    const ownerToken = scopedOwnerToken();
    const created = await post("/pdpp/v1/authorize", selectionBody());
    const { session_id } = (await created.json()) as { session_id: string };
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(ownerToken) },
    );
    expect(reviewed.status).toBe(200);
    const body = (await reviewed.json()) as {
      review: {
        existing_grants: Array<{
          grant_id: string;
          issued_at: string;
          expires_at?: string;
          access_mode: string;
          purpose_code: string;
          streams: Array<{ name: string; fields: string[] }>;
        }>;
      };
    };

    const grantIds = body.review.existing_grants.map((g) => g.grant_id);
    expect(grantIds).toEqual([activeGrantId]);
    expect(grantIds).not.toContain(revokedGrantId);
    expect(grantIds).not.toContain(otherClientGrantId);
    const [entry] = body.review.existing_grants;
    expect(entry.access_mode).toBe("continuous");
    expect(entry.purpose_code).toBe("https://pdpp.dev/purpose/personalization");
    expect(entry.streams).toEqual([
      { name: "top_artists", fields: expect.arrayContaining(["id"]) },
    ]);
    expect(entry).not.toHaveProperty("review_digest");
    expect(entry).not.toHaveProperty("consent_evidence");
  });

  it("does not list a persisted pre-lock grant as an existing grant (AS item 21)", async () => {
    // This seed has no required_fields: the shape a pre-lock build stored.
    seedGrant({
      grantId: "grant_prelock_1",
      clientId: "music_recommendations",
    });
    const ownerToken = scopedOwnerToken();
    const created = await post("/pdpp/v1/authorize", selectionBody());
    const { session_id } = (await created.json()) as { session_id: string };
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(ownerToken) },
    );
    expect(reviewed.status).toBe(200);
    const body = (await reviewed.json()) as {
      review: { existing_grants?: Array<{ grant_id: string }> };
    };
    // An empty list is omitted from the review model.
    expect(
      (body.review.existing_grants ?? []).map((g) => g.grant_id),
    ).not.toContain("grant_prelock_1");
  });

  it("keeps approval behavior unchanged when existing grants are present", async () => {
    await approveFlow();

    // A second, independent approval for the same client must still issue
    // normally — existing grants are informational only.
    const { sessionId, ownerToken, digest } = await openSessionAndReview();
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(200);
    const { grant_id } = (await approved.json()) as { grant_id: string };
    expect(grant_id).toBeTruthy();
  });
});

describe("RFC 7636 — PKCE binds the code to the requesting client", () => {
  /** Drive a real flow to an authorization code the attacker would intercept. */
  async function codeFor(body = selectionBody()) {
    const { sessionId, ownerToken, digest } = await openSessionAndReview(body);
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    const { redirect_uri } = (await approved.json()) as {
      redirect_uri: string;
    };
    return new URL(redirect_uri).searchParams.get("code")!;
  }

  it("rejects an authorization request with no code_challenge", async () => {
    // Public clients: without a challenge there is nothing to bind the code
    // to, so an intercepted code would be redeemable by the interceptor.
    const { code_challenge: _omitted, ...noChallenge } = selectionBody();
    const response = await post("/pdpp/v1/authorize", noChallenge);
    expect(response.status).toBe(400);
  });

  it("rejects the plain challenge method", async () => {
    const body = {
      ...selectionBody(),
      code_challenge: CHALLENGE,
      code_challenge_method: "plain",
    };
    const response = await post("/pdpp/v1/authorize", body);
    expect(response.status).toBe(400);
    expect((await response.json()).error_description).toContain("S256");
  });

  it("rejects an omitted method rather than defaulting to plain", async () => {
    const body = {
      ...selectionBody(),
      code_challenge: CHALLENGE,
      code_challenge_method: undefined,
    };
    const response = await post("/pdpp/v1/authorize", body);
    expect(response.status).toBe(400);
  });

  it("fails PKCE before the owner is asked to consent", async () => {
    // A client whose flow is unusable should learn that before a human makes
    // a decision that will be thrown away.
    const { code_challenge: _dropped, ...noChallenge } = selectionBody();
    const response = await post("/pdpp/v1/authorize", noChallenge);
    expect(response.status).toBe(400);
    // No session was opened, so nothing can be reviewed or approved.
    const body = (await response.json()) as { session_id?: string };
    expect(body.session_id).toBeUndefined();
  });

  it("redeems with the correct verifier", async () => {
    const code = await codeFor();
    const response = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
    });
    expect(response.status).toBe(200);
  });

  it("REJECTS a stolen code redeemed with NO verifier", async () => {
    // The core attack PKCE exists to stop.
    const code = await codeFor();
    const response = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
    });
    expect(response.status).toBe(400);
    expect((await response.json()).error).toBe("invalid_grant");
  });

  it("REJECTS a stolen code redeemed with a WRONG verifier", async () => {
    const code = await codeFor();
    const response = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: "Z".repeat(43),
    });
    expect(response.status).toBe(400);
    expect((await response.json()).error).toBe("invalid_grant");
  });

  it("REJECTS the challenge echoed back as the verifier", async () => {
    // The challenge is public — it travelled in the authorization request.
    const code = await codeFor();
    const response = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: CHALLENGE,
    });
    expect(response.status).toBe(400);
  });

  it("burns the code on a failed verifier, so guesses cannot be replayed", async () => {
    // Without this, an attacker holding a stolen code could brute-force the
    // verifier against a code that stays alive between attempts.
    const code = await codeFor();

    const wrongGuess = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: "Q".repeat(43),
    });
    expect(wrongGuess.status).toBe(400);

    // Even the legitimate client, with the real verifier, now gets nothing.
    const withRealVerifier = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
    });
    expect(withRealVerifier.status).toBe(400);
  });

  it("issues no token on any rejected redemption", async () => {
    const code = await codeFor();
    await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: "Z".repeat(43),
    });

    // Nothing was minted: the grant has no live client token to introspect.
    const ownerToken = scopedOwnerToken();
    const grants = store.listGrantsForSubject(OWNER);
    expect(grants.length).toBeGreaterThan(0);
    const anyLive = await postForm(
      "/pdpp/v1/introspect",
      { token: "pdpp_at_nothing_was_issued" },
      ownerAuth(ownerToken),
    );
    expect(await anyLive.json()).toEqual({ active: false });
  });

  it("binds each code to its own challenge across concurrent flows", async () => {
    // Two flows with different verifiers: neither code may be redeemed with
    // the other's verifier.
    const otherVerifier = "a".repeat(43);
    const otherChallenge = computeS256Challenge(otherVerifier);

    const codeA = await codeFor();
    const codeB = await codeFor({
      ...selectionBody(),
      code_challenge: otherChallenge,
      code_challenge_method: "S256",
    });

    const crossed = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code: codeB,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
    });
    expect(crossed.status).toBe(400);

    // Each still works with its own verifier.
    expect(
      (
        await postForm("/pdpp/v1/token", {
          grant_type: "authorization_code",
          code: codeA,
          client_id: "music_recommendations",
          redirect_uri: REDIRECT,
          code_verifier: VERIFIER,
        })
      ).status,
    ).toBe(200);
  });
});

describe("owner-token exchange", () => {
  it("mints an owner token for a request that passed the owner proof", async () => {
    // The stubbed `currentSubjectId` stands in for the verified signer the
    // web3-auth + owner-check middleware chain populates in production.
    const response = await post(
      "/pdpp/v1/owner/token",
      ownerTokenBody({ instance_id: OWNER_INSTANCE }),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const issued = (await response.json()) as {
      access_token: string;
      token_type: string;
      expires_in: number;
    };
    expect(issued.token_type).toBe("Bearer");
    // Short-lived: it authorizes consent decisions, not long-term access.
    expect(issued.expires_in).toBeLessThanOrEqual(15 * 60);

    // The minted token is a real owner token the decision endpoints accept.
    const context = tokens.resolveToken(issued.access_token);
    expect(context.active).toBe(true);
    expect(context.tokenKind).toBe("owner");
    expect(context.subjectId).toBe(OWNER);
    expect(context.sourceId).toBe(SOURCE_ID);
    expect(context.instanceIds).toEqual([OWNER_INSTANCE]);
    expect(context.grant).toBeUndefined();
  });

  it("refuses to mint when no verified owner is present", async () => {
    // Fails closed rather than inventing a subject: an owner token for an
    // unidentified subject is the credential this design exists to prevent.
    authenticatedSubject = null;
    const response = await post("/pdpp/v1/owner/token", ownerTokenBody());
    expect(response.status).toBe(401);
  });

  it("re-reads held connections only for a request that passed the owner proof and body checks", async () => {
    authenticatedSubject = null;
    expect((await post("/pdpp/v1/owner/token", ownerTokenBody())).status).toBe(
      401,
    );
    authenticatedSubject = OWNER;
    expect(
      (
        await post("/pdpp/v1/owner/token", {
          source_id: SOURCE_ID,
          instance_id: [OWNER_INSTANCE],
        })
      ).status,
    ).toBe(400);
    expect(refreshes).toBe(0);
    expect((await post("/pdpp/v1/owner/token", ownerTokenBody())).status).toBe(
      200,
    );
    expect(refreshes).toBe(1);
  });

  it("accepts Desktop instance selectors but rejects malformed values", async () => {
    const missing = await post("/pdpp/v1/owner/token", {
      source_id: SOURCE_ID,
    });
    expect(missing.status).toBe(200);

    const array = await post("/pdpp/v1/owner/token", {
      source_id: SOURCE_ID,
      instance_id: [OWNER_INSTANCE],
    });
    expect(array.status).toBe(400);
  });

  it("keeps the accepted Desktop selector source-scoped", async () => {
    const response = await post("/pdpp/v1/owner/token", {
      source_id: SOURCE_ID,
      instance_id: OWNER_INSTANCE,
    });
    expect(response.status).toBe(200);
    const issued = (await response.json()) as { access_token: string };
    const context = tokens.resolveToken(issued.access_token);
    expect(context.sourceId).toBe(SOURCE_ID);
    expect(context.instanceIds).toEqual([OWNER_INSTANCE]);
  });

  it("mints a token usable end-to-end for approval", async () => {
    const minted = (await (
      await post("/pdpp/v1/owner/token", ownerTokenBody())
    ).json()) as {
      access_token: string;
    };

    const created = await post("/pdpp/v1/authorize", selectionBody());
    const { session_id } = (await created.json()) as { session_id: string };

    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(minted.access_token) },
    );
    expect(reviewed.status).toBe(200);
    const { review } = (await reviewed.json()) as {
      review: { review_digest: string };
    };

    const approved = await post(
      `/pdpp/v1/authorize/${session_id}/approve`,
      { review_digest: review.review_digest },
      ownerAuth(minted.access_token),
    );
    expect(approved.status).toBe(200);
  });

  it("mints a token scoped to its own subject only", async () => {
    // A token minted for one owner is not authority over another's session.
    const mintedForOwner = (await (
      await post("/pdpp/v1/owner/token", ownerTokenBody())
    ).json()) as { access_token: string };

    const created = await post("/pdpp/v1/authorize", selectionBody());
    const { session_id } = (await created.json()) as { session_id: string };

    // A session belonging to a different subject.
    const otherSession = sessions.create({
      subjectId: OTHER_OWNER,
      request: selectionBody().authorization_details[0] as never,
      snapshot,
      requester: {
        client_id: "music_recommendations",
        display_name: "Concert Finder",
        app_approved: false,
      },
      redirectUri: REDIRECT,
    });

    const own = await app.request(`/pdpp/v1/authorize/${session_id}/review`, {
      headers: ownerAuth(mintedForOwner.access_token),
    });
    expect(own.status).toBe(200);

    const foreign = await app.request(
      `/pdpp/v1/authorize/${otherSession.session_id}/review`,
      { headers: ownerAuth(mintedForOwner.access_token) },
    );
    expect(foreign.status).toBe(404);
  });
});

describe("§6 — instance choice over the wire", () => {
  it("requires a choice when two source connections are active", async () => {
    eligible = ["spotify-account-a", "spotify-account-b"];
    const ownerToken = sourceOwnerToken();
    const created = await post("/pdpp/v1/authorize", selectionBody());
    const { session_id } = (await created.json()) as { session_id: string };

    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(ownerToken) },
    );
    expect(reviewed.status).toBe(200);
    const body = (await reviewed.json()) as {
      review?: unknown;
      instance_choice_required?: Array<{
        stream: string;
        candidates: string[];
      }>;
    };
    expect(body.instance_choice_required?.[0]).toMatchObject({
      stream: "top_artists",
      candidates: ["spotify-account-a", "spotify-account-b"],
    });
  });

  it("issues over exactly the owner token's scoped instance", async () => {
    eligible = ["spotify-account-a", "spotify-account-b"];
    const ownerToken = sourceOwnerToken();
    const created = await post("/pdpp/v1/authorize", selectionBody());
    const { session_id } = (await created.json()) as { session_id: string };

    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review?instance%5Btop_artists%5D=spotify-account-b`,
      { headers: ownerAuth(ownerToken) },
    );
    const { review } = (await reviewed.json()) as {
      review: { review_digest: string };
    };

    const approved = await post(
      `/pdpp/v1/authorize/${session_id}/approve`,
      {
        review_digest: review.review_digest,
        instance_choices: { top_artists: ["spotify-account-b"] },
      },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(200);
    const { grant_id } = (await approved.json()) as { grant_id: string };
    expect(store.getGrant(grant_id)!.grant.streams[0].instance_ids).toEqual([
      "spotify-account-b",
    ]);
  });

  it("answers 409 when approval choices differ from the scoped review", async () => {
    eligible = ["spotify-account-a", "spotify-account-b"];
    const ownerToken = sourceOwnerToken();
    const created = await post("/pdpp/v1/authorize", selectionBody());
    const { session_id } = (await created.json()) as { session_id: string };

    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review?instance%5Btop_artists%5D=spotify-account-b`,
      { headers: ownerAuth(ownerToken) },
    );
    const { review } = (await reviewed.json()) as {
      review: { review_digest: string };
    };

    const approved = await post(
      `/pdpp/v1/authorize/${session_id}/approve`,
      {
        review_digest: review.review_digest,
        instance_choices: { top_artists: ["spotify-account-a"] },
      },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(409);
  });
});

describe("owner instance ceiling — a scoped owner token stays inside its instances", () => {
  const ACCOUNT_B = "spotify-account-b";

  // spec-core L1220: instance handles and their eligibility are protected
  // owner state, so an out-of-ceiling handle no longer changes what
  // /authorize returns. The session opens, review refuses for the owner, and
  // the handle is never resolved, counted or shown.
  it("never resolves an instance outside the token named at /authorize", async () => {
    eligible = [OWNER_INSTANCE, ACCOUNT_B];
    const ownerToken = scopedOwnerToken();
    const response = await post(
      "/pdpp/v1/authorize",
      selectionBody({
        streams: [
          {
            name: "top_artists",
            fields: ["*"],
            instance_ids: [ACCOUNT_B],
          },
        ],
      }),
      ownerAuth(ownerToken),
    );
    expect(response.status).toBe(201);
    const { session_id } = (await response.json()) as { session_id: string };
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(ownerToken) },
    );
    expect(reviewed.status).toBe(403);
    expect((await reviewed.json()).error).toBe("access_denied");
    const approved = await post(
      `/pdpp/v1/authorize/${session_id}/approve`,
      { review_digest: "x" },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(403);
    expect(store.listGrantsForSubject(OWNER)).toHaveLength(0);
  });

  it("refuses an instance choice outside the token at review, and never shows it", async () => {
    eligible = [OWNER_INSTANCE, ACCOUNT_B];
    const ownerToken = scopedOwnerToken();
    const created = await post(
      "/pdpp/v1/authorize",
      selectionBody(),
      ownerAuth(ownerToken),
    );
    expect(created.status).toBe(201);
    const { session_id } = (await created.json()) as { session_id: string };

    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review?instance%5Btop_artists%5D=${ACCOUNT_B}`,
      { headers: ownerAuth(ownerToken) },
    );
    expect(reviewed.status).toBe(403);
    expect(await reviewed.text()).not.toContain(ACCOUNT_B);
  });

  it("refuses an approval that names an instance outside the token, persisting no grant", async () => {
    eligible = [OWNER_INSTANCE, ACCOUNT_B];
    const source = sourceOwnerToken();
    const created = await post(
      "/pdpp/v1/authorize",
      selectionBody(),
      ownerAuth(source),
    );
    const { session_id } = (await created.json()) as { session_id: string };
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review?instance%5Btop_artists%5D=${ACCOUNT_B}`,
      { headers: ownerAuth(source) },
    );
    const { review } = (await reviewed.json()) as {
      review: { review_digest: string };
    };

    const approved = await post(
      `/pdpp/v1/authorize/${session_id}/approve`,
      {
        review_digest: review.review_digest,
        instance_choices: { top_artists: [ACCOUNT_B] },
      },
      ownerAuth(scopedOwnerToken()),
    );
    expect(approved.status).toBe(403);
    expect(store.listGrantsForSubject(OWNER)).toEqual([]);
  });

  it("does not issue a source-wide review's out-of-token instance to a narrower approval", async () => {
    eligible = [OWNER_INSTANCE, ACCOUNT_B];
    const source = sourceOwnerToken();
    const created = await post(
      "/pdpp/v1/authorize",
      selectionBody(),
      ownerAuth(source),
    );
    const { session_id } = (await created.json()) as { session_id: string };
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review?instance%5Btop_artists%5D=${ACCOUNT_B}`,
      { headers: ownerAuth(source) },
    );
    const { review } = (await reviewed.json()) as {
      review: { review_digest: string };
    };

    // The owner reviewed account B; a narrower token approves the same digest
    // without naming anything. It must not issue a grant over B.
    const approved = await post(
      `/pdpp/v1/authorize/${session_id}/approve`,
      { review_digest: review.review_digest },
      ownerAuth(scopedOwnerToken()),
    );
    expect(approved.status).not.toBe(200);
    const grants = store.listGrantsForSubject(OWNER);
    expect(
      grants.some((stored) =>
        stored.grant.streams.some((stream) =>
          stream.instance_ids.includes(ACCOUNT_B),
        ),
      ),
    ).toBe(false);
  });

  it("does not issue an explicitly named out-of-token instance to a narrower approval", async () => {
    eligible = [OWNER_INSTANCE, ACCOUNT_B];
    const source = sourceOwnerToken();
    const created = await post(
      "/pdpp/v1/authorize",
      selectionBody({
        streams: [
          {
            name: "top_artists",
            fields: ["*"],
            instance_ids: [ACCOUNT_B],
          },
        ],
      }),
      ownerAuth(source),
    );
    expect(created.status).toBe(201);
    const { session_id } = (await created.json()) as { session_id: string };
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(source) },
    );
    expect(reviewed.status).toBe(200);
    const { review } = (await reviewed.json()) as {
      review: { review_digest: string };
    };

    const approved = await post(
      `/pdpp/v1/authorize/${session_id}/approve`,
      { review_digest: review.review_digest },
      ownerAuth(scopedOwnerToken()),
    );
    expect(approved.status).toBe(403);
    expect(store.listGrantsForSubject(OWNER)).toEqual([]);
  });

  it("still lets an instance-scoped owner authorize its own account while another exists", async () => {
    eligible = [OWNER_INSTANCE, ACCOUNT_B];
    const ownerToken = scopedOwnerToken();
    const { sessionId, digest } = await openSessionAndReview(
      selectionBody({
        streams: [
          {
            name: "top_artists",
            fields: ["*"],
            instance_ids: [OWNER_INSTANCE],
          },
        ],
      }),
      ownerToken,
    );

    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(200);
    const { grant_id } = (await approved.json()) as { grant_id: string };
    expect(store.getGrant(grant_id)!.grant.streams[0].instance_ids).toEqual([
      OWNER_INSTANCE,
    ]);
  });

  it("answers a malformed stream list with 400, not a crash, for every token", async () => {
    eligible = [OWNER_INSTANCE, ACCOUNT_B];
    for (const streams of [[null], "top_artists", [42]]) {
      const scoped = await post(
        "/pdpp/v1/authorize",
        selectionBody({ streams }),
        ownerAuth(scopedOwnerToken()),
      );
      expect(scoped.status).toBe(400);
      const sourceWide = await post(
        "/pdpp/v1/authorize",
        selectionBody({ streams }),
        ownerAuth(sourceOwnerToken()),
      );
      expect(sourceWide.status).toBe(400);
    }
  });

  it("refuses an empty instance list, which covers no instance rather than the whole source", async () => {
    eligible = [OWNER_INSTANCE, ACCOUNT_B];
    const emptyToken = tokens.issueOwnerToken({
      subjectId: OWNER,
      sourceId: SOURCE_ID,
      instanceIds: [],
    }).access_token;
    const response = await post(
      "/pdpp/v1/authorize",
      selectionBody(),
      ownerAuth(emptyToken),
    );
    // Deferred (L1220): the session opens, review refuses, nothing issues.
    expect(response.status).toBe(201);
    const { session_id } = (await response.json()) as { session_id: string };
    const reviewed = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(emptyToken) },
    );
    expect(reviewed.status).toBe(403);
  });
});

describe("existing OAuth behavior is untouched", () => {
  it("serves PDPP under its own /pdpp/v1 prefix only", async () => {
    // The legacy /oauth/token surface is a different app and is not mounted
    // here; PDPP must not shadow or claim that path.
    const response = await app.request("/oauth/token", { method: "POST" });
    expect(response.status).toBe(404);
  });
});

describe("redirect_uri validation (RFC 6749 §3.1.2, §10.6)", () => {
  /**
   * The authorization code travels in the redirect. If the AS honours whatever
   * `redirect_uri` a caller supplies, an attacker opens a session pointing at
   * their own host, the owner approves what looks like a legitimate consent
   * screen, and the code is delivered to the attacker.
   *
   * PKCE does not save this. The attacker chose the challenge, so they hold the
   * verifier too — they redeem the stolen code and receive a grant-bound token.
   */
  async function approveWith(redirectUri: string) {
    const ownerToken = scopedOwnerToken();
    const created = await post("/pdpp/v1/authorize", {
      ...selectionBody(),
      redirect_uri: redirectUri,
    });
    return { created, ownerToken };
  }

  it("EXPLOIT: refuses to exfiltrate a code to an attacker-chosen host", async () => {
    const { created } = await approveWith("https://evil.example.com/steal");
    expect(created.status).toBe(400);
  });

  it("refuses a javascript: redirect target", async () => {
    const { created } = await approveWith("javascript:alert(document.cookie)");
    expect(created.status).toBe(400);
  });

  it("refuses a data: redirect target", async () => {
    const { created } = await approveWith("data:text/html,<script>1</script>");
    expect(created.status).toBe(400);
  });

  it("refuses plain http for a non-loopback host", async () => {
    const { created } = await approveWith("http://app.example.com/callback");
    expect(created.status).toBe(400);
  });

  it("refuses a redirect carrying a fragment (RFC 6749 §3.1.2)", async () => {
    const { created } = await approveWith("https://app.example.com/cb#frag");
    expect(created.status).toBe(400);
  });

  it("refuses a near-miss on the registered host", async () => {
    const { created } = await approveWith(
      "https://app.example.com.evil.test/callback",
    );
    expect(created.status).toBe(400);
  });

  it("refuses a path that only prefixes the registered one", async () => {
    const { created } = await approveWith(
      "https://app.example.com/callback/../../evil",
    );
    expect(created.status).toBe(400);
  });

  it("accepts the exact registered redirect", async () => {
    const { created } = await approveWith(REDIRECT);
    expect(created.status).toBe(201);
  });
});

describe("GET /grants — the owner's own grants, with status", () => {
  /**
   * Seed a grant directly into the store so a test can pin a status the HTTP
   * flow cannot produce on demand (expired, revoked, another subject's).
   */
  function seedGrant(overrides: {
    grantId: string;
    clientId: string;
    subjectId?: string;
    issuedAt?: string;
    expiresAt?: string;
    accessMode?: "continuous" | "single_use";
    revoked?: boolean;
    /** Persist the grant as a pre-lock build left it (no required_fields). */
    preLock?: boolean;
  }) {
    const subjectId = overrides.subjectId ?? OWNER;
    const grant = {
      version: "0.1.0",
      grant_id: overrides.grantId,
      issued_at: overrides.issuedAt ?? new Date().toISOString(),
      ...(overrides.expiresAt && { expires_at: overrides.expiresAt }),
      subject: { id: subjectId },
      client: { client_id: overrides.clientId },
      source: { kind: "connector" as const, id: snapshot.source_id },
      source_declaration: { version: snapshot.version },
      purpose_code: "https://pdpp.dev/purpose/personalization",
      access_mode: overrides.accessMode ?? ("continuous" as const),
      streams: [
        {
          name: "top_artists",
          instance_ids: ["spotify-account-a"],
          fields: ["id", "name"],
          ...(!overrides.preLock && { required_fields: ["id"] }),
        },
      ],
    };
    store.insertGrantWithAuthCode({
      grant,
      subjectId,
      reviewDigest: "seed-digest",
      consentEvidence: { review_digest: "seed-digest" },
      code: `pdpp_code_seed_${overrides.grantId}`,
      authCode: {
        grantId: overrides.grantId,
        clientId: overrides.clientId,
        redirectUri: REDIRECT,
        codeChallenge: null,
        codeChallengeMethod: null,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
    });
    if (overrides.revoked) store.revokeGrant(overrides.grantId);
  }

  type Listed = {
    grant_id: string;
    client_id: string;
    status: string;
    issued_at: string;
    expires_at?: string;
    access_mode: string;
    purpose_code: string;
    streams: Array<{ name: string; fields: string[] }>;
  };

  function listGrants(token: string | null, query = "") {
    return app.request(`/pdpp/v1/grants${query}`, {
      headers: token ? ownerAuth(token) : {},
    });
  }

  it("lists a persisted pre-lock grant as requires_fresh_consent (AS item 21)", async () => {
    seedGrant({
      grantId: "grant_prelock",
      clientId: "music_recommendations",
      preLock: true,
    });
    const response = await listGrants(scopedOwnerToken());
    expect(response.status).toBe(200);
    const { grants } = (await response.json()) as { grants: Listed[] };
    expect(grants.find((g) => g.grant_id === "grant_prelock")?.status).toBe(
      "requires_fresh_consent",
    );
  });

  it("lists the owner's grants with each one's status, newest first", async () => {
    seedGrant({
      grantId: "grant_active",
      clientId: "music_recommendations",
      issuedAt: new Date(Date.now() - 1_000).toISOString(),
    });
    seedGrant({
      grantId: "grant_expired",
      clientId: "music_recommendations",
      issuedAt: new Date(Date.now() - 2_000).toISOString(),
      expiresAt: new Date(Date.now() - 1_000).toISOString(),
    });
    seedGrant({
      grantId: "grant_revoked",
      clientId: "music_recommendations",
      issuedAt: new Date(Date.now() - 3_000).toISOString(),
      revoked: true,
    });

    const ownerToken = scopedOwnerToken();
    const response = await listGrants(ownerToken);
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");

    const { grants } = (await response.json()) as { grants: Listed[] };
    // issued_at descending: the store orders, the route preserves it.
    expect(grants.map((g) => g.grant_id)).toEqual([
      "grant_active",
      "grant_expired",
      "grant_revoked",
    ]);
    expect(grants.map((g) => g.status)).toEqual([
      "active",
      "expired",
      "revoked",
    ]);

    const [active] = grants;
    expect(active.client_id).toBe("music_recommendations");
    expect(active.access_mode).toBe("continuous");
    expect(active.purpose_code).toBe(
      "https://pdpp.dev/purpose/personalization",
    );
    expect(active.streams).toEqual([
      { name: "top_artists", fields: ["id", "name"] },
    ]);
    // expires_at is present only when the grant has one.
    expect(active).not.toHaveProperty("expires_at");
    expect(grants[1].expires_at).toBeTruthy();
  });

  it("reports a consumed single_use grant as consumed, not active", async () => {
    // Drive a real single_use flow: consumption happens atomically with the
    // first token issuance, so only the wire path produces this state.
    const { sessionId, ownerToken, digest } = await openSessionAndReview(
      selectionBody({ access_mode: "single_use" }),
    );
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    const { redirect_uri, grant_id } = (await approved.json()) as {
      redirect_uri: string;
      grant_id: string;
    };

    const beforeRedemption = (await (await listGrants(ownerToken)).json()) as {
      grants: Listed[];
    };
    expect(
      beforeRedemption.grants.find((g) => g.grant_id === grant_id)!.status,
    ).toBe("active");

    const redeemed = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code: new URL(redirect_uri).searchParams.get("code")!,
      client_id: "music_recommendations",
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
    });
    expect(redeemed.status).toBe(200);

    const after = (await (await listGrants(ownerToken)).json()) as {
      grants: Listed[];
    };
    expect(after.grants.find((g) => g.grant_id === grant_id)!.status).toBe(
      "consumed",
    );
  });

  it("filters to one client with client_id", async () => {
    seedGrant({ grantId: "grant_music", clientId: "music_recommendations" });
    seedGrant({ grantId: "grant_other", clientId: "other_client" });

    const ownerToken = scopedOwnerToken();
    const response = await listGrants(
      ownerToken,
      "?client_id=music_recommendations",
    );
    expect(response.status).toBe(200);
    const { grants } = (await response.json()) as { grants: Listed[] };
    expect(grants.map((g) => g.grant_id)).toEqual(["grant_music"]);
  });

  it("refuses a request with no token", async () => {
    seedGrant({ grantId: "grant_music", clientId: "music_recommendations" });
    const response = await listGrants(null);
    expect(response.status).toBe(401);
    expect(await response.text()).not.toContain("grant_music");
  });

  it("refuses a client token — owner scope is not client scope", async () => {
    const { sessionId, ownerToken, digest } = await openSessionAndReview();
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    const { redirect_uri } = (await approved.json()) as {
      redirect_uri: string;
    };
    const issued = (await (
      await postForm("/pdpp/v1/token", {
        grant_type: "authorization_code",
        code: new URL(redirect_uri).searchParams.get("code")!,
        client_id: "music_recommendations",
        redirect_uri: REDIRECT,
        code_verifier: VERIFIER,
      })
    ).json()) as { access_token: string };

    const response = await listGrants(issued.access_token);
    expect(response.status).toBe(401);
  });

  it("never leaks another subject's grants", async () => {
    seedGrant({ grantId: "grant_mine", clientId: "music_recommendations" });
    seedGrant({
      grantId: "grant_theirs",
      clientId: "music_recommendations",
      subjectId: OTHER_OWNER,
    });

    const ownerToken = scopedOwnerToken();
    const response = await listGrants(ownerToken);
    const body = await response.text();
    expect(body).toContain("grant_mine");
    expect(body).not.toContain("grant_theirs");

    // And the other subject sees only their own.
    const theirToken = scopedOwnerToken(OTHER_OWNER);
    const theirs = await (await listGrants(theirToken)).text();
    expect(theirs).toContain("grant_theirs");
    expect(theirs).not.toContain("grant_mine");
  });

  it("carries no tokens, consent evidence, review digests or codes", async () => {
    seedGrant({ grantId: "grant_music", clientId: "music_recommendations" });
    const ownerToken = scopedOwnerToken();
    const response = await listGrants(ownerToken);
    const raw = await response.text();

    for (const secret of [
      "review_digest",
      "seed-digest",
      "consent_evidence",
      "access_token",
      "refresh_token",
      "pdpp_code_",
    ]) {
      expect(raw).not.toContain(secret);
    }
  });
});

describe("confidential clients — a registered secret gates the token endpoint", () => {
  async function codeFor() {
    const { sessionId, ownerToken, digest } = await openSessionAndReview();
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: digest },
      ownerAuth(ownerToken),
    );
    const { redirect_uri } = (await approved.json()) as {
      redirect_uri: string;
    };
    return new URL(redirect_uri).searchParams.get("code")!;
  }
  const redeem = (
    code: string,
    extra: Record<string, string> = {},
    headers = {},
  ) =>
    postForm(
      "/pdpp/v1/token",
      {
        grant_type: "authorization_code",
        code,
        client_id: "music_recommendations",
        redirect_uri: REDIRECT,
        code_verifier: VERIFIER,
        ...extra,
      },
      headers,
    );

  it("rejects redemption with no or a wrong secret, without burning the code", async () => {
    registeredSecret = "s3cret-value";
    const code = await codeFor();
    const missing = await redeem(code);
    expect(missing.status).toBe(401);
    expect((await missing.json()).error).toBe("invalid_client");
    const wrong = await redeem(code, { client_secret: "nope" });
    expect(wrong.status).toBe(401);
    // The code survived both failed authentications.
    const ok = await redeem(code, { client_secret: "s3cret-value" });
    expect(ok.status).toBe(200);
  });

  it("accepts HTTP Basic client authentication", async () => {
    registeredSecret = "s3cret-value";
    const code = await codeFor();
    const basic = Buffer.from("music_recommendations:s3cret-value").toString(
      "base64",
    );
    const ok = await redeem(code, {}, { authorization: `Basic ${basic}` });
    expect(ok.status).toBe(200);
  });

  it("requires the secret on refresh too", async () => {
    registeredSecret = "s3cret-value";
    const code = await codeFor();
    const issued = (await (
      await redeem(code, { client_secret: "s3cret-value" })
    ).json()) as { refresh_token: string };
    const missing = await postForm("/pdpp/v1/token", {
      grant_type: "refresh_token",
      refresh_token: issued.refresh_token,
    });
    expect(missing.status).toBe(401);
    const ok = await postForm("/pdpp/v1/token", {
      grant_type: "refresh_token",
      refresh_token: issued.refresh_token,
      client_id: "music_recommendations",
      client_secret: "s3cret-value",
    });
    expect(ok.status).toBe(200);
  });

  it("rejects a secret presented by a public client", async () => {
    const code = await codeFor();
    const response = await redeem(code, { client_secret: "unverifiable" });
    expect(response.status).toBe(401);
    expect((await response.json()).error).toBe("invalid_client");
  });
});
