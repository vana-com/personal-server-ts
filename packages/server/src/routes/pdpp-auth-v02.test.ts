/**
 * End-to-end oracles for the v0.2 authorization journey over HTTP.
 *
 * Anchors: PR vana-com/pdpp#1 spec-core.md "Limits and owner choices",
 * "Explicit authorization minima", "Recipient commitments and approval", §7
 * "Client-visible authorization result".
 *
 * The core suites prove each rule against the Core functions. This suite
 * proves the *wire contract* the consent UI and the RS actually consume: that
 * the owner's narrowing survives a query string, that the digest it produced
 * is the one the approval must carry, and that the status codes each lane
 * branches on are the ones PR #1 names. A rule that holds in Core and is
 * unreachable over HTTP is not implemented.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono, type Context } from "hono";
import pino from "pino";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AUTHORIZATION_ATTEMPT_RETENTION_MS,
  AuthorizationSessionStore,
  computeS256Challenge,
  openPdppAuthStore,
  PDPP_DATA_ACCESS_TYPE_V02,
  PDPP_GRANT_VERSION_V02,
  PdppTokenService,
  REVIEW_SESSION_TTL_SECONDS,
  type DeclarationSnapshot,
  type Grant,
  type InstanceInventory,
  type PdppAuthStore,
  type RecipientTerms,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import { pdppAuthRoutes } from "./pdpp-auth.js";

const logger = pino({ level: "silent" });
const OWNER = "user_abc123";
const REDIRECT = "https://app.example.com/callback";
const MINIMUM_REFUSAL_REDIRECT = `${REDIRECT}?keep=fixture`;
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE = computeS256Challenge(VERIFIER);
const INSTANCE = "account_example";

const YEAR = { since: "2025-01-01T00:00:00Z", until: "2026-01-01T00:00:00Z" };
const Q4 = { since: "2025-10-01T00:00:00Z", until: "2026-01-01T00:00:00Z" };

const snapshot: DeclarationSnapshot = {
  source_id: "https://data.example.com/finance",
  source_kind: "provider_native",
  version: "2026-09-01",
  digest: "d".repeat(64),
  streams: [
    {
      name: "transactions",
      fields: ["date", "amount", "merchant", "private_note"],
      // A v0.1 consent floor. v0.2 revokes its consent effect; the projection
      // test below is the wire-level proof.
      required_fields: ["date", "private_note"],
      consent_time_field: "date",
      schema: {
        type: "object",
        properties: { date: { type: "string", format: "date-time" } },
      },
      primary_key: ["date"],
    },
    {
      name: "profile",
      fields: ["id", "display_name"],
      required_fields: ["id"],
      primary_key: ["id"],
    },
  ],
};

let dir: string;
let store: PdppAuthStore;
let tokens: PdppTokenService;
let sessions: AuthorizationSessionStore;
let app: Hono;
let standingTerms: RecipientTerms | null;

let streamsWithoutInstance = new Set<string>();
const inventory: InstanceInventory = {
  eligibleFor: (stream) =>
    streamsWithoutInstance.has(stream) ? [] : [INSTANCE],
};

function v02Body(streamOverrides: Record<string, unknown> = {}) {
  return {
    client_id: "budget_example",
    redirect_uri: REDIRECT,
    state: "xyz",
    code_challenge: CHALLENGE,
    code_challenge_method: "S256",
    client_display: { name: "Budget Example" },
    authorization_details: [
      {
        type: PDPP_DATA_ACCESS_TYPE_V02,
        source: { id: snapshot.source_id },
        purpose_code: "https://apps.example.com/purposes/budget",
        access_mode: "continuous",
        retention: { max_duration: "P30D", on_expiry: "delete" },
        streams: [
          {
            name: "transactions",
            necessity: "required",
            fields: ["date", "amount", "merchant"],
            time_range: YEAR,
            minimum: { fields: ["date", "amount"], time_range: Q4 },
            ...streamOverrides,
          },
          {
            name: "profile",
            necessity: "optional",
            fields: ["id", "display_name"],
          },
        ],
      },
    ],
  };
}

function candidateBody() {
  return {
    ...v02Body(),
    authorization_details: [
      {
        type: "https://pdpp.dev/data-access/candidate-0.1.0",
        source: { id: snapshot.source_id },
        purpose_code: "https://apps.example.com/purposes/budget",
        // AS item 6: a non-Appendix-A code needs a non-empty description.
        purpose_description: "Plan your monthly budget",
        access_mode: "continuous",
        streams: [
          { name: "profile", necessity: "required", fields: ["id"] },
          { name: "transactions", fields: ["date"] },
        ],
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

function postForm(path: string, fields: Record<string, string>) {
  return app.request(path, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString(),
  });
}

function ownerAuth(token: string) {
  return { authorization: `Bearer ${token}` };
}

function scopedOwnerToken(): string {
  return tokens.issueOwnerToken({
    subjectId: OWNER,
    instanceIds: [INSTANCE],
  }).access_token;
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-v02-routes-"));
  store = openPdppAuthStore(join(dir, "auth.db"));
  tokens = new PdppTokenService(store);
  sessions = new AuthorizationSessionStore();
  standingTerms = null;
  streamsWithoutInstance = new Set();

  app = new Hono();
  app.route(
    "/pdpp/v1",
    pdppAuthRoutes({
      protocolProfile: "candidate-0.1.0",
      logger,
      store,
      tokens,
      sessions,
      resolveDeclaration: (sourceId) =>
        sourceId === snapshot.source_id ? snapshot : null,
      inventoryFor: () => inventory,
      currentSubjectId: (_c: Context) => OWNER,
      registeredClient: (clientId) =>
        clientId === "budget_example"
          ? {
              client_id: clientId,
              redirect_uris: [REDIRECT, MINIMUM_REFUSAL_REDIRECT],
            }
          : null,
      standingTermsFor: () => standingTerms,
    }),
  );
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

/**
 * Open a session and fetch the review, optionally with the owner's narrowing
 * in the query string — the same way the consent UI re-fetches after a choice.
 */
async function review(narrowing = "", body = v02Body()) {
  const ownerToken = scopedOwnerToken();
  const created = await post("/pdpp/v1/authorize", body);
  expect(created.status).toBe(201);
  const { session_id } = (await created.json()) as { session_id: string };

  const response = await app.request(
    `/pdpp/v1/authorize/${session_id}/review${narrowing}`,
    { headers: ownerAuth(ownerToken) },
  );
  return { sessionId: session_id, ownerToken, response };
}

describe("v0.2 authorize → review", () => {
  it("accepts a v0.2 selection request", async () => {
    const created = await post("/pdpp/v1/authorize", v02Body());
    expect(created.status).toBe(201);
  });

  it("rejects a malformed minimum as invalid_authorization_details", async () => {
    // The request-limit-vs-minimum conflict from PR #1's "Minimum window
    // exceeds request limit" scenario: only December is requested, October is
    // declared as the floor.
    const created = await post(
      "/pdpp/v1/authorize",
      v02Body({
        time_range: { since: "2025-12-01T00:00:00Z", until: YEAR.until },
        minimum: { time_range: Q4 },
      }),
    );
    expect(created.status).toBe(400);
    const body = (await created.json()) as { error: string };
    expect(body.error).toBe("invalid_authorization_details");
    expect(body).not.toHaveProperty("redirect_uri");
    expect(store.listGrantsForSubject(OWNER)).toEqual([]);
  });

  // The wire half of the independent review's finding 4. Core's own table
  // (`selection-malformed-json.test.ts`) proves validation returns a typed
  // failure instead of throwing; this proves what that is worth at the
  // boundary — a 400 with an RFC 9396 code, not the 500 a thrown TypeError
  // produced. The distinction matters to a client, which cannot retry its way
  // out of a 500 and cannot tell it from a broken server.
  it.each([
    ["minimum.time_range: null", { minimum: { time_range: null } }],
    ["fields: null", { fields: null }],
    ["resources: null", { resources: null }],
    ["time_range: null", { time_range: null }],
    ["minimum: an array", { minimum: [] }],
    ["fields: a string", { fields: "date" }],
  ])("answers 400, not 500, for %s in the body", async (_label, override) => {
    const created = await post("/pdpp/v1/authorize", v02Body(override));
    expect(created.status).toBe(400);
    const body = (await created.json()) as { error: string };
    expect(["invalid_request", "invalid_authorization_details"]).toContain(
      body.error,
    );
  });

  it("answers 400 for a malformed streams container", async () => {
    const malformed = v02Body();
    (malformed.authorization_details[0] as Record<string, unknown>).streams = [
      null,
    ];
    const created = await post("/pdpp/v1/authorize", malformed);
    expect(created.status).toBe(400);
  });

  it("shows the owner the ceiling, the floor, and each stream's necessity", async () => {
    const { response } = await review();
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      review: {
        data: {
          streams: Array<{
            name: string;
            fields: string[];
            necessity?: string;
            requested_fields?: string[];
            minimum?: { fields?: string[] };
          }>;
        };
      };
    };
    const transactions = body.review.data.streams.find(
      (s) => s.name === "transactions",
    )!;
    expect(transactions.necessity).toBe("required");
    expect(transactions.requested_fields).toEqual([
      "date",
      "amount",
      "merchant",
    ]);
    expect(transactions.minimum?.fields).toEqual(["date", "amount"]);

    const profile = body.review.data.streams.find((s) => s.name === "profile")!;
    expect(profile.necessity).toBe("optional");
  });

  it("does not add a schema-required field to the reviewed projection", async () => {
    // `private_note` is in `required_fields` and was not requested. Under
    // v0.1 the owner would have been shown it as unavoidable.
    const { response } = await review();
    const body = (await response.json()) as {
      review: { data: { streams: Array<{ name: string; fields: string[] }> } };
    };
    const transactions = body.review.data.streams.find(
      (s) => s.name === "transactions",
    )!;
    expect(transactions.fields).not.toContain("private_note");
  });
});

describe("the owner's narrowing survives the wire", () => {
  it("applies field, window, and decline choices from the query string", async () => {
    const { response } = await review(
      "?field[transactions]=date&field[transactions]=amount" +
        `&since[transactions]=${Q4.since}&until[transactions]=${Q4.until}` +
        "&decline[profile]=1",
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      review: {
        data: {
          streams: Array<{
            name: string;
            fields: string[];
            time_constraint?: { since?: string; until?: string };
          }>;
          omitted_streams?: string[];
        };
      };
    };
    expect(body.review.data.streams.map((s) => s.name)).toEqual([
      "transactions",
    ]);
    expect(body.review.data.streams[0].fields).toEqual(["date", "amount"]);
    expect(body.review.data.streams[0].time_constraint?.since).toBe(Q4.since);
    // The declined stream stays visible as declined rather than vanishing.
    expect(body.review.data.omitted_streams).toEqual(["profile"]);
  });

  it("refuses a narrowing below a required minimum with 403 access_denied", async () => {
    const { response } = await review("?field[transactions]=date");
    expect(response.status).toBe(403);
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe("access_denied");
  });

  it("refuses declining a required stream with 403 access_denied", async () => {
    const { response } = await review("?decline[transactions]=1");
    expect(response.status).toBe(403);
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe("access_denied");
  });

  it("clamps a narrowing that tries to widen past the request", async () => {
    const { response } = await review(
      "?since[transactions]=2019-01-01T00:00:00Z",
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      review: {
        data: {
          streams: Array<{ time_constraint?: { since?: string } }>;
        };
      };
    };
    expect(body.review.data.streams[0].time_constraint?.since).toBe(YEAR.since);
  });
});

describe("a final approval below a required minimum", () => {
  it.each([
    ["fields", { fields: { transactions: ["date"] } }],
    [
      "window",
      {
        time_ranges: {
          transactions: { since: "2025-12-01T00:00:00Z", until: Q4.until },
        },
      },
    ],
  ] as const)(
    "returns a terminal OAuth refusal for narrower %s",
    async (_kind, ownerChoices) => {
      const state = "original state + preserved";
      const { sessionId, ownerToken, response } = await review("", {
        ...v02Body(),
        redirect_uri: MINIMUM_REFUSAL_REDIRECT,
        state,
      });
      expect(response.status).toBe(200);
      const { review: reviewBody } = (await response.json()) as {
        review: { review_digest: string };
      };
      const saveGrantAndCode = vi.spyOn(store, "insertGrantWithAuthCode");
      const approvalPath = `/pdpp/v1/authorize/${sessionId}/approve`;

      const denied = await post(
        approvalPath,
        {
          review_digest: reviewBody.review_digest,
          owner_choices: ownerChoices,
        },
        ownerAuth(ownerToken),
      );
      expect(denied.status).toBe(403);
      expect(denied.headers.get("location")).toBeNull();
      expect(denied.headers.get("cache-control")).toBe("no-store");
      const failure = (await denied.json()) as {
        error: string;
        redirect_uri: string;
      };
      expect(failure).toEqual({
        error: "access_denied",
        redirect_uri: expect.any(String),
      });
      const callback = new URL(failure.redirect_uri);
      expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT);
      expect([...callback.searchParams]).toEqual([
        ["keep", "fixture"],
        ["error", "access_denied"],
        ["state", state],
      ]);
      expect(sessions.get(sessionId)?.status).toBe("denied");
      expect(sessions.get(sessionId)?.denial_reason).toBeUndefined();

      // The original review would have met the minimum. Even that decision
      // can no longer approve this terminally denied session.
      const retry = await post(
        approvalPath,
        { review_digest: reviewBody.review_digest },
        ownerAuth(ownerToken),
      );
      expect(retry.status).toBe(400);
      const retryBody = await retry.json();
      expect(retryBody).toMatchObject({ error: "access_denied" });
      expect(retryBody).not.toHaveProperty("redirect_uri");
      expect(saveGrantAndCode).not.toHaveBeenCalled();
      expect(store.listGrantsForSubject(OWNER)).toEqual([]);
    },
  );
});

describe("a final approval whose required stream has no eligible instance", () => {
  it("returns a terminal OAuth refusal and keeps the reason for the owner", async () => {
    const state = "required stream state";
    const { sessionId, ownerToken, response } = await review("", {
      ...v02Body(),
      redirect_uri: MINIMUM_REFUSAL_REDIRECT,
      state,
    });
    expect(response.status).toBe(200);
    const { review: reviewBody } = (await response.json()) as {
      review: { review_digest: string };
    };
    const saveGrantAndCode = vi.spyOn(store, "insertGrantWithAuthCode");

    // The required stream's connection is gone by the time the owner
    // approves; the optional stream keeps its own.
    streamsWithoutInstance = new Set(["transactions"]);
    const denied = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      { review_digest: reviewBody.review_digest },
      ownerAuth(ownerToken),
    );
    expect(denied.status).toBe(403);
    expect(denied.headers.get("cache-control")).toBe("no-store");
    const failure = (await denied.json()) as {
      error: string;
      redirect_uri: string;
    };
    expect(failure).toEqual({
      error: "access_denied",
      redirect_uri: expect.any(String),
    });
    const callback = new URL(failure.redirect_uri);
    expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT);
    expect([...callback.searchParams]).toEqual([
      ["keep", "fixture"],
      ["error", "access_denied"],
      ["state", state],
    ]);
    expect(sessions.get(sessionId)?.status).toBe("denied");
    expect(saveGrantAndCode).not.toHaveBeenCalled();
    expect(store.listGrantsForSubject(OWNER)).toEqual([]);
  });
});

describe("the narrowed grant reaches the client", () => {
  it("links exact ingress after session expiry and reads back only what the final review carried", async () => {
    const body = v02Body();
    const narrowing =
      "?field[transactions]=date&field[transactions]=amount" +
      `&since[transactions]=${Q4.since}&until[transactions]=${Q4.until}&decline[profile]=1`;
    async function approve(parameters: typeof body) {
      const opened = await review(narrowing, parameters);
      expect(opened.response.status).toBe(200);
      const reviewed = (await opened.response.json()) as {
        review: {
          review_digest: string;
          data: {
            streams: {
              name: string;
              required_fields?: string[];
              time_constraint?: { since: string; until: string };
            }[];
          };
        };
      };
      const approved = await post(
        `/pdpp/v1/authorize/${opened.sessionId}/approve`,
        {
          review_digest: reviewed.review.review_digest,
          owner_choices: {
            fields: { transactions: ["date", "amount"] },
            time_ranges: { transactions: Q4 },
            declined_streams: ["profile"],
          },
        },
        ownerAuth(opened.ownerToken),
      );
      expect(approved.status).toBe(200);
      return {
        ...opened,
        reviewed: reviewed.review,
        grantId: ((await approved.json()) as { grant_id: string }).grant_id,
      };
    }
    const original = await approve(body);
    const pending = sessions.get(original.sessionId);
    if (!pending) throw new Error("fixture needs its disposable session");
    pending.expires_at = new Date(0).toISOString();
    expect(
      sessions.snapshot(new Date()).map((row) => row.session_id),
    ).not.toContain(original.sessionId);
    const consent = (query: string, headers = ownerAuth(original.ownerToken)) =>
      app.request(`/pdpp/v1/owner/grants/consent?${query}`, { headers });
    const originalRead = await consent(`grant_id=${original.grantId}`);
    expect(originalRead.status).toBe(200);
    const linked = (await originalRead.json()) as { requestDigest: string };
    expect(linked.requestDigest).toMatch(/^[0-9a-f]{64}$/u);
    const rendered = original.reviewed.data.streams.find(
      (stream) => stream.name === "transactions",
    );
    expect(rendered?.time_constraint).toMatchObject(Q4);
    expect(rendered?.time_constraint?.since).not.toBe(YEAR.since);
    expect(rendered?.required_fields).toBeUndefined();
    expect(linked).toMatchObject({
      reviewDigest: original.reviewed.review_digest,
      // The review carried a window and no required-field list; the list reads back as null, never inferred.
      approvedMinimum: [
        { stream: "transactions", requiredFields: null, window: Q4 },
      ],
      evidence: { streams: [{ name: "transactions", time_window: Q4 }] },
    });
    expect(linked).not.toHaveProperty("attemptId");
    expect(linked).not.toHaveProperty("session_id");
    const query = `request_digest=${linked.requestDigest}`;
    expect(await (await consent(query)).json()).toEqual(linked);
    const absent = await consent(`request_digest=${"f".repeat(64)}`);
    expect(absent.status).toBe(404);
    const absentBody = await absent.json();
    for (const foreign of [
      { subjectId: "fictional-other-owner" },
      {
        subjectId: OWNER,
        sourceId: "https://fixture.invalid/unrelated-source",
      },
      { subjectId: OWNER, instanceIds: ["fictional-other-instance"] },
    ]) {
      const hidden = await consent(
        query,
        ownerAuth(tokens.issueOwnerToken(foreign).access_token),
      );
      expect(hidden.status).toBe(404);
      expect(await hidden.json()).toEqual(absentBody);
    }
    const reversed = Object.fromEntries(
      Object.entries(body).reverse(),
    ) as typeof body;
    const repeated = await approve(reversed);
    expect(repeated.grantId).not.toBe(original.grantId);
    expect(
      await (await consent(`grant_id=${repeated.grantId}`)).json(),
    ).toMatchObject({
      requestDigest: linked.requestDigest,
    });
    const ambiguous = await consent(query);
    expect(ambiguous.status).toBe(200);
    expect(await ambiguous.json()).toEqual({ ambiguous: true });
  });

  it("never exposes an approved link for a denied request", async () => {
    const opened = await review();
    expect(opened.response.status).toBe(200);
    const attempt = sessions.get(opened.sessionId)?.authorization_attempt;
    if (!attempt) throw new Error("fixture needs the isolated ingress attempt");
    const denied = await post(
      `/pdpp/v1/authorize/${opened.sessionId}/deny`,
      {},
      ownerAuth(opened.ownerToken),
    );
    expect(denied.status).toBe(200);
    const lookup = await app.request(
      `/pdpp/v1/owner/grants/consent?request_digest=${attempt.requestDigest}`,
      { headers: ownerAuth(opened.ownerToken) },
    );
    expect(lookup.status).toBe(404);
  });

  it("keeps the ingress link through a snapshot and restore of the pending session", async () => {
    const opened = await review();
    expect(opened.response.status).toBe(200);
    const before = sessions.get(opened.sessionId)?.authorization_attempt;
    expect(before?.requestDigest).toMatch(/^[0-9a-f]{64}$/u);
    const restored = new AuthorizationSessionStore(
      JSON.parse(JSON.stringify(sessions.snapshot(new Date()))),
    );
    expect(restored.get(opened.sessionId)?.authorization_attempt).toEqual(
      before,
    );
  });

  it("refuses a second approval of one attempt whole instead of backing two grants with it", async () => {
    const opened = await review();
    const reviewed = (await opened.response.json()) as {
      review: { review_digest: string };
    };
    const approve = () =>
      post(
        `/pdpp/v1/authorize/${opened.sessionId}/approve`,
        { review_digest: reviewed.review.review_digest },
        ownerAuth(opened.ownerToken),
      );
    const first = await approve();
    expect(first.status).toBe(200);
    // The crash window: the grant committed but the session never left "pending".
    const session = sessions.get(opened.sessionId);
    if (!session) throw new Error("fixture needs its session");
    session.status = "pending";
    const second = await approve();
    expect(second.status).toBe(409);
    const consent = await app.request(
      `/pdpp/v1/owner/grants/consent?request_digest=${session.authorization_attempt?.requestDigest}`,
      { headers: ownerAuth(opened.ownerToken) },
    );
    expect(consent.status).toBe(200);
    expect(await consent.json()).not.toHaveProperty("ambiguous");
  });

  it("holds an unbound attempt longer than any pending session lives", () => {
    expect(AUTHORIZATION_ATTEMPT_RETENTION_MS).toBeGreaterThan(
      REVIEW_SESSION_TTL_SECONDS * 1000 * 100,
    );
  });

  it("issues and returns the complete narrowed grant", async () => {
    const narrowing =
      "?field[transactions]=date&field[transactions]=amount" +
      `&since[transactions]=${Q4.since}&until[transactions]=${Q4.until}` +
      "&decline[profile]=1";
    const { sessionId, ownerToken, response } = await review(narrowing);
    const reviewed = (await response.json()) as {
      review: { review_digest: string };
    };

    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      {
        review_digest: reviewed.review.review_digest,
        // The approval carries the same narrowing the review was rendered
        // with. A different one re-derives a different digest and fails.
        owner_choices: {
          fields: { transactions: ["date", "amount"] },
          time_ranges: { transactions: Q4 },
          declined_streams: ["profile"],
        },
      },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(200);
    const { redirect_uri } = (await approved.json()) as {
      redirect_uri: string;
    };
    const code = new URL(redirect_uri).searchParams.get("code")!;

    const redeemed = await postForm("/pdpp/v1/token", {
      grant_type: "authorization_code",
      code,
      client_id: "budget_example",
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
    });
    expect(redeemed.status).toBe(200);
    const issued = (await redeemed.json()) as {
      access_token: string;
      authorization_details: Array<{ type: string; grant: Grant }>;
    };

    const [entry] = issued.authorization_details;
    expect(entry.type).toBe(PDPP_DATA_ACCESS_TYPE_V02);
    expect(entry.grant.version).toBe(PDPP_GRANT_VERSION_V02);

    // Approved: the narrowed shape only.
    expect(entry.grant.streams).toHaveLength(1);
    expect(entry.grant.streams[0].fields).toEqual(["date", "amount"]);
    expect(entry.grant.streams[0].time_constraint).toEqual({
      field: "date",
      ...Q4,
    });

    // Requested: the ceiling, so the client can see what the owner removed.
    expect(entry.grant.requested?.streams[0].fields).toEqual([
      "date",
      "amount",
      "merchant",
    ]);
    expect(entry.grant.requested?.omitted_streams).toEqual(["profile"]);

    // Commitments travel as first-class grant members.
    expect(entry.grant.retention).toEqual({
      max_duration: "P30D",
      on_expiry: "delete",
    });
    expect(entry.grant.purpose_code).toBe(
      "https://apps.example.com/purposes/budget",
    );
  });

  it("rejects an approval whose narrowing is not the reviewed one", async () => {
    // The owner reviewed the unnarrowed request; the approval claims a
    // narrowing. 409 stale_review, so the UI re-fetches rather than issuing.
    const { sessionId, ownerToken, response } = await review();
    const reviewed = (await response.json()) as {
      review: { review_digest: string };
    };

    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      {
        review_digest: reviewed.review.review_digest,
        owner_choices: { fields: { transactions: ["date", "amount"] } },
      },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(409);
    const body = (await approved.json()) as { error: string };
    expect(body.error).toBe("stale_review");
  });
});

describe("recipient commitments over the wire", () => {
  it("refuses an owner condition outside recipient authority with 409", async () => {
    const { response } = await review(
      "?retention_max_duration=P7D&retention_on_expiry=delete",
    );
    expect(response.status).toBe(409);
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe("invalid_authorization_details");
  });

  it("accepts an owner condition the recipient's standing terms cover", async () => {
    standingTerms = {
      id: "https://apps.example.com/terms/data-handling",
      version: "2026-08-01",
      accepted_retention: [{ max_duration: "P7D", on_expiry: "delete" }],
    };
    const { response } = await review(
      "?retention_max_duration=P7D&retention_on_expiry=delete",
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      review: { policy: { retention?: { max_duration: string } } };
    };
    // The owner sees their own covered condition, not the client's ask.
    expect(body.review.policy.retention?.max_duration).toBe("P7D");
  });
});

describe("candidate opt-in survives HTTP review and approval", () => {
  it.each(["approve", "decline", "field", "since", "until"])(
    "rejects line breaks in %s names only after parsing them",
    async (axis) => {
      const params = new URLSearchParams();
      params.append(
        `${axis}[unknown\nstream]`,
        axis === "approve" ? "true" : "date",
      );
      const { response } = await review(
        `?${params.toString()}`,
        candidateBody(),
      );

      expect(response.status).toBe(400);
      expect((await response.json()).error).toBe("invalid_owner_choices");
    },
  );

  it.each(["__proto__", "constructor", "toString"])(
    "rejects %s field names as candidate owner choices",
    async (name) => {
      const params = new URLSearchParams();
      params.append(`field[${name}]`, "date");
      const { response } = await review(
        `?${params.toString()}`,
        candidateBody(),
      );

      expect(response.status).toBe(400);
      expect((await response.json()).error).toBe("invalid_owner_choices");
    },
  );

  it.each(
    ["since", "until"].flatMap((axis) =>
      ["__proto__", "constructor", "toString"].map((name) => [axis, name]),
    ),
  )("recognizes %s[%s] as an own time-range choice", async (axis, name) => {
    const params = new URLSearchParams();
    params.append(`${axis}[${name}]`, "2025-01-01T00:00:00Z");
    const { response } = await review(`?${params.toString()}`, candidateBody());

    expect(response.status).toBe(400);
    expect((await response.json()).error).toBe("invalid_owner_choices");
    if (name === "__proto__") expect(Reflect.get({}, axis)).toBeUndefined();
  });

  it.each(["__proto__", "constructor", "toString"])(
    "accepts %s as an instance choice name without throwing",
    async (name) => {
      const params = new URLSearchParams();
      params.append(`instance[${name}]`, INSTANCE);
      const { response } = await review(
        `?${params.toString()}`,
        candidateBody(),
      );

      expect(response.status).toBe(200);
    },
  );

  it("retains an optional stream only with affirmative review and approval choices", async () => {
    const body = candidateBody();
    const ownerToken = scopedOwnerToken();
    const created = await post("/pdpp/v1/authorize", body);
    expect(created.status).toBe(201);
    const { session_id } = await created.json();
    for (const query of [
      "approve[transactions]=false",
      "approve[unknown]=true",
      "approve[transactions]=true&decline[transactions]=true",
    ]) {
      const invalid = await app.request(
        `/pdpp/v1/authorize/${session_id}/review?${query}`,
        { headers: ownerAuth(ownerToken) },
      );
      expect(invalid.status).toBe(400);
      expect((await invalid.json()).error).toBe("invalid_owner_choices");
    }
    const defaultReview = await app.request(
      `/pdpp/v1/authorize/${session_id}/review`,
      { headers: ownerAuth(ownerToken) },
    );
    expect(defaultReview.status).toBe(200);
    expect(
      (await defaultReview.json()).review.data.streams.map(
        (s: { name: string }) => s.name,
      ),
    ).toEqual(["profile"]);
    const selected = await app.request(
      `/pdpp/v1/authorize/${session_id}/review?approve[transactions]=true`,
      { headers: ownerAuth(ownerToken) },
    );
    expect(selected.status).toBe(200);
    const reviewed = await selected.json();
    expect(
      reviewed.review.data.streams.map((s: { name: string }) => s.name),
    ).toEqual(["profile", "transactions"]);
    const approved = await post(
      `/pdpp/v1/authorize/${session_id}/approve`,
      {
        review_digest: reviewed.review.review_digest,
        owner_choices: { approved_streams: ["transactions"] },
      },
      ownerAuth(ownerToken),
    );
    expect(approved.status).toBe(200);
    const result = await approved.json();
    const grant = store.getGrant(result.grant_id)?.grant;
    expect(grant?.version).toBe("0.1.0-candidate");
    expect(grant?.streams.map((s) => s.name)).toEqual([
      "profile",
      "transactions",
    ]);
  });

  it("reads the rendered candidate floor and selected window instead of the requested interval", async () => {
    const body = candidateBody();
    const detail = body.authorization_details[0];
    if (!detail) throw new Error("fixture needs its authorization detail");
    const headers = ownerAuth(scopedOwnerToken());
    const created = await post(
      "/pdpp/v1/authorize",
      {
        ...body,
        authorization_details: [
          {
            ...detail,
            streams: [
              {
                name: "transactions",
                necessity: "required",
                fields: ["date", "amount"],
                time_range: YEAR,
              },
            ],
          },
        ],
      },
      headers,
    );
    expect(created.status).toBe(201);
    const { session_id: sessionId } = (await created.json()) as {
      session_id: string;
    };
    const shown = await app.request(
      `/pdpp/v1/authorize/${sessionId}/review?since[transactions]=${Q4.since}&until[transactions]=${Q4.until}`,
      { headers },
    );
    expect(shown.status).toBe(200);
    const { review: reviewed } = (await shown.json()) as {
      review: {
        review_digest: string;
        data: {
          streams: {
            required_fields?: string[];
            time_constraint?: { since?: string; until?: string };
          }[];
        };
      };
    };
    const rendered = reviewed.data.streams[0];
    expect(rendered?.required_fields).toEqual(["date", "private_note"]);
    expect(rendered?.time_constraint).toMatchObject(Q4);
    expect(rendered?.time_constraint?.since).not.toBe(YEAR.since);
    const approved = await post(
      `/pdpp/v1/authorize/${sessionId}/approve`,
      {
        review_digest: reviewed.review_digest,
        owner_choices: { time_ranges: { transactions: Q4 } },
      },
      headers,
    );
    expect(approved.status).toBe(200);
    const { grant_id: grantId } = (await approved.json()) as {
      grant_id: string;
    };
    const consent = await app.request(
      `/pdpp/v1/owner/grants/consent?grant_id=${grantId}`,
      { headers },
    );
    expect(consent.status).toBe(200);
    expect(await consent.json()).toMatchObject({
      reviewDigest: reviewed.review_digest,
      approvedMinimum: [
        {
          stream: "transactions",
          requiredFields: ["date", "private_note"],
          window: Q4,
        },
      ],
    });
  });
});

it("refuses a candidate request in the default current deployment profile", async () => {
  const current = pdppAuthRoutes({
    logger,
    store,
    tokens,
    sessions,
    resolveDeclaration: () => snapshot,
    inventoryFor: () => inventory,
    currentSubjectId: () => OWNER,
    registeredClient: (clientId) => ({
      client_id: clientId,
      redirect_uris: [REDIRECT],
    }),
  });
  const request = {
    ...v02Body(),
    authorization_details: [
      {
        type: "https://pdpp.dev/data-access/candidate-0.1.0",
        source: { id: snapshot.source_id },
        purpose_code: "https://apps.example.com/purposes/budget",
        access_mode: "continuous",
        streams: [{ name: "profile", necessity: "required", fields: ["id"] }],
      },
    ],
  };
  const response = await current.request("/authorize", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...ownerAuth(scopedOwnerToken()),
    },
    body: JSON.stringify(request),
  });
  expect(response.status).toBe(400);
  expect((await response.json()).error).toBe("invalid_authorization_details");
});
