/**
 * GET /pdpp/v1/owner/grants/consent: the declaration display text the owner was
 * shown and approved for a grant (Core 7.2-13), and the retained consent
 * evidence itself, read through the owner's own token.
 */

import { Hono } from "hono";
import pino from "pino";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuthorizationSessionStore,
  openPdppAuthStore,
  PdppTokenService,
  type DeclarationSnapshot,
  type Grant,
  type PdppAuthStore,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import { pdppAuthRoutes } from "./pdpp-auth.js";

const SUBJECT = "0xowner";
const CHAT = "https://registry.pdpp.dev/connectors/chat";
const MAIL = "https://registry.pdpp.dev/connectors/mail";

const declaration = (id: string): DeclarationSnapshot => ({
  source_id: id,
  source_kind: "connector",
  version: "v1",
  digest: "d".repeat(64),
  streams: [
    { name: "s", fields: ["id"], required_fields: ["id"], primary_key: ["id"] },
  ],
});

const grant = (id: string, sourceId: string): Grant =>
  ({
    version: "0.1.0",
    grant_id: id,
    issued_at: new Date().toISOString(),
    subject: { id: "pws_x" },
    client: { client_id: "app" },
    source: { kind: "connector", id: sourceId },
    source_declaration: { version: "v1" },
    purpose_code: "https://pdpp.dev/purpose/personalization",
    access_mode: "continuous",
    streams: [
      {
        name: "s",
        instance_ids: ["i"],
        fields: ["id"],
        required_fields: ["id"],
      },
    ],
  }) as Grant;

let store: PdppAuthStore;
let tokens: PdppTokenService;
let app: Hono;

beforeEach(() => {
  store = openPdppAuthStore(":memory:");
  tokens = new PdppTokenService(store);
  app = new Hono();
  app.route(
    "/pdpp/v1",
    pdppAuthRoutes({
      logger: pino({ level: "silent" }),
      store,
      tokens,
      sessions: new AuthorizationSessionStore(),
      issuer: "https://ps.example",
      resolveDeclaration: (id) => declaration(id),
      inventoryFor: () => ({ eligibleFor: () => ["i"] }),
      currentSubjectId: () => SUBJECT,
      ownerSubjectId: () => SUBJECT,
    }),
  );
  store.insertGrant({
    grant: grant("with-text", CHAT),
    subjectId: SUBJECT,
    reviewDigest: "digest-not-for-the-owner",
    consentEvidence: {
      review_digest: "digest-not-for-the-owner",
      approved_at: "2031-02-03T04:05:06.000Z",
      declaration: { source_id: CHAT, version: "v7", digest: "e".repeat(64) },
      streams: [
        {
          name: "s",
          required_fields: ["id", "kept-floor"],
          time_window: {
            type: "date",
            since: "2030-01-02",
            until: "2030-03-04",
          },
        },
      ],
      client_claims: { attributed_to: "App", commitments: ["a claim"] },
      recipient_terms: { id: "terms/stored", version: "9.9" },
      displayed: {
        client: { client_id: "app", display_name: "App" },
        display_values: [
          { id: "display.name", value: "Chat", language: "en" },
          { id: "streams[contacts].display.label", value: "Who you chat with" },
          { id: 7, value: "not a string id" },
          { id: "streams[x].display.label", value: 3 },
          "not an object",
        ],
      },
    },
  });
  store.insertGrant({
    grant: grant("no-text", CHAT),
    subjectId: SUBJECT,
    reviewDigest: "r",
  });
  store.insertGrant({
    grant: grant("other-source", MAIL),
    subjectId: SUBJECT,
    reviewDigest: "r",
    consentEvidence: {
      displayed: {
        client: { client_id: "app", display_name: "App" },
        display_values: [{ id: "display.name", value: "Mail" }],
      },
    },
  });
  store.insertGrant({
    grant: grant("someone-elses", CHAT),
    subjectId: "0xsomeoneelse",
    reviewDigest: "r",
    consentEvidence: {
      displayed: {
        client: { client_id: "app", display_name: "App" },
        display_values: [{ id: "display.name", value: "Private" }],
      },
    },
  });
});

afterEach(() => store.close());

const ownerToken = (sourceId?: string) =>
  tokens.issueOwnerToken({ subjectId: SUBJECT, ...(sourceId && { sourceId }) })
    .access_token;

const read = (query: string, token: string | undefined = ownerToken()) =>
  app.request(`/pdpp/v1/owner/grants/consent${query}`, {
    ...(token && { headers: { authorization: `Bearer ${token}` } }),
  });

describe("GET /pdpp/v1/owner/grants/consent", () => {
  it("returns the retained display text with its exact string and language, and nothing else of the evidence", async () => {
    const res = await read("?grant_id=with-text");
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.display_values).toEqual([
      { id: "display.name", value: "Chat", language: "en" },
      { id: "streams[contacts].display.label", value: "Who you chat with" },
    ]);
  });

  it("returns the retained evidence members exactly as stored, not rebuilt from defaults or the current declaration", async () => {
    const res = await read("?grant_id=with-text");
    const body = (await res.json()) as { grant_id: string; evidence: unknown };
    expect(body.grant_id).toBe("with-text");
    expect(body.evidence).toEqual(store.getConsentEvidence("with-text"));
    expect(body.evidence).toMatchObject({
      review_digest: "digest-not-for-the-owner",
      approved_at: "2031-02-03T04:05:06.000Z",
      declaration: { source_id: CHAT, version: "v7", digest: "e".repeat(64) },
      streams: [
        {
          name: "s",
          required_fields: ["id", "kept-floor"],
          time_window: {
            type: "date",
            since: "2030-01-02",
            until: "2030-03-04",
          },
        },
      ],
      recipient_terms: { id: "terms/stored", version: "9.9" },
    });
  });

  it("answers an empty list for a grant that retained no display text", async () => {
    const res = await read("?grant_id=no-text");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      requestDigest: null,
      reviewDigest: null,
      approvedMinimum: null,
      grant_id: "no-text",
      display_values: [],
      evidence: null,
    });
  });

  it("expires an unbound attempt at 24 hours without deleting an approved link", () => {
    const receivedAt = new Date("2031-02-03T00:00:00.000Z");
    const scope = { subjectId: SUBJECT, sourceId: CHAT, receivedAt };
    const unbound = {
      attemptId: "11111111-1111-4111-8111-111111111111",
      requestDigest: "a".repeat(64),
      instanceIds: null,
    };
    const bound = {
      attemptId: "22222222-2222-4222-8222-222222222222",
      requestDigest: "a".repeat(64),
      instanceIds: null,
    };
    const next = {
      attemptId: "33333333-3333-4333-8333-333333333333",
      requestDigest: "c".repeat(64),
      instanceIds: null,
    };
    store.recordAuthorizationAttempt({ ...scope, attempt: unbound });
    store.recordAuthorizationAttempt({ ...scope, attempt: bound });
    for (const changed of [
      { ...scope, attempt: { ...unbound, requestDigest: "e".repeat(64) } },
      { ...scope, subjectId: "fictional-other-owner", attempt: unbound },
      {
        ...scope,
        attempt: { ...unbound, instanceIds: ["fictional-other-instance"] },
      },
    ]) {
      expect(() => store.recordAuthorizationAttempt(changed)).toThrow(
        "Authorization attempt does not match its recorded scope and digest",
      );
    }
    const bind = (id: string, attempt: typeof bound) =>
      store.insertGrantWithAuthCode({
        grant: grant(id, CHAT),
        subjectId: SUBJECT,
        reviewDigest: "b".repeat(64),
        authorizationApproval: {
          attempt,
          approvedMinimum: [
            { stream: "s", requiredFields: ["id"], window: null },
          ],
        },
        code: `fictional-code-for-${id}`,
        authCode: {
          grantId: id,
          clientId: "app",
          redirectUri: "https://fixture.invalid/callback",
          codeChallenge: null,
          codeChallengeMethod: null,
          expiresAt: "2031-02-05T00:00:00.000Z",
        },
      });
    bind("bound-attempt-test", bound);
    expect(() => bind("duplicate-bound-id-test", bound)).toThrow();
    expect(store.getGrant("duplicate-bound-id-test")).toBeNull();
    store.recordAuthorizationAttempt({
      ...scope,
      attempt: unbound,
      receivedAt: new Date("2031-02-03T01:00:00.000Z"),
    });
    store.recordAuthorizationAttempt({
      ...scope,
      attempt: next,
      receivedAt: new Date("2031-02-04T00:00:00.000Z"),
    });
    expect(store.getRequestApprovalLink("bound-attempt-test")).toMatchObject({
      requestDigest: bound.requestDigest,
    });
    expect(() => bind("expired-attempt-test", unbound)).toThrow(
      "Authorization approval has no matching ingress and review",
    );
    expect(store.getGrant("expired-attempt-test")).toBeNull();
  });

  it("retains an older review digest but never infers a missing request or minimum link", async () => {
    const reviewDigest = "e".repeat(64);
    store.insertGrant({
      grant: grant("legacy-digest-only", CHAT),
      subjectId: SUBJECT,
      reviewDigest,
    });
    const res = await read("?grant_id=legacy-digest-only");
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({
      requestDigest: null,
      reviewDigest,
      approvedMinimum: null,
    });
  });

  it("answers not found for an unknown grant and for another subject's grant", async () => {
    expect((await read("?grant_id=missing")).status).toBe(404);
    const other = await read("?grant_id=someone-elses");
    expect(other.status).toBe(404);
    expect(await other.text()).not.toContain("Private");
  });

  it("keeps a source-scoped owner token to its own source", async () => {
    expect((await read("?grant_id=with-text", ownerToken(CHAT))).status).toBe(
      200,
    );
    expect(
      (await read("?grant_id=other-source", ownerToken(CHAT))).status,
    ).toBe(404);
  });

  it("requires the grant id and an owner token", async () => {
    expect((await read("")).status).toBe(400);
    expect((await read("?grant_id=with-text", "")).status).toBe(401);
  });
});
