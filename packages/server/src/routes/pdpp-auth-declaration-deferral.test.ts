/**
 * AS-11a, AS-11c (compound resource keys) and the stream, field, view and time
 * checks that need the source's declaration.
 *
 * spec-core, "Authorization privacy boundary": "The AS MUST NOT return a
 * client-visible declaration-dependent validation error for an unapproved
 * source or stream. It MAY explain the failure within authenticated owner
 * review. The `invalid_authorization_details` error remains for public
 * invalidity, such as unknown members, invalid value grammar, and unsupported
 * public capabilities." A Personal Server accepts declarations per owner, so
 * "unknown stream", "unknown field", "wrong key arity" and "wrong bound type"
 * are all declaration-dependent: they must open the same session a valid
 * request opens and refuse only inside authenticated review.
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
  type PdppAuthStore,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import { pdppAuthRoutes } from "./pdpp-auth.js";

const OWNER = "user_abc123";
const CLIENT = "music_recommendations";
const REDIRECT = "https://app.example.com/callback";
const SOURCE_ID = "https://registry.pdpp.dev/connectors/spotify";
const CHALLENGE = computeS256Challenge(
  "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
);

const DECLARATION: DeclarationSnapshot = {
  source_id: SOURCE_ID,
  source_kind: "connector",
  version: "v1",
  digest: "d".repeat(64),
  streams: [
    {
      name: "plays",
      fields: ["id", "track", "played_at"],
      required_fields: ["id"],
      primary_key: ["id"],
      consent_time_field: "played_at",
      schema: {
        properties: { played_at: { type: "string", format: "date-time" } },
      },
    },
    {
      name: "playlist_tracks",
      fields: ["playlist_id", "position", "track"],
      required_fields: ["playlist_id", "position"],
      primary_key: ["playlist_id", "position"],
    },
  ],
  views: [{ name: "summary", fields: ["track"] }],
};

function requestWith(stream: Record<string, unknown>) {
  return {
    client_id: CLIENT,
    redirect_uri: REDIRECT,
    state: "st-1",
    code_challenge: CHALLENGE,
    code_challenge_method: "S256",
    client_display: { name: "Concert Finder" },
    authorization_details: [
      {
        type: PDPP_DATA_ACCESS_TYPE,
        source: { id: SOURCE_ID },
        purpose_code: "https://pdpp.dev/purpose/personalization",
        access_mode: "single_use",
        streams: [{ necessity: "required", ...stream }],
      },
    ],
  };
}

const CONTROL = requestWith({ name: "plays", fields: ["id", "track"] });

/** Each of these needs the owner's declaration to be judged invalid. */
const DECLARATION_DEPENDENT: Record<string, Record<string, unknown>> = {
  "an unknown stream": { name: "no_such_stream", fields: ["id"] },
  "an unknown field": { name: "plays", fields: ["id", "no_such_field"] },
  "an unknown view": { name: "plays", view: "no_such_view" },
  "a time_range on a stream with no consent_time_field": {
    name: "playlist_tracks",
    fields: ["playlist_id"],
    time_range: { since: "2026-01-01T00:00:00Z" },
  },
  "a date bound on a date-time field": {
    name: "plays",
    fields: ["id"],
    time_range: { since: "2026-01-01" },
  },
  "a simple key on a compound-key stream": {
    name: "playlist_tracks",
    fields: ["playlist_id"],
    resources: ["pl_1"],
  },
  "a one-part key on a two-part compound key": {
    name: "playlist_tracks",
    fields: ["playlist_id"],
    resources: [JSON.stringify(["pl_1"])],
  },
  "a non-string key part": {
    name: "playlist_tracks",
    fields: ["playlist_id"],
    resources: [JSON.stringify(["pl_1", 2])],
  },
  "a compound key spelled with whitespace": {
    name: "playlist_tracks",
    fields: ["playlist_id"],
    resources: ['[ "pl_1","1"]'],
  },
  "a compound key spelled with an escaped character": {
    name: "playlist_tracks",
    fields: ["playlist_id"],
    resources: ['["pl_\\u0031","1"]'],
  },
  "a compound key with an empty part": {
    name: "playlist_tracks",
    fields: ["playlist_id"],
    resources: [JSON.stringify(["pl_1", ""])],
  },
  "an unterminated compound key": {
    name: "playlist_tracks",
    fields: ["playlist_id"],
    resources: ['["pl_1","1"'],
  },
  "a compound key on a simple-key stream": {
    name: "plays",
    fields: ["id"],
    resources: [JSON.stringify(["a", "b"])],
  },
};

let dir: string;
let store: PdppAuthStore;
let sessions: AuthorizationSessionStore;
let app: Hono;
let ownerToken: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-deferral-"));
  store = openPdppAuthStore(join(dir, "auth.db"));
  const tokens = new PdppTokenService(store);
  sessions = new AuthorizationSessionStore();
  app = new Hono();
  app.route(
    "/pdpp/v1",
    pdppAuthRoutes({
      logger: pino({ level: "silent" }),
      store,
      tokens,
      sessions,
      resolveDeclaration: (id) => (id === SOURCE_ID ? DECLARATION : null),
      inventoryFor: () => ({ eligibleFor: () => ["inst-1"] }),
      currentSubjectId: (c: Context) => {
        const h = c.req.header("authorization");
        if (!h) return null;
        const ctx = tokens.resolveToken(h.slice(7));
        return ctx.active && ctx.tokenKind === "owner" ? OWNER : null;
      },
      registeredClient: (id) =>
        id === CLIENT ? { client_id: id, redirect_uris: [REDIRECT] } : null,
    }),
  );
  ownerToken = tokens.issueOwnerToken({
    subjectId: OWNER,
    sourceId: SOURCE_ID,
  }).access_token;
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

function authorize(body: unknown) {
  return app.request("/pdpp/v1/authorize", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${ownerToken}`,
    },
    body: JSON.stringify(body),
  });
}

function shapeOf(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(shapeOf);
  if (value !== null && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => [k, shapeOf(v)]),
    );
  return typeof value;
}

describe("a declaration-dependent failure is not a client-visible validation error", () => {
  it.each(Object.entries(DECLARATION_DEPENDENT))(
    "opens the same session for %s and refuses it only in owner review",
    async (_name, stream) => {
      const control = await authorize(CONTROL);
      expect(control.status).toBe(201);
      const controlBody = await control.json();

      const response = await authorize(requestWith(stream));
      expect(response.status).toBe(201);
      const body = (await response.json()) as { session_id: string };
      expect(shapeOf(body)).toEqual(shapeOf(controlBody));
      expect(Object.fromEntries(response.headers)).toEqual(
        Object.fromEntries(control.headers),
      );

      // The owner, and only the owner, is told the request cannot be approved.
      const review = await app.request(
        `/pdpp/v1/authorize/${body.session_id}/review`,
        { headers: { authorization: `Bearer ${ownerToken}` } },
      );
      expect(review.status).toBe(403);
      expect(((await review.json()) as { error: string }).error).toBe(
        "access_denied",
      );

      // The client sees what an owner's decline produces, and nothing else.
      const denied = await app.request(
        `/pdpp/v1/authorize/${body.session_id}/deny`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${ownerToken}`,
          },
          body: "{}",
        },
      );
      expect(await denied.json()).toEqual({
        redirect_uri: `${REDIRECT}?error=access_denied&state=st-1`,
      });
      expect(store.listGrantsForSubject(OWNER)).toEqual([]);
    },
  );
});
