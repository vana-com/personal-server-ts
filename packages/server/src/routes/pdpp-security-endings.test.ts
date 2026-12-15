/**
 * Oracles for the operator security ending (`POST /pdpp/security-endings`,
 * PDPP Core AS item 46, case P7).
 *
 * A real SQLite store and token service stand behind the route: what is
 * measured is that the app's tokens stop working, that no erasure instruction
 * is created, and that the owner view carries the reason, not that a mock was
 * called.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import pino from "pino";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  GrantLifecycleService,
  PDPP_GRANT_VERSION,
  PdppTokenService,
  type Grant,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import {
  openPdppAuthStore,
  type PdppAuthStore,
} from "@opendatalabs/personal-server-ts-core/pdpp/node";
import { pdppSecurityEndingRoutes } from "./pdpp-security-endings.js";

const logger = pino({ level: "silent" });
const OPERATOR = "operator-secret";
const OWNER_TOKEN = "owner-token-not-the-operator";
const OWNER = "user_abc123";
const REDIRECT = "https://app.example.com/callback";

let dir: string;
let store: PdppAuthStore;
let tokens: PdppTokenService;
let lifecycle: GrantLifecycleService;
let seq = 0;

function build(operatorToken: string | null = OPERATOR) {
  const app = new Hono();
  app.route(
    "/pdpp",
    pdppSecurityEndingRoutes({
      logger,
      lifecycle,
      ...(operatorToken !== null && { operatorToken }),
    }),
  );
  return app;
}

/** A grant with a delivered access token and refresh token. */
function issue(clientId: string) {
  seq += 1;
  const grant: Grant = {
    version: PDPP_GRANT_VERSION,
    grant_id: `grt_se_${seq}`,
    issued_at: new Date(Date.now() + seq).toISOString(),
    subject: { id: OWNER },
    client: { client_id: clientId, client_display: { name: "Concert Finder" } },
    source: {
      kind: "connector",
      id: "https://registry.pdpp.dev/connectors/spotify",
    },
    source_declaration: { version: "2026-08-11" },
    purpose_code: "https://pdpp.dev/purpose/personalization",
    access_mode: "continuous",
    streams: [
      {
        name: "top_artists",
        instance_ids: ["spotify-account-a"],
        fields: ["id", "name"],
        required_fields: ["id"],
      },
    ],
  };
  const code = `code_${seq}`;
  store.insertGrantWithAuthCode({
    grant,
    subjectId: OWNER,
    reviewDigest: "d",
    code,
    authCode: {
      grantId: grant.grant_id,
      clientId,
      redirectUri: REDIRECT,
      codeChallenge: null,
      codeChallengeMethod: null,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    },
  });
  const result = tokens.redeemAuthorizationCode({
    code,
    clientId,
    redirectUri: REDIRECT,
  });
  if (!result.ok) throw new Error(result.failure.message);
  return { grantId: grant.grant_id, ...result.issued };
}

function post(
  app: Hono,
  body: unknown,
  { token = OPERATOR }: { token?: string | null } = {},
) {
  return app.request("/pdpp/security-endings", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token === null ? {} : { authorization: `Bearer ${token}` }),
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-secend-"));
  store = openPdppAuthStore(join(dir, "auth.db"));
  tokens = new PdppTokenService(store);
  lifecycle = new GrantLifecycleService(store);
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

describe("POST /pdpp/security-endings — who may call", () => {
  it("refuses a request with no credential", async () => {
    const res = await post(
      build(),
      { client_id: "app", reason: "r" },
      { token: null },
    );
    expect(res.status).toBe(401);
  });

  it("refuses an owner token and an app token, ending nothing", async () => {
    const t = issue("app_a");
    const app = build();
    const body = { client_id: "app_a", reason: "r" };

    expect((await post(app, body, { token: OWNER_TOKEN })).status).toBe(401);
    expect((await post(app, body, { token: t.access_token })).status).toBe(401);

    expect(store.getGrant(t.grantId)!.revokedAt).toBeNull();
    expect(tokens.introspect(t.access_token).active).toBe(true);
  });

  it("refuses everything when no operator credential is configured", async () => {
    const t = issue("app_a");
    const app = build(null);
    const body = { client_id: "app_a", reason: "r" };

    expect((await post(app, body)).status).toBe(401);
    expect((await post(app, body, { token: "" })).status).toBe(401);
    expect(store.getGrant(t.grantId)!.revokedAt).toBeNull();
  });
});

describe("POST /pdpp/security-endings — effects", () => {
  it("ends every grant of a client at once: tokens refused, no erasure instruction, owner sees the reason", async () => {
    const a1 = issue("app_a");
    const a2 = issue("app_a");
    const b = issue("app_b");

    const res = await post(build(), {
      client_id: "app_a",
      reason: "App delisted for a security reason",
    });

    expect(res.status).toBe(200);
    const body = await res.json();
    expect([...body.ended].sort()).toEqual([a1.grantId, a2.grantId].sort());
    expect(body.already_ended).toEqual([]);
    expect(body.not_found).toEqual([]);

    for (const t of [a1, a2]) {
      expect(tokens.introspect(t.access_token).active).toBe(false);
      expect(tokens.refresh({ refreshToken: t.refresh_token! }).ok).toBe(false);
      expect(store.lifecycle.getInstruction(t.grantId)).toBeNull();
      expect(lifecycle.ownerView(store.getGrant(t.grantId)!)).toMatchObject({
        read_state: "revoked",
        ending: {
          reason: "security",
          detail: "App delisted for a security reason",
        },
        disposition: "offered",
        erasure_request_available: true,
      });
    }
    // Another app's access is untouched.
    expect(tokens.introspect(b.access_token).active).toBe(true);
    expect(store.getGrant(b.grantId)!.revokedAt).toBeNull();
  });

  it("ends named grants and leaves the client's other grants", async () => {
    const a1 = issue("app_a");
    const a2 = issue("app_a");

    const res = await post(build(), { grant_ids: [a1.grantId], reason: "r" });

    expect(res.status).toBe(200);
    expect((await res.json()).ended).toEqual([a1.grantId]);
    expect(tokens.introspect(a1.access_token).active).toBe(false);
    expect(tokens.introspect(a2.access_token).active).toBe(true);
  });

  it("is idempotent: a repeat ends nothing twice and returns 200", async () => {
    const t = issue("app_a");
    const app = build();
    await post(app, { client_id: "app_a", reason: "first" });

    const again = await post(app, { client_id: "app_a", reason: "second" });

    expect(again.status).toBe(200);
    expect(await again.json()).toEqual({
      ended: [],
      already_ended: [t.grantId],
      not_found: [],
    });
    // The first ending, and its reason, stand.
    expect(lifecycle.ownerView(store.getGrant(t.grantId)!).ending).toEqual({
      reason: "security",
      detail: "first",
    });
  });

  it("names unknown ids and still ends the rest", async () => {
    const t = issue("app_a");

    const res = await post(build(), {
      grant_ids: [t.grantId, "grt_nope"],
      reason: "r",
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      ended: [t.grantId],
      already_ended: [],
      not_found: ["grt_nope"],
    });

    const unknownClient = await post(build(), {
      client_id: "no_such_app",
      reason: "r",
    });
    expect(unknownClient.status).toBe(200);
    expect(await unknownClient.json()).toEqual({
      ended: [],
      already_ended: [],
      not_found: ["no_such_app"],
    });
  });
});

describe("POST /pdpp/security-endings — request validation", () => {
  const invalid: Array<[string, unknown]> = [
    ["no reason", { client_id: "app_a" }],
    ["empty reason", { client_id: "app_a", reason: "" }],
    ["blank reason", { client_id: "app_a", reason: "   " }],
    [
      "reason over 300 characters",
      { client_id: "app_a", reason: "x".repeat(301) },
    ],
    ["reason with a newline", { client_id: "app_a", reason: "a\nb" }],
    ["reason with a NUL", { client_id: "app_a", reason: "a\u0000b" }],
    ["reason with a bidi override", { client_id: "app_a", reason: "a‮b" }],
    ["reason that is not a string", { client_id: "app_a", reason: 5 }],
    ["neither client_id nor grant_ids", { reason: "r" }],
    [
      "both client_id and grant_ids",
      { client_id: "a", grant_ids: ["g"], reason: "r" },
    ],
    ["empty grant_ids", { grant_ids: [], reason: "r" }],
    ["non-string grant id", { grant_ids: [1], reason: "r" }],
    ["unknown field", { client_id: "a", reason: "r", extra: true }],
    ["a JSON array", ["x"]],
    ["not JSON", "not json"],
  ];

  it.each(invalid)(
    "rejects %s with invalid_request and ends nothing",
    async (_name, body) => {
      const t = issue("app_a");

      const res = await post(build(), body);

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_request");
      expect(store.getGrant(t.grantId)!.revokedAt).toBeNull();
    },
  );

  it("stores markup as plain text, never interpreting it", async () => {
    const t = issue("app_a");
    const reason = "<b>bad</b> & <script>x</script>";

    await post(build(), { client_id: "app_a", reason });

    expect(lifecycle.ownerView(store.getGrant(t.grantId)!).ending).toEqual({
      reason: "security",
      detail: reason,
    });
  });
});
