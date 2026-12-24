/**
 * Oracles for the operator security ending (`POST /pdpp/security-endings`,
 * PDPP Core AS item 46, case P7).
 *
 * A real SQLite store and token service stand behind the route: what is
 * measured is that the app's tokens stop working, that no erasure instruction
 * is created, and that the owner view carries the reason, not that a mock was
 * called.
 */

import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import pino from "pino";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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

function build(
  operatorToken: string | null = OPERATOR,
  log: typeof logger = logger,
) {
  const app = new Hono();
  app.route(
    "/pdpp",
    pdppSecurityEndingRoutes({
      logger: log,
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

describe("POST /pdpp/security-endings — audit log", () => {
  function capture() {
    const lines: Record<string, unknown>[] = [];
    const log = pino(
      { level: "info" },
      { write: (line: string) => lines.push(JSON.parse(line)) },
    );
    return { lines, log };
  }
  const audits = (lines: Record<string, unknown>[]) =>
    lines.filter((line) => line.audit === "pdpp.security_ending");

  it("records who acted, on what, why and what changed, without the secret", async () => {
    const { lines, log } = capture();
    const a = issue("app-audit");
    const res = await build(OPERATOR, log).request("/pdpp/security-endings", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${OPERATOR}`,
        "x-forwarded-for": "203.0.113.9, 10.0.0.1",
        "user-agent": "ops-cli/1.2",
      },
      body: JSON.stringify({ client_id: "app-audit", reason: "key leaked" }),
    });
    expect(res.status).toBe(200);
    const [line, ...rest] = audits(lines);
    expect(rest).toEqual([]);
    expect(line).toMatchObject({
      audit: "pdpp.security_ending",
      level: 30,
      actor: "operator",
      outcome: "applied",
      credential_id: createHash("sha256")
        .update(OPERATOR)
        .digest("hex")
        .slice(0, 8),
      forwarded_for_claimed: "203.0.113.9, 10.0.0.1",
      user_agent: "ops-cli/1.2",
      reason: "key leaked",
      target: { client_id: "app-audit" },
      ended: { count: 1, ids: [a.grantId] },
      already_ended: { count: 0, ids: [] },
      not_found: { count: 0, ids: [] },
    });
    expect(JSON.stringify(lines)).not.toContain(OPERATOR);
  });

  it("lists grant ids named by the caller, and those that matched nothing", async () => {
    const { lines, log } = capture();
    const a = issue("app-audit-ids");
    await post(build(OPERATOR, log), {
      grant_ids: [a.grantId, "grt_nope"],
      reason: "r",
    });
    expect(audits(lines)[0]).toMatchObject({
      target: { grant_ids: { count: 2, ids: [a.grantId, "grt_nope"] } },
      ended: { count: 1, ids: [a.grantId] },
      not_found: { count: 1, ids: ["grt_nope"] },
    });
  });

  it("records a refused call: no credential, a wrong one, none configured", async () => {
    const { lines, log } = capture();
    const body = { client_id: "app", reason: "r" };
    await post(build(OPERATOR, log), body, { token: null });
    await post(build(OPERATOR, log), body, { token: "guess-12345" });
    await post(build(null, log), body);
    const refused = audits(lines);
    expect(refused.map((l) => [l.outcome, l.failure, l.level])).toEqual([
      ["unauthorized", "missing_credential", 40],
      ["unauthorized", "invalid_credential", 40],
      ["unauthorized", "no_operator_credential", 40],
    ]);
    expect(refused[2]).not.toHaveProperty("credential_id");
    const text = JSON.stringify(lines);
    expect(text).not.toContain("guess-12345");
    expect(text).not.toContain(OPERATOR);
  });

  it("records a malformed request from the operator", async () => {
    const { lines, log } = capture();
    const res = await post(build(OPERATOR, log), { reason: "no target" });
    expect(res.status).toBe(400);
    expect(audits(lines)[0]).toMatchObject({
      outcome: "invalid_request",
      level: 40,
    });
  });

  it("caps the ids in one line and keeps the real count", async () => {
    const { lines, log } = capture();
    const ids = Array.from({ length: 150 }, (_, i) => `grt_missing_${i}`);
    await post(build(OPERATOR, log), { grant_ids: ids, reason: "r" });
    const [line] = audits(lines) as Array<{
      target: { grant_ids: { count: number; ids: string[] } };
      not_found: { count: number; ids: string[] };
    }>;
    expect(line!.target.grant_ids.count).toBe(150);
    expect(line!.target.grant_ids.ids).toHaveLength(20);
    expect(line!.not_found.count).toBe(150);
  });

  it("never trusts the forwarded header as the source, and cuts long header values", async () => {
    const { lines, log } = capture();
    issue("app-hdr");
    await build(OPERATOR, log).request(
      "/pdpp/security-endings",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${OPERATOR}`,
          "x-forwarded-for": "9.9.9.9".padEnd(5000, "x"),
          "user-agent": "u".repeat(5000),
        },
        body: JSON.stringify({ client_id: "app-hdr", reason: "r" }),
      },
      // The connection's own address, as the node server supplies it.
      { incoming: { socket: { remoteAddress: "198.51.100.7" } } },
    );
    const [line] = audits(lines) as Array<Record<string, string>>;
    expect(line!.source_ip).toBe("198.51.100.7");
    expect(line!.forwarded_for_claimed).toHaveLength(200);
    expect(line!.user_agent).toHaveLength(200);
  });

  it("refuses ids that are too long or carry control characters", async () => {
    const { lines, log } = capture();
    for (const body of [
      { client_id: "a".repeat(513), reason: "r" },
      { client_id: "app\nINJECT", reason: "r" },
      { grant_ids: ["ok", "g\u0000x"], reason: "r" },
    ]) {
      expect((await post(build(OPERATOR, log), body)).status).toBe(400);
    }
    expect(audits(lines).map((l) => l.outcome)).toEqual([
      "invalid_request",
      "invalid_request",
      "invalid_request",
    ]);
    expect(
      (
        await post(build(OPERATOR, log), {
          client_id: "a".repeat(512),
          reason: "r",
        })
      ).status,
    ).toBe(200);
  });

  it("records an ending that throws, with the error class and no message, then fails as before", async () => {
    const { lines, log } = capture();
    const app = new Hono();
    app.route(
      "/pdpp",
      pdppSecurityEndingRoutes({
        logger: log,
        operatorToken: OPERATOR,
        lifecycle: {
          securityEnd: () => {
            throw new RangeError("owner secret detail");
          },
        },
      }),
    );
    const res = await post(app, { client_id: "app-x", reason: "key leaked" });
    expect(res.status).toBe(500);
    const [line] = audits(lines);
    expect(line).toMatchObject({
      outcome: "failed",
      level: 50,
      error_class: "RangeError",
      reason: "key leaked",
      target: { client_id: "app-x" },
    });
    expect(JSON.stringify(lines)).not.toContain("owner secret detail");
  });

  it("answers success when only the audit line fails after the ending committed, and says so on stderr", async () => {
    const t = issue("app-logfail");
    const failing = {
      info: () => {
        throw new Error("disk full");
      },
      warn: () => {},
      error: () => {},
    } as unknown as typeof logger;
    const written: string[] = [];
    const spy = vi
      .spyOn(process.stderr, "write")
      .mockImplementation((chunk: string | Uint8Array) => {
        written.push(String(chunk));
        return true;
      });
    try {
      const res = await post(build(OPERATOR, failing), {
        client_id: "app-logfail",
        reason: "r",
      });
      expect(res.status).toBe(200);
      expect((await res.json()).ended).toEqual([t.grantId]);
    } finally {
      spy.mockRestore();
    }
    expect(written.join("")).toContain("audit line could not be written");
    expect(written.join("")).not.toContain("disk full");
  });
});
