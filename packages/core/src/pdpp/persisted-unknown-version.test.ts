/**
 * AS-21: a reader refuses persisted authorization state written under a
 * version it does not know (spec-core §7 "Version layering").
 *
 * Every test writes the unknown version DIRECTLY into the test's own scratch
 * SQLite store (a temp directory, never a running server), below the
 * product's write paths, then shows each reader path refusing it: token
 * resolution, introspection, code redemption and refresh. Code exchange and
 * refresh answer `invalid_grant`.
 */

import { createRequire } from "node:module";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { UnsupportedAuthStateError } from "./auth-state.js";
import { sha256Hex } from "./crypto.js";
import { AUTHORIZATION_CODE_TTL_SECONDS, PdppTokenService } from "./tokens.js";
import { openPdppAuthStore, type PdppAuthStore } from "./store.js";
import {
  hasUnsupportedGrantMajor,
  PDPP_GRANT_VERSION,
  type Grant,
} from "./types.js";

const REDIRECT = "https://app.example.com/callback";
const UNKNOWN_VERSIONS = ["9.9.9", "0.0.1", "0.1.0-unknown", ""];

let dir: string;
let dbPath: string;
let store: PdppAuthStore;
let tokens: PdppTokenService;

function makeGrant(): Grant {
  return {
    version: PDPP_GRANT_VERSION,
    grant_id: `grt_${Math.random().toString(16).slice(2, 10)}`,
    issued_at: new Date().toISOString(),
    subject: { id: "user_abc123" },
    client: { client_id: "music_recommendations" },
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
}

function fileCode(grant: Grant): string {
  const code = `code_${Math.random().toString(16).slice(2)}`;
  store.insertAuthCode(code, {
    grantId: grant.grant_id,
    clientId: grant.client.client_id,
    redirectUri: REDIRECT,
    codeChallenge: null,
    codeChallengeMethod: null,
    expiresAt: new Date(
      Date.now() + AUTHORIZATION_CODE_TTL_SECONDS * 1000,
    ).toISOString(),
  });
  return code;
}

function redeem(grant: Grant, code: string) {
  return tokens.redeemAuthorizationCode({
    code,
    clientId: grant.client.client_id,
    redirectUri: REDIRECT,
  });
}

/** Store a grant, redeem its code: a live client token plus refresh token. */
function issue() {
  const grant = makeGrant();
  store.insertGrant({
    grant,
    subjectId: grant.subject.id,
    reviewDigest: "digest-placeholder",
  });
  const result = redeem(grant, fileCode(grant));
  if (!result.ok) throw new Error("setup: redeem failed");
  return {
    grant,
    accessToken: result.issued.access_token,
    refreshToken: result.issued.refresh_token as string,
  };
}

/** Rewrite the stored grant's version straight in the scratch store file. */
function writeGrantVersion(grantId: string, version: string) {
  const Database = createRequire(import.meta.url)("better-sqlite3");
  const db = new Database(dbPath);
  const row = db
    .prepare("SELECT grant_json FROM pdpp_grants WHERE grant_id = ?")
    .get(grantId) as { grant_json: string };
  const doc = JSON.parse(row.grant_json) as Record<string, unknown>;
  doc.version = version;
  db.prepare("UPDATE pdpp_grants SET grant_json = ? WHERE grant_id = ?").run(
    JSON.stringify(doc),
    grantId,
  );
  // Re-seal: these tests model a reader meeting a document that is
  // well-formed under its seal but unsupported, not a tampered one.
  db.prepare(
    "INSERT OR REPLACE INTO pdpp_grant_integrity (grant_id, integrity) SELECT grant_id, ? FROM pdpp_grants WHERE grant_id = ?",
  ).run(
    sha256Hex(
      (
        db
          .prepare("SELECT grant_json FROM pdpp_grants WHERE grant_id = ?")
          .get(grantId) as { grant_json: string }
      ).grant_json,
    ),
    grantId,
  );
  db.close();
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-as21-uv-"));
  dbPath = join(dir, "auth.db");
  store = openPdppAuthStore(dbPath);
  tokens = new PdppTokenService(store);
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

describe("legacy:AS-21/persisted-reader-rejects-unknown-version", () => {
  it("control: a grant at the current version resolves, introspects and refreshes", () => {
    const { accessToken, refreshToken } = issue();
    expect(tokens.resolveToken(accessToken).active).toBe(true);
    expect(tokens.introspect(accessToken).active).toBe(true);
    expect(tokens.refresh({ refreshToken }).ok).toBe(true);
  });

  for (const version of UNKNOWN_VERSIONS) {
    describe(`grant version ${JSON.stringify(version)}`, () => {
      it("refuses resolution, introspection and refresh of a live token", () => {
        const { grant, accessToken, refreshToken } = issue();
        writeGrantVersion(grant.grant_id, version);

        const context = tokens.resolveToken(accessToken);
        expect(context.active).toBe(false);
        // A grant major this build does not support is a version fault
        // (#975); any other unknown version is an unsupported legacy shape.
        expect(context.inactiveReason).toBe(
          hasUnsupportedGrantMajor(version)
            ? "unsupported_version"
            : "unsupported_legacy_shape",
        );
        expect(tokens.introspect(accessToken)).toEqual({ active: false });

        const refreshed = tokens.refresh({ refreshToken });
        expect(refreshed.ok).toBe(false);
        if (!refreshed.ok) expect(refreshed.failure.code).toBe("invalid_grant");
      });

      it("refuses to redeem an authorization code filed for it", () => {
        const grant = makeGrant();
        store.insertGrant({
          grant,
          subjectId: grant.subject.id,
          reviewDigest: "digest-placeholder",
        });
        const code = fileCode(grant);
        writeGrantVersion(grant.grant_id, version);

        const redeemed = redeem(grant, code);
        expect(redeemed.ok).toBe(false);
        if (!redeemed.ok) expect(redeemed.failure.code).toBe("invalid_grant");
      });
    });
  }

  it("refuses a grant first written under an unknown version", () => {
    const grant = { ...makeGrant(), version: "9.9.9" } as Grant;
    store.insertGrant({
      grant,
      subjectId: grant.subject.id,
      reviewDigest: "digest-placeholder",
    });
    const redeemed = redeem(grant, fileCode(grant));
    expect(redeemed.ok).toBe(false);
    if (!redeemed.ok) expect(redeemed.failure.code).toBe("invalid_grant");
  });

  it("does not start on a store whose state version it does not know", () => {
    store.close();
    const Database = createRequire(import.meta.url)("better-sqlite3");
    const db = new Database(dbPath);
    db.prepare("UPDATE pdpp_state_meta SET version = 999 WHERE id = 1").run();
    db.close();
    expect(() => openPdppAuthStore(dbPath)).toThrow(UnsupportedAuthStateError);
    // Reopen so afterEach can close a live store.
    const meta = new Database(dbPath);
    meta.prepare("UPDATE pdpp_state_meta SET version = 1 WHERE id = 1").run();
    meta.close();
    store = openPdppAuthStore(dbPath);
  });
});
