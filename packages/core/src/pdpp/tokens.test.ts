/**
 * Oracles for grant-bound tokens, introspection, and revocation
 * (§7 access modes, §8 introspection, §9 AS items 8–10, 18–20, delivery §2).
 *
 * These run against a real SQLite store in a temp dir, not a mock. The
 * requirements under test are atomicity requirements — "consumes atomically",
 * "revoke the family" — and a fake store would assert only that the code calls
 * the methods it calls, which is not the property that matters.
 */

import { createRequire } from "node:module";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AUTHORIZATION_CODE_TTL_SECONDS,
  mayIssueRefreshToken,
  PdppTokenService,
} from "./tokens.js";
import { sha256Hex } from "./crypto.js";
import { openPdppAuthStore, type PdppAuthStore } from "./store.js";
import {
  PDPP_DATA_ACCESS_TYPE,
  PDPP_GRANT_VERSION,
  type AccessMode,
  type Grant,
} from "./types.js";

let dir: string;
let store: PdppAuthStore;
let tokens: PdppTokenService;

function makeGrant(overrides: Partial<Grant> = {}): Grant {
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
    access_mode: "single_use",
    streams: [
      {
        name: "top_artists",
        instance_ids: ["spotify-account-a"],
        fields: ["id", "name"],
        // locked v0.1.0 grant shape (AS item 51): every StreamGrant carries
        // its frozen `required_fields`.
        required_fields: ["id"],
      },
    ],
    ...overrides,
  };
}

/** Persist a grant and mint an authorization code for it. */
function seedGrant(
  accessMode: AccessMode = "single_use",
  overrides: Partial<Grant> = {},
): { grant: Grant; code: string } {
  const grant = makeGrant({ access_mode: accessMode, ...overrides });
  store.insertGrant({
    grant,
    subjectId: grant.subject.id,
    reviewDigest: "digest-placeholder",
  });
  const code = `code_${Math.random().toString(16).slice(2)}`;
  store.insertAuthCode(code, {
    grantId: grant.grant_id,
    clientId: grant.client.client_id,
    redirectUri: "https://app.example.com/callback",
    codeChallenge: null,
    codeChallengeMethod: null,
    expiresAt: new Date(
      Date.now() + AUTHORIZATION_CODE_TTL_SECONDS * 1000,
    ).toISOString(),
  });
  return { grant, code };
}

function redeem(code: string) {
  return tokens.redeemAuthorizationCode({
    code,
    clientId: "music_recommendations",
    redirectUri: "https://app.example.com/callback",
  });
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-auth-"));
  store = openPdppAuthStore(join(dir, "auth.db"));
  tokens = new PdppTokenService(store);
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

describe("operator access-token lifetime", () => {
  it.each([undefined, 120])(
    "matches the issued lifetime and persisted expiry (%s)",
    (ttl) => {
      const service = new PdppTokenService(store, {
        ...(ttl !== undefined && { accessTokenTtlSeconds: ttl }),
      });
      const { code } = seedGrant("continuous");
      const result = service.redeemAuthorizationCode({
        code,
        clientId: "music_recommendations",
        redirectUri: "https://app.example.com/callback",
      });
      if (!result.ok) throw Error("the ordinary grant did not issue");
      const expected = ttl ?? 3600;
      expect(result.issued.expires_in).toBe(expected);
      const stored = store.getAccessToken(result.issued.access_token);
      if (!stored) throw Error("the issued access token was not recorded");
      const verified = service.introspect(result.issued.access_token);
      if (!verified.active) throw Error("the new access token was inactive");
      expect(verified.exp).toBe(
        Math.floor(Date.parse(stored.expiresAt) / 1000),
      );
      expect(
        (verified.exp ?? 0) - Math.floor(Date.parse(stored.issuedAt) / 1000),
      ).toBe(expected);
    },
  );
});

describe("§9 AS item 19 — authorization codes consume atomically", () => {
  it("issues a token on first redemption", () => {
    const { code } = seedGrant();
    const result = redeem(code);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.issued.access_token).toMatch(/^pdpp_at_/);
    expect(result.issued.token_type).toBe("Bearer");
  });

  it("carries the granted authorization_details, matching introspection (RFC 9396 §7)", () => {
    const { code } = seedGrant("continuous");
    const result = redeem(code);
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    const introspected = tokens.introspect(result.issued.access_token);
    expect(result.issued.authorization_details).toEqual(
      introspected.authorization_details,
    );
  });

  it("rejects every later redemption with invalid_grant and issues nothing", () => {
    const { code } = seedGrant();
    const first = redeem(code);
    expect(first.ok).toBe(true);

    const second = redeem(code);
    expect(second.ok).toBe(false);
    if (second.ok) return;
    expect(second.failure.code).toBe("invalid_grant");

    const third = redeem(code);
    expect(third.ok).toBe(false);
  });

  it("does not leave the code redeemable after a client-mismatch rejection", () => {
    // The code is consumed before the client check, deliberately: a
    // mismatched redemption attempt must burn it, not leave it replayable.
    const { code } = seedGrant();
    const wrongClient = tokens.redeemAuthorizationCode({
      code,
      clientId: "some_other_client",
      redirectUri: "https://app.example.com/callback",
    });
    expect(wrongClient.ok).toBe(false);

    const rightClient = redeem(code);
    expect(rightClient.ok).toBe(false);
  });

  it("rejects a redirect_uri that does not match the authorization request", () => {
    const { code } = seedGrant();
    const result = tokens.redeemAuthorizationCode({
      code,
      clientId: "music_recommendations",
      redirectUri: "https://evil.example.com/callback",
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.failure.code).toBe("invalid_grant");
  });

  it("rejects an expired code", () => {
    const grant = makeGrant();
    store.insertGrant({
      grant,
      subjectId: grant.subject.id,
      reviewDigest: "d",
    });
    store.insertAuthCode("stale_code", {
      grantId: grant.grant_id,
      clientId: grant.client.client_id,
      redirectUri: "https://app.example.com/callback",
      codeChallenge: null,
      codeChallengeMethod: null,
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    });
    expect(redeem("stale_code").ok).toBe(false);
  });

  it("rejects an unknown code the same way as a replayed one", () => {
    // No oracle for a probing client: unknown, expired, and replayed all
    // return the same failure.
    const { code } = seedGrant();
    redeem(code);
    const replayed = redeem(code);
    const unknown = redeem("code_never_issued");
    expect(replayed.ok).toBe(false);
    expect(unknown.ok).toBe(false);
    if (replayed.ok || unknown.ok) return;
    expect(replayed.failure).toEqual(unknown.failure);
  });
});

describe("§7 / §9 AS item 10 — single_use consumes at first issuance", () => {
  it("rejects a second token issuance against a consumed single_use grant", () => {
    const { grant, code } = seedGrant("single_use");
    expect(redeem(code).ok).toBe(true);

    // A second code for the same grant must not yield a second token.
    const secondCode = "code_second";
    store.insertAuthCode(secondCode, {
      grantId: grant.grant_id,
      clientId: grant.client.client_id,
      redirectUri: "https://app.example.com/callback",
      codeChallenge: null,
      codeChallengeMethod: null,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });

    const result = redeem(secondCode);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.failure.code).toBe("invalid_grant");
  });

  it("honors the already-issued token after consumption", () => {
    // §7: "The RS honors all tokens issued against the grant until token
    // expiry or revocation." Consumption blocks NEW issuance, not use.
    const { code } = seedGrant("single_use");
    const result = redeem(code);
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    const context = tokens.resolveToken(result.issued.access_token);
    expect(context.active).toBe(true);
    expect(context.tokenKind).toBe("client");
  });

  it("issues no refresh token for a single_use grant", () => {
    const { code } = seedGrant("single_use");
    const result = redeem(code);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.issued.refresh_token).toBeUndefined();
  });

  it("allows a continuous grant to issue repeatedly", () => {
    const { grant, code } = seedGrant("continuous");
    expect(redeem(code).ok).toBe(true);

    store.insertAuthCode("code_second", {
      grantId: grant.grant_id,
      clientId: grant.client.client_id,
      redirectUri: "https://app.example.com/callback",
      codeChallenge: null,
      codeChallengeMethod: null,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(redeem("code_second").ok).toBe(true);
  });
});

describe("§9 AS item 20 — refresh tokens and family reuse", () => {
  it("issues a refresh token only for continuous grants", () => {
    expect(mayIssueRefreshToken(["continuous"])).toBe(true);
    expect(mayIssueRefreshToken(["single_use"])).toBe(false);
    // A package refreshes only when EVERY child grant is continuous.
    expect(mayIssueRefreshToken(["continuous", "single_use"])).toBe(false);
    expect(mayIssueRefreshToken(["continuous", "continuous"])).toBe(true);
    expect(mayIssueRefreshToken([])).toBe(false);
  });

  it("rotates a refresh token within its family", () => {
    const { code } = seedGrant("continuous");
    const first = redeem(code);
    expect(first.ok).toBe(true);
    if (!first.ok || !first.issued.refresh_token) return;

    const rotated = tokens.refresh({
      refreshToken: first.issued.refresh_token,
    });
    expect(rotated.ok).toBe(true);
    if (!rotated.ok) return;
    expect(rotated.issued.refresh_token).toBeDefined();
    expect(rotated.issued.refresh_token).not.toBe(first.issued.refresh_token);
  });

  it("carries the granted authorization_details on refresh, matching introspection", () => {
    const { code } = seedGrant("continuous");
    const first = redeem(code);
    expect(first.ok).toBe(true);
    if (!first.ok || !first.issued.refresh_token) return;

    const rotated = tokens.refresh({
      refreshToken: first.issued.refresh_token,
    });
    expect(rotated.ok).toBe(true);
    if (!rotated.ok) return;

    const introspected = tokens.introspect(rotated.issued.access_token);
    expect(rotated.issued.authorization_details).toEqual(
      introspected.authorization_details,
    );
  });

  it("revokes the family and all linked access tokens on reuse", () => {
    const { code } = seedGrant("continuous");
    const first = redeem(code);
    expect(first.ok).toBe(true);
    if (!first.ok || !first.issued.refresh_token) return;

    const rotated = tokens.refresh({
      refreshToken: first.issued.refresh_token,
    });
    expect(rotated.ok).toBe(true);
    if (!rotated.ok) return;

    // Both access tokens are live at this point.
    expect(tokens.resolveToken(first.issued.access_token).active).toBe(true);
    expect(tokens.resolveToken(rotated.issued.access_token).active).toBe(true);

    // Reuse the superseded refresh token.
    const reuse = tokens.refresh({ refreshToken: first.issued.refresh_token });
    expect(reuse.ok).toBe(false);
    if (reuse.ok) return;
    expect(reuse.failure.code).toBe("invalid_grant");

    // Every family-linked access token is now dead.
    expect(tokens.resolveToken(first.issued.access_token).active).toBe(false);
    expect(tokens.resolveToken(rotated.issued.access_token).active).toBe(false);

    // And the current refresh token no longer works — fresh authorization required.
    expect(
      tokens.refresh({ refreshToken: rotated.issued.refresh_token! }).ok,
    ).toBe(false);
  });

  it("rejects an unknown refresh token", () => {
    expect(tokens.refresh({ refreshToken: "pdpp_rt_nope" }).ok).toBe(false);
  });
});

describe("§8 — introspection carries the full enforcement context", () => {
  it("returns the resolved authorization_details for a client token", () => {
    const { grant, code } = seedGrant("continuous");
    const issued = redeem(code);
    expect(issued.ok).toBe(true);
    if (!issued.ok) return;

    const response = tokens.introspect(issued.issued.access_token);
    expect(response.active).toBe(true);
    expect(response.pdpp_token_kind).toBe("client");
    expect(response.subject_id).toBe("user_abc123");
    expect(response.grant_id).toBe(grant.grant_id);
    expect(response.client_id).toBe("music_recommendations");
    expect(response.authorization_details).toHaveLength(1);

    // AS item 32 / spec-core L1415: `{ type, grant }` with the complete
    // immutable grant -- the same element the token response carries.
    const detail = response.authorization_details![0] as {
      type: string;
      grant: typeof grant;
    };
    expect(detail.type).toBe(PDPP_DATA_ACCESS_TYPE);
    expect(detail.grant).toEqual(grant);
    expect(issued.issued.authorization_details).toEqual([detail]);
  });

  it("returns exactly { active: false } for an inactive token", () => {
    // RFC 7662 §2.2: no information leak about a token that is revoked,
    // expired, or simply unknown.
    const response = tokens.introspect("pdpp_at_never_issued");
    expect(response).toEqual({ active: false });
  });

  it("carries no grant for an owner token", () => {
    // §8: "an owner token carries none" — the RS must not synthesize one.
    const owner = tokens.issueOwnerToken({
      subjectId: "user_abc123",
      instanceIds: ["spotify-account-a"],
    });
    const response = tokens.introspect(owner.access_token);
    expect(response.active).toBe(true);
    expect(response.pdpp_token_kind).toBe("owner");
    expect(response.subject_id).toBe("user_abc123");
    expect(response.instance_ids).toEqual(["spotify-account-a"]);
    expect(response.grant_id).toBeUndefined();
    expect(response.authorization_details).toBeUndefined();

    const context = tokens.resolveToken(owner.access_token);
    expect(context.instanceIds).toEqual(["spotify-account-a"]);
  });
});

describe("delivery §2 / §9 AS item 8 — revocation and lifecycle", () => {
  it("reports active: false immediately after revocation", () => {
    const { grant, code } = seedGrant("continuous");
    const issued = redeem(code);
    expect(issued.ok).toBe(true);
    if (!issued.ok) return;
    expect(tokens.introspect(issued.issued.access_token).active).toBe(true);

    expect(tokens.revokeGrant(grant.grant_id)).toBe(true);

    // Immediately — no AS-side cache to wait out. The 60s bound in §8 is the
    // RS's positive-result cache, not slack here.
    expect(tokens.introspect(issued.issued.access_token)).toEqual({
      active: false,
    });
  });

  it("surfaces grant_revoked as the inactive reason for the RS", () => {
    // The RS turns this specific reason into 403 grant_revoked.
    const { grant, code } = seedGrant("continuous");
    const issued = redeem(code);
    if (!issued.ok) return;

    tokens.revokeGrant(grant.grant_id);
    const context = tokens.resolveToken(issued.issued.access_token);
    expect(context.active).toBe(false);
    expect(context.inactiveReason).toBe("grant_revoked");
  });

  it("refuses to redeem a code for a persisted pre-lock grant (AS item 21)", () => {
    // A 0.1.0 grant without `required_fields` was issued under the pre-lock
    // rules. It is rejected before use; fresh consent is required.
    const { code } = seedGrant("continuous", {
      streams: [
        {
          name: "top_artists",
          instance_ids: ["spotify-account-a"],
          fields: ["id", "name"],
        },
      ],
    });
    // Refused at redemption: no token that is dead on arrival is issued.
    const issued = redeem(code);
    expect(issued.ok).toBe(false);
    if (issued.ok) return;
    expect(issued.failure.code).toBe("invalid_grant");
  });

  it("refuses to refresh after the grant is revoked", () => {
    const { grant, code } = seedGrant("continuous");
    const issued = redeem(code);
    if (!issued.ok || !issued.issued.refresh_token) return;

    tokens.revokeGrant(grant.grant_id);
    const result = tokens.refresh({
      refreshToken: issued.issued.refresh_token,
    });
    expect(result.ok).toBe(false);
  });

  it("reports a double revoke as not-a-fresh-revocation", () => {
    const { grant } = seedGrant("continuous");
    expect(tokens.revokeGrant(grant.grant_id)).toBe(true);
    expect(tokens.revokeGrant(grant.grant_id)).toBe(false);
  });

  it("tracks the three lifecycle states", () => {
    const active = seedGrant("continuous").grant;
    expect(store.grantStatus(store.getGrant(active.grant_id)!)).toBe("active");

    const expired = seedGrant("continuous", {
      expires_at: new Date(Date.now() - 1000).toISOString(),
    }).grant;
    expect(store.grantStatus(store.getGrant(expired.grant_id)!)).toBe(
      "expired",
    );

    tokens.revokeGrant(active.grant_id);
    expect(store.grantStatus(store.getGrant(active.grant_id)!)).toBe("revoked");
  });

  it("keeps the first ending: revoking an already expired grant leaves it expired", () => {
    // spec-core L1735: "A grant keeps its first ending. [...] A later
    // revocation attempt [...] for an ended grant does not change its
    // `read_state` or `ended_at`." (WP6 replaced the earlier revoked-wins rule.)
    const { grant } = seedGrant("continuous", {
      expires_at: new Date(Date.now() - 1000).toISOString(),
    });
    expect(tokens.revokeGrant(grant.grant_id)).toBe(false);
    expect(store.grantStatus(store.getGrant(grant.grant_id)!)).toBe("expired");
  });

  it("still reports revoked after expiry when the revocation came first", () => {
    const { grant } = seedGrant("continuous", {
      expires_at: new Date(Date.now() + 1000).toISOString(),
    });
    tokens.revokeGrant(grant.grant_id);
    const later = new Date(Date.now() + 5000);
    expect(store.grantStatus(store.getGrant(grant.grant_id)!, later)).toBe(
      "revoked",
    );
  });
});

describe("§7 — token expiry never outlives grant expiry", () => {
  it("clamps access-token expiry to the grant's expires_at", () => {
    const grantExpiry = new Date(Date.now() + 30_000).toISOString();
    const { code } = seedGrant("continuous", { expires_at: grantExpiry });
    // Service TTL is an hour; the grant dies in 30 seconds.
    const result = redeem(code);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.issued.expires_in).toBeLessThanOrEqual(30);
  });

  it("refuses to mint when under a second of the grant remains", () => {
    const { code } = seedGrant("continuous", {
      expires_at: new Date(Date.now() + 500).toISOString(),
    });
    const result = redeem(code);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.failure).toMatchObject({
      code: "invalid_grant",
      message: "grant is expired",
    });
  });

  it.each([
    ["garbage", "not-a-date"],
    ["an empty string", ""],
    ["a date without a time", "2099-01-01"],
  ])(
    "refuses to mint for a grant whose end is %s, never reads it as no end",
    (_label, end) => {
      const { grant, code } = seedGrant("continuous", { expires_at: end });
      // The grant itself reads as ended, so nothing resolves against it either.
      expect(store.grantStatus(store.getGrant(grant.grant_id)!)).toBe(
        "expired",
      );
      const result = redeem(code);
      expect(result.ok).toBe(false);
      if (result.ok) return;
      expect(result.failure.code).toBe("invalid_grant");
    },
  );

  it("dates an unreadable end from the first time the server sees it, once", () => {
    const { grant } = seedGrant("continuous", { expires_at: "not-a-date" });
    const stored = store.getGrant(grant.grant_id)!;
    const first = new Date(Date.now() + 5_000);
    const later = new Date(first.getTime() + 60_000);
    const a = store.endingOf(stored, first);
    const b = store.endingOf(stored, later);
    expect(a).toEqual({ readState: "expired", endedAt: first.toISOString() });
    // Recorded once: a later look reports the same moment, not a new one.
    expect(b).toEqual(a);
    // Not backdated to issue, which would make a deletion look overdue.
    expect(a!.endedAt).not.toBe(stored.issuedAt);
  });

  it("stops serving a live token when the grant's stored end becomes unreadable", () => {
    const { grant, code } = seedGrant("continuous", {
      expires_at: new Date(Date.now() + 60_000).toISOString(),
    });
    const issued = redeem(code);
    if (!issued.ok) throw new Error("fixture: redeem failed");
    expect(tokens.resolveToken(issued.issued.access_token).active).toBe(true);
    // A damaged row: the end is present but is not a time.
    (
      store as unknown as {
        db: { prepare(sql: string): { run(...a: unknown[]): void } };
      }
    ).db
      .prepare("UPDATE pdpp_grants SET expires_at = ? WHERE grant_id = ?")
      .run("not-a-date", grant.grant_id);
    const context = tokens.resolveToken(issued.issued.access_token);
    expect(context.active).toBe(false);
  });

  it("reports the whole seconds that remain, never more", () => {
    const { code } = seedGrant("continuous", {
      expires_at: new Date(Date.now() + 1_500).toISOString(),
    });
    const result = redeem(code);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.issued.expires_in).toBe(1);
  });

  it("treats an expired grant as inactive for a token that has not itself expired", () => {
    const expiresAt = new Date(Date.now() + 30_000);
    const { code } = seedGrant("continuous", {
      expires_at: expiresAt.toISOString(),
    });
    const issued = redeem(code);
    if (!issued.ok) throw new Error("fixture: redeem failed");
    expect(tokens.resolveToken(issued.issued.access_token).active).toBe(true);
    // Past the grant's end, with nothing revoked: the grant, not the token,
    // is what ended.
    const later = new Date(expiresAt.getTime() + 1);
    expect(
      store.grantStatus(store.getGrant(issued.issued.grant_id)!, later),
    ).toBe("expired");
    const context = tokens.resolveToken(issued.issued.access_token, later);
    expect(context).toMatchObject({
      active: false,
      inactiveReason: "grant_expired",
    });
  });

  it("refuses a code for a grant with under a second left without burning the code", () => {
    const { code } = seedGrant("continuous", {
      expires_at: new Date(Date.now() + 500).toISOString(),
    });
    const result = redeem(code);
    expect(result.ok).toBe(false);
    // The refusal changed nothing: the code is still unredeemed.
    expect(store.peekAuthCode(code)).not.toBeNull();
  });

  describe("refresh near and after the grant's end", () => {
    const issueWithRefresh = (endsInMs: number) => {
      const endsAt = new Date(Date.now() + endsInMs);
      const { code } = seedGrant("continuous", {
        expires_at: endsAt.toISOString(),
      });
      const issued = redeem(code);
      if (!issued.ok || !issued.issued.refresh_token)
        throw new Error("fixture: no refresh token");
      return { endsAt, refreshToken: issued.issued.refresh_token };
    };

    it("refuses under a second left and does not rotate the refresh token", () => {
      const { endsAt, refreshToken } = issueWithRefresh(60_000);
      const refused = tokens.refresh({
        refreshToken,
        now: new Date(endsAt.getTime() - 500),
      });
      expect(refused.ok).toBe(false);
      if (refused.ok) return;
      expect(refused.failure).toMatchObject({
        code: "invalid_grant",
        message: "grant is expired",
      });
      // Not rotated, so the same token still works earlier in the grant.
      expect(
        tokens.refresh({
          refreshToken,
          now: new Date(endsAt.getTime() - 30_000),
        }).ok,
      ).toBe(true);
    });

    it("refuses after the grant has ended", () => {
      const { endsAt, refreshToken } = issueWithRefresh(60_000);
      const refused = tokens.refresh({
        refreshToken,
        now: new Date(endsAt.getTime() + 1),
      });
      expect(refused.ok).toBe(false);
    });
  });
});

describe("§10 — tokens are not stored in plaintext", () => {
  it("does not persist the raw access token", () => {
    const { code } = seedGrant("continuous");
    const issued = redeem(code);
    expect(issued.ok).toBe(true);
    if (!issued.ok) return;

    const record = store.getAccessToken(issued.issued.access_token);
    expect(record).not.toBeNull();
    // Only the hash is retained, so a store dump yields no usable credential.
    expect(record!.tokenHash).not.toBe(issued.issued.access_token);
    expect(record!.tokenHash).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("§9 AS item 21 — persisted pre-lock state is rejected on every path", () => {
  /** Rewrite a stored grant in place, as a pre-lock build would have left it. */
  function rewriteGrant(
    grantId: string,
    mutate: (g: Record<string, unknown>) => void,
  ) {
    const Database = createRequire(import.meta.url)("better-sqlite3");
    const db = new Database(join(dir, "auth.db"));
    const row = db
      .prepare("SELECT grant_json FROM pdpp_grants WHERE grant_id = ?")
      .get(grantId) as { grant_json: string };
    const grant = JSON.parse(row.grant_json) as Record<string, unknown>;
    mutate(grant);
    db.prepare("UPDATE pdpp_grants SET grant_json = ? WHERE grant_id = ?").run(
      JSON.stringify(grant),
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
  const stripFloor = (g: Record<string, unknown>) => {
    for (const s of g.streams as Array<Record<string, unknown>>)
      delete s.required_fields;
  };

  it("refuses refresh, resolution and introspection for a live grant left in pre-lock shape", () => {
    const { grant, code } = seedGrant("continuous");
    const issued = redeem(code);
    expect(issued.ok).toBe(true);
    if (!issued.ok || !issued.issued.refresh_token) throw new Error("setup");
    rewriteGrant(grant.grant_id, stripFloor);

    const context = tokens.resolveToken(issued.issued.access_token);
    expect(context.active).toBe(false);
    expect(context.inactiveReason).toBe("unsupported_legacy_shape");
    expect(tokens.introspect(issued.issued.access_token)).toEqual({
      active: false,
    });
    const refreshed = tokens.refresh({
      refreshToken: issued.issued.refresh_token,
    });
    expect(refreshed.ok).toBe(false);
    if (!refreshed.ok) expect(refreshed.failure.code).toBe("invalid_grant");
  });

  it("refuses an unknown persisted grant version (allowlist, §7 Version layering)", () => {
    const { grant, code } = seedGrant("continuous");
    const issued = redeem(code);
    if (!issued.ok) throw new Error("setup");
    rewriteGrant(grant.grant_id, (g) => {
      g.version = "0.9.0";
    });
    expect(tokens.resolveToken(issued.issued.access_token).inactiveReason).toBe(
      "unsupported_legacy_shape",
    );
  });

  it("reports an unsupported grant major as unsupported_version", () => {
    const { grant, code } = seedGrant("continuous");
    const issued = redeem(code);
    if (!issued.ok) throw new Error("setup");
    rewriteGrant(grant.grant_id, (g) => {
      g.version = "1.0.0";
    });
    expect(tokens.resolveToken(issued.issued.access_token).inactiveReason).toBe(
      "unsupported_version",
    );
  });

  it("treats mixed-shape streams as pre-lock and empty floors as locked", () => {
    const mixed = seedGrant("continuous", {
      streams: [
        {
          name: "a",
          instance_ids: ["i1"],
          fields: ["id"],
          required_fields: ["id"],
        },
        { name: "b", instance_ids: ["i2"], fields: ["id"] } as never,
      ],
    });
    const m = redeem(mixed.code);
    expect(m.ok).toBe(false);
    const emptyFloor = seedGrant("continuous", {
      streams: [
        {
          name: "a",
          instance_ids: ["i1"],
          fields: ["id"],
          required_fields: [],
        },
      ],
    });
    expect(redeem(emptyFloor.code).ok).toBe(true);
  });
});
