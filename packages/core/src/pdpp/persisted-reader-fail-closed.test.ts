/**
 * AS-21: a reader fails closed on persisted authorization state it cannot
 * interpret (spec-core §7 "Version layering").
 *
 * Every test writes the bad state DIRECTLY into a scratch SQLite store (or
 * anchor file), below the product's own write paths, then shows each reader
 * path refusing it: token resolution, introspection and refresh. No stand-in
 * for the store, no forged clock.
 */

import { createRequire } from "node:module";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mapInactiveToError } from "../storage/pdpp-records/enforcement.js";
import { sha256Hex } from "./crypto.js";
import { AUTHORIZATION_CODE_TTL_SECONDS, PdppTokenService } from "./tokens.js";
import { openPdppAuthStore, type PdppAuthStore } from "./store.js";
import {
  PDPP_GRANT_VERSION,
  PDPP_GRANT_VERSION_V02,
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
    access_mode: "continuous",
    streams: [
      {
        name: "top_artists",
        instance_ids: ["spotify-account-a"],
        fields: ["id", "name"],
        required_fields: ["id"],
      },
    ],
    ...overrides,
  };
}

/** Store a grant and redeem its code: a live client token plus refresh token. */
function issue(overrides: Partial<Grant> = {}) {
  const grant = makeGrant(overrides);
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
  const result = tokens.redeemAuthorizationCode({
    code,
    clientId: grant.client.client_id,
    redirectUri: "https://app.example.com/callback",
  });
  if (!result.ok) throw new Error("setup: redeem failed");
  return {
    grant,
    accessToken: result.issued.access_token,
    refreshToken: result.issued.refresh_token as string,
  };
}

/** Run SQL straight against the scratch store file. */
function directWrite(sql: string, ...params: unknown[]) {
  const Database = createRequire(import.meta.url)("better-sqlite3");
  const db = new Database(join(dir, "auth.db"));
  // Write below the product: no foreign-key guard between us and the state.
  db.pragma("foreign_keys = OFF");
  db.prepare(sql).run(...params);
  if (sql.startsWith("UPDATE pdpp_grants SET grant_json")) {
    const grantId = params[params.length - 1];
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
  }
  db.close();
}

function rewriteGrantJson(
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

function expectRefusedEverywhere(accessToken: string, refreshToken: string) {
  const context = tokens.resolveToken(accessToken);
  expect(context.active).toBe(false);
  expect(tokens.introspect(accessToken)).toEqual({ active: false });
  const refreshed = tokens.refresh({ refreshToken });
  expect(refreshed.ok).toBe(false);
  if (!refreshed.ok) expect(refreshed.failure.code).toBe("invalid_grant");
  return context;
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-as21-"));
  store = openPdppAuthStore(join(dir, "auth.db"));
  tokens = new PdppTokenService(store);
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

describe("Core 2010: a stored grant's required_fields floor", () => {
  const twoStreams = (g: Record<string, unknown>) => (
    (g.streams as any[]).push({
      name: "top_tracks",
      instance_ids: ["spotify-account-a"],
      fields: ["id", "title"],
      required_fields: ["id"],
    }),
    undefined
  );
  // Each is a locked-shape grant whose floor breaks one of Core 2010's checks.
  const brokenFloors: Array<[string, (g: Record<string, unknown>) => void]> = [
    ["not an array", (g) => ((g.streams as any[])[0].required_fields = "id")],
    [
      "a non-string entry",
      (g) => ((g.streams as any[])[0].required_fields = [1]),
    ],
    [
      "a duplicate entry",
      (g) => ((g.streams as any[])[0].required_fields = ["id", "id"]),
    ],
    [
      "an entry outside fields",
      (g) => ((g.streams as any[])[0].required_fields = ["secret"]),
    ],
    [
      "the member absent from one stream beside a stream that has it",
      (g) => {
        twoStreams(g);
        delete (g.streams as any[])[1].required_fields;
      },
    ],
  ];
  for (const [name, mutate] of brokenFloors) {
    it(`answers 403 grant_invalid for a floor with ${name}`, () => {
      const { grant, accessToken, refreshToken } = issue();
      rewriteGrantJson(grant.grant_id, mutate);
      const context = expectRefusedEverywhere(accessToken, refreshToken);
      expect(context.inactiveReason).toBe("grant_invalid");
      const error = mapInactiveToError(context);
      expect([error.status, error.code]).toEqual([403, "grant_invalid"]);
    });
  }

  it("answers 403 grant_invalid for a candidate or 0.2.0 grant whose floor is absent", () => {
    const { grant, accessToken, refreshToken } = issue({
      version: "0.1.0-candidate",
    });
    rewriteGrantJson(
      grant.grant_id,
      (g) => delete (g.streams as any[])[0].required_fields,
    );
    const context = expectRefusedEverywhere(accessToken, refreshToken);
    expect(mapInactiveToError(context).status).toBe(403);
    expect(context.inactiveReason).toBe("grant_invalid");
  });

  it("still serves a 0.2.0 grant whose streams carry no floor", () => {
    const { grant, accessToken } = issue({
      version: PDPP_GRANT_VERSION_V02,
      requested: {
        streams: [
          {
            name: "top_artists",
            necessity: "required",
            fields: ["id", "name"],
          },
        ],
      },
    });
    rewriteGrantJson(
      grant.grant_id,
      (g) => delete (g.streams as any[])[0].required_fields,
    );
    expect(tokens.resolveToken(accessToken).active).toBe(true);
  });

  it("keeps every other refusal 401 unsupported_legacy_shape", () => {
    // A pre-lock grant (no stream has the member) is a legacy grant, not a locked one with a missing floor.
    const prelock = issue();
    rewriteGrantJson(prelock.grant.grant_id, (g) => {
      for (const s of g.streams as any[]) delete s.required_fields;
    });
    // A broken floor on a grant that is also malformed elsewhere is not only a floor fault.
    const alsoBroken = issue();
    rewriteGrantJson(alsoBroken.grant.grant_id, (g) => {
      (g.streams as any[])[0].required_fields = [1];
      delete g.subject;
    });
    // A grant with no floor problem at all.
    const unrelated = issue();
    rewriteGrantJson(unrelated.grant.grant_id, (g) => delete g.subject);
    for (const { accessToken, refreshToken } of [
      prelock,
      alsoBroken,
      unrelated,
    ]) {
      const context = expectRefusedEverywhere(accessToken, refreshToken);
      expect(context.inactiveReason).toBe("unsupported_legacy_shape");
      const error = mapInactiveToError(context);
      expect([error.status, error.code]).toEqual([
        401,
        "authorization_state.unsupported_legacy_shape",
      ]);
    }
  });

  it("does not read an absent required_fields as an empty floor", () => {
    // Core 2012: "The RS MUST NOT interpret an absent `required_fields`
    // member as an empty set." Two streams, one with an empty floor: the
    // control resolves, and the same grant with the second member absent
    // instead of empty is refused 403 grant_invalid.
    const withEmptyFloors = (g: Record<string, unknown>) => {
      (g.streams as any[])[0].required_fields = [];
      (g.streams as any[]).push({
        name: "top_tracks",
        instance_ids: ["spotify-account-a"],
        fields: ["id", "title"],
        required_fields: [],
      });
    };
    const control = issue();
    rewriteGrantJson(control.grant.grant_id, withEmptyFloors);
    expect(tokens.resolveToken(control.accessToken).active).toBe(true);

    const absent = issue();
    rewriteGrantJson(absent.grant.grant_id, (g) => {
      withEmptyFloors(g);
      delete (g.streams as any[])[1].required_fields;
    });
    const context = expectRefusedEverywhere(
      absent.accessToken,
      absent.refreshToken,
    );
    expect(context.inactiveReason).toBe("grant_invalid");
    const error = mapInactiveToError(context);
    expect([error.status, error.code]).toEqual([403, "grant_invalid"]);
  });
});

describe("legacy:AS-21/persisted-reader-rejects-unsupported-shape", () => {
  it("control: an untouched grant resolves", () => {
    const { accessToken } = issue();
    expect(tokens.resolveToken(accessToken).active).toBe(true);
  });

  const badGrantShapes: Array<[string, (g: Record<string, unknown>) => void]> =
    [
      ["a missing subject", (g) => delete g.subject],
      ["a client without an id", (g) => (g.client = {})],
      ["an unknown access mode", (g) => (g.access_mode = "forever")],
      ["streams that are not a list", (g) => (g.streams = "top_artists")],
      [
        "a stream without instance ids",
        (g) => delete (g.streams as any[])[0].instance_ids,
      ],
      [
        "a stream whose fields are not strings",
        (g) => ((g.streams as any[])[0].fields = [1, 2]),
      ],
      ["a missing source declaration", (g) => delete g.source_declaration],
    ];
  for (const [name, mutate] of badGrantShapes) {
    it(`refuses a live grant with ${name}`, () => {
      const { grant, accessToken, refreshToken } = issue();
      rewriteGrantJson(grant.grant_id, mutate);
      const context = expectRefusedEverywhere(accessToken, refreshToken);
      expect(context.inactiveReason).toBe("unsupported_legacy_shape");
    });
  }

  it("refuses a grant document that is not JSON", () => {
    const { grant, accessToken, refreshToken } = issue();
    directWrite(
      "UPDATE pdpp_grants SET grant_json = ? WHERE grant_id = ?",
      "{not json",
      grant.grant_id,
    );
    expectRefusedEverywhere(accessToken, refreshToken);
  });

  it("refuses a 0.2.0 grant without its requested selection", () => {
    const { grant, accessToken, refreshToken } = issue({
      version: PDPP_GRANT_VERSION_V02,
      requested: {
        streams: [
          {
            name: "top_artists",
            necessity: "required",
            fields: ["id", "name"],
          },
        ],
      },
    });
    expect(tokens.resolveToken(accessToken).active).toBe(true);
    rewriteGrantJson(grant.grant_id, (g) => delete g.requested);
    const context = expectRefusedEverywhere(accessToken, refreshToken);
    expect(context.inactiveReason).toBe("unsupported_legacy_shape");
  });

  it("refuses a candidate grant whose streams are malformed", () => {
    const { grant, accessToken, refreshToken } = issue({
      version: "0.1.0-candidate",
    });
    expect(tokens.resolveToken(accessToken).active).toBe(true);
    rewriteGrantJson(grant.grant_id, (g) => ((g.streams as any[])[0].name = 7));
    expectRefusedEverywhere(accessToken, refreshToken);
  });

  it("refuses consent evidence that is not an object", () => {
    const { grant, accessToken, refreshToken } = issue();
    directWrite(
      "UPDATE pdpp_grants SET consent_evidence_json = ? WHERE grant_id = ?",
      "[1,2,3]",
      grant.grant_id,
    );
    expectRefusedEverywhere(accessToken, refreshToken);
  });

  it("refuses pairwise consent evidence whose handle rows are gone", () => {
    const { grant, accessToken, refreshToken } = issue();
    directWrite(
      "UPDATE pdpp_grants SET consent_evidence_json = ? WHERE grant_id = ?",
      JSON.stringify({ instance_handles: "pairwise" }),
      grant.grant_id,
    );
    expectRefusedEverywhere(accessToken, refreshToken);
  });
});

describe('legacy:RS-4/unrecognized-token-kind-is-unauthorized (spec-core §8 "Token kind extensibility")', () => {
  it("refuses a stored token whose kind this reader does not define, and still serves an ordinary client token", () => {
    const ordinary = issue();
    const foreign = issue();
    // A store written by a build that defines another kind: the schema of this
    // build restricts the column, so the row is written with that check off.
    const Database = createRequire(import.meta.url)("better-sqlite3");
    const db = new Database(join(dir, "auth.db"));
    db.pragma("ignore_check_constraints = ON");
    db.prepare(
      "UPDATE pdpp_access_tokens SET token_kind = ? WHERE grant_id = ?",
    ).run("companion-profile-kind", foreign.grant.grant_id);
    db.close();

    expect(tokens.resolveToken(ordinary.accessToken).active).toBe(true);
    const context = tokens.resolveToken(foreign.accessToken);
    expect(context.active).toBe(false);
    expect(context.inactiveReason).toBe("unknown");
    expect(tokens.introspect(foreign.accessToken)).toEqual({ active: false });
  });
});

describe("family:AS-21a/authorization-family-invalid-persisted-state-fails-closed", () => {
  it("refuses a token whose refresh family record is unreadable", () => {
    const { grant, accessToken, refreshToken } = issue();
    directWrite(
      "UPDATE pdpp_refresh_families SET grant_id = ? WHERE grant_id = ?",
      "grt_does_not_exist",
      grant.grant_id,
    );
    expectRefusedEverywhere(accessToken, refreshToken);
  });

  it("does not start with an anchor whose members it cannot interpret", () => {
    const anchorPath = join(dir, "anchored.db.history-anchor.json");
    writeFileSync(
      anchorPath,
      JSON.stringify({
        format: 2,
        epoch: 5,
        seq: "one",
        hash: null,
        updated_at: "x",
        erasures: [],
        elections: "no",
        disabled_digests: [1],
      }),
    );
    const anchored = openPdppAuthStore(join(dir, "anchored.db"));
    try {
      expect(anchored.history.isCurrent()).toBe(false);
    } finally {
      anchored.close();
    }
  });
});

describe("legacy:AS-21/upgrade-requires-fresh-consent-for-unlinked-family", () => {
  it("refuses a continuous grant's token that has no family link", () => {
    const { accessToken } = issue();
    directWrite("UPDATE pdpp_access_tokens SET family_id = NULL");
    const context = tokens.resolveToken(accessToken);
    expect(context.active).toBe(false);
    expect(context.inactiveReason).toBe("unsupported_legacy_shape");
    expect(tokens.introspect(accessToken)).toEqual({ active: false });
  });

  it("refuses a refresh whose family no access token of the grant names, and rotates nothing", () => {
    const { refreshToken } = issue();
    directWrite("UPDATE pdpp_access_tokens SET family_id = NULL");
    const refused = tokens.refresh({ refreshToken });
    expect(refused.ok).toBe(false);
    if (!refused.ok) {
      expect(refused.failure.code).toBe("invalid_grant");
      expect(refused.failure.message).toMatch(/fresh consent/);
    }
    // Nothing was superseded: presenting the token again is a refusal for the missing link, not reuse.
    const again = tokens.refresh({ refreshToken });
    expect(again.ok).toBe(false);
    if (!again.ok) expect(again.failure.message).toMatch(/fresh consent/);
    expect(store.peekRefreshToken(refreshToken)?.linked).toBe(false);
  });

  it("refuses every bearer and refresh token of an unlinked family, and only a new authorization yields tokens", () => {
    const first = issue();
    const rotated = tokens.refresh({ refreshToken: first.refreshToken });
    if (!rotated.ok) throw new Error("setup: refresh failed");
    const bearers = [first.accessToken, rotated.issued.access_token];
    const refreshTokens = [
      first.refreshToken,
      rotated.issued.refresh_token as string,
    ];
    // As an older writer left the family: no access token names it.
    directWrite("UPDATE pdpp_access_tokens SET family_id = NULL");
    for (const bearer of bearers) {
      expect(tokens.resolveToken(bearer).active).toBe(false);
      expect(tokens.introspect(bearer)).toEqual({ active: false });
    }
    for (const refreshToken of refreshTokens) {
      const refused = tokens.refresh({ refreshToken });
      expect(refused.ok).toBe(false);
      if (!refused.ok) expect(refused.failure.code).toBe("invalid_grant");
    }
    // A new authorization (fresh consent and code redemption) is the only path to a usable token.
    const fresh = issue();
    expect(tokens.resolveToken(fresh.accessToken).active).toBe(true);
    expect(tokens.introspect(fresh.accessToken)).toMatchObject({
      active: true,
    });
    expect(tokens.refresh({ refreshToken: fresh.refreshToken }).ok).toBe(true);
  });

  it("refuses a token whose family record does not exist", () => {
    const { accessToken } = issue();
    directWrite("UPDATE pdpp_access_tokens SET family_id = 'rfam_missing'");
    expect(tokens.resolveToken(accessToken).active).toBe(false);
    expect(tokens.introspect(accessToken)).toEqual({ active: false });
  });

  it("refuses a token linked to another grant's family", () => {
    const first = issue();
    const second = issue();
    const foreign = (
      store as unknown as {
        db: {
          prepare(s: string): { get(...a: unknown[]): { family_id: string } };
        };
      }
    ).db
      .prepare("SELECT family_id FROM pdpp_refresh_families WHERE grant_id = ?")
      .get(second.grant.grant_id).family_id;
    directWrite(
      "UPDATE pdpp_access_tokens SET family_id = ? WHERE grant_id = ?",
      foreign,
      first.grant.grant_id,
    );
    const context = tokens.resolveToken(first.accessToken);
    expect(context.active).toBe(false);
    expect(context.inactiveReason).toBe("unsupported_legacy_shape");
    // The other grant is untouched.
    expect(tokens.resolveToken(second.accessToken).active).toBe(true);
  });

  it("refresh checks the grant shape before it rotates the token", () => {
    const { grant, refreshToken } = issue();
    rewriteGrantJson(grant.grant_id, (g) => delete g.subject);
    const refused = tokens.refresh({ refreshToken });
    expect(refused.ok).toBe(false);
    // Nothing was superseded: the presented token is still the current one,
    // so presenting it again is a refusal for shape, not reuse detection.
    const again = tokens.refresh({ refreshToken });
    expect(again.ok).toBe(false);
    if (!again.ok) expect(again.failure.message).toMatch(/fresh consent/);
    const superseded = store.peekRefreshToken(refreshToken);
    expect(superseded).not.toBeNull();
  });

  /** Read one column straight from the scratch store file. */
  function directRead<T>(sql: string, ...params: unknown[]): T[] {
    const Database = createRequire(import.meta.url)("better-sqlite3");
    const db = new Database(join(dir, "auth.db"));
    const rows = db.prepare(sql).all(...params) as T[];
    db.close();
    return rows;
  }

  it("refresh on a missing family is refused: no rotation, no token", () => {
    const { refreshToken } = issue();
    directWrite("DELETE FROM pdpp_refresh_families");
    const before = directRead<{ n: number }>(
      "SELECT count(*) AS n FROM pdpp_access_tokens",
    )[0].n;
    const refused = tokens.refresh({ refreshToken });
    expect(refused.ok).toBe(false);
    if (!refused.ok) expect(refused.failure.message).toMatch(/fresh consent/);
    expect(
      directRead<{ n: number }>(
        "SELECT count(*) AS n FROM pdpp_access_tokens",
      )[0].n,
    ).toBe(before);
    expect(
      directRead<{ n: number }>(
        "SELECT count(*) AS n FROM pdpp_refresh_tokens WHERE superseded_at IS NOT NULL",
      )[0].n,
    ).toBe(0);
  });

  it("refresh on a family linked to another grant is refused: no rotation, no token", () => {
    const first = issue();
    const second = issue();
    directWrite(
      "UPDATE pdpp_refresh_families SET grant_id = ? WHERE grant_id = ?",
      second.grant.grant_id,
      first.grant.grant_id,
    );
    const tokenRows = () =>
      directRead<{ n: number }>(
        "SELECT count(*) AS n FROM pdpp_access_tokens",
      )[0].n;
    const before = tokenRows();
    const refused = tokens.refresh({ refreshToken: first.refreshToken });
    expect(refused.ok).toBe(false);
    if (!refused.ok) expect(refused.failure.message).toMatch(/fresh consent/);
    expect(tokenRows()).toBe(before);
    expect(
      directRead<{ n: number }>(
        "SELECT count(*) AS n FROM pdpp_refresh_tokens WHERE superseded_at IS NOT NULL",
      )[0].n,
    ).toBe(0);
  });
});

describe("spec-core L1566: an unreadable grant stays visible and endable", () => {
  it("lists the unparseable grant marked unreadable, ends it, and serves nothing from it", () => {
    const { grant, accessToken, refreshToken } = issue();
    directWrite(
      "UPDATE pdpp_grants SET grant_json = ? WHERE grant_id = ?",
      "{not json",
      grant.grant_id,
    );
    const listed = store.listGrantsForSubject(grant.subject.id);
    expect(listed).toHaveLength(1);
    expect(listed[0].grant.grant_id).toBe(grant.grant_id);
    expect(listed[0].unreadable).toBe(true);
    expect(listed[0].revokedAt).toBeNull();

    // Every client path refuses it.
    const context = expectRefusedEverywhere(accessToken, refreshToken);
    expect(context.inactiveReason).toBe("unsupported_legacy_shape");

    // The owner can end it, and it then reads as ended.
    expect(store.revokeGrant(grant.grant_id)).toBe(true);
    const after = store.listGrantsForSubject(grant.subject.id)[0];
    expect(after.unreadable).toBe(true);
    expect(after.revokedAt).not.toBeNull();
  });
});
