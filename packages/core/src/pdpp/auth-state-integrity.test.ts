import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  hasStoredGrantClientBinding,
  initializePdppAuthStore,
} from "./auth-state.js";
import { sha256Hex } from "./crypto.js";
import { GrantLifecycleService } from "./lifecycle.js";
import type { PdppSqlDatabase } from "./sql-database.js";
import { openPdppAuthStore, type PdppAuthStore } from "./store.js";
import { AUTHORIZATION_CODE_TTL_SECONDS, PdppTokenService } from "./tokens.js";
import { isSupportedPersistedGrant, type Grant } from "./types.js";

let dir: string;
let store: PdppAuthStore;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-grant-integrity-"));
  store = openPdppAuthStore(join(dir, "auth.db"));
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

function insertGrant(grantId = "grant_abc"): Grant {
  const grant: Grant = {
    version: "0.1.0",
    grant_id: grantId,
    subject: { id: "user_1" },
    client: { client_id: "client_1" },
    source: {
      kind: "connector",
      id: "https://registry.pdpp.dev/connectors/spotify",
    },
    source_declaration: { version: "2026-08-11" },
    purpose_code: "test",
    access_mode: "continuous",
    streams: [],
    issued_at: new Date().toISOString(),
  };
  store.insertGrant({
    grant,
    subjectId: "user_1",
    reviewDigest: "d".repeat(64),
  });
  return grant;
}

describe("stored grant integrity", () => {
  it("refuses a grant whose stored document was widened on disk", () => {
    const grant = insertGrant();
    expect(store.getGrant(grant.grant_id)).not.toBeNull();

    const raw = new Database(join(dir, "auth.db"));
    const widened = {
      ...grant,
      streams: [{ name: "everything" }],
    };
    raw
      .prepare("UPDATE pdpp_grants SET grant_json = ? WHERE grant_id = ?")
      .run(JSON.stringify(widened), grant.grant_id);
    raw.close();

    expect(store.getGrant(grant.grant_id)).toBeNull();
    expect(store.listGrantsForSubject("user_1")).toEqual([]);
    expect(store.listAllGrants()).toEqual([]);
  });

  it("seals pre-existing grants once when the integrity table first appears", () => {
    const grant = insertGrant();
    store.close();

    const raw = new Database(join(dir, "auth.db"));
    raw.exec("UPDATE pdpp_state_meta SET version = 1 WHERE id = 1");
    raw.exec("DROP TABLE pdpp_grant_integrity");
    raw.close();

    const counts: number[] = [];
    store = openPdppAuthStore(join(dir, "auth.db"), {
      onUnverifiableActiveGrants: (count) => counts.push(count),
    });
    const upgraded = new Database(join(dir, "auth.db"), { readonly: true });
    expect(
      upgraded
        .prepare("SELECT version FROM pdpp_state_meta WHERE id = 1")
        .get(),
    ).toEqual({ version: 2 });
    upgraded.close();
    expect(counts).toEqual([]);
    expect(store.getGrant(grant.grant_id)).not.toBeNull();
  });

  it("finishes the one-time sealing on the next start when a start stopped partway", () => {
    const first = insertGrant("grant_one");
    const second = insertGrant("grant_two");
    store.close();

    // The state of a database from before the integrity table existed.
    const raw = new Database(join(dir, "auth.db"));
    raw.exec("UPDATE pdpp_state_meta SET version = 1 WHERE id = 1");
    raw.exec("DROP TABLE pdpp_grant_integrity");

    // First start after upgrade: the app stops while sealing, after the first
    // grant has been sealed and before the second has.
    let sealWrites = 0;
    const stopsPartway: PdppSqlDatabase = {
      get inTransaction() {
        return raw.inTransaction;
      },
      exec: (sql) => raw.exec(sql),
      transaction: (operation) => raw.transaction(operation),
      close: () => raw.close(),
      prepare: (sql) => {
        const statement = raw.prepare(sql);
        if (!sql.includes("INTO pdpp_grant_integrity")) return statement;
        return {
          get: (...args) => statement.get(...args),
          all: (...args) => statement.all(...args),
          run: (...args) => {
            sealWrites += 1;
            if (sealWrites === 2) throw new Error("app stopped while sealing");
            return statement.run(...args);
          },
        };
      },
    };
    expect(() => initializePdppAuthStore(stopsPartway)).toThrow(
      "app stopped while sealing",
    );
    expect(
      raw.prepare("SELECT version FROM pdpp_state_meta WHERE id = 1").get(),
    ).toEqual({ version: 1 });
    expect(
      raw
        .prepare(
          "SELECT name FROM sqlite_master WHERE name = 'pdpp_grant_integrity'",
        )
        .get(),
    ).toBeUndefined();
    raw.close();

    // Next start: both grants approved before the upgrade must resolve.
    store = openPdppAuthStore(join(dir, "auth.db"));
    expect(store.getGrant(first.grant_id)).not.toBeNull();
    expect(store.getGrant(second.grant_id)).not.toBeNull();
    expect(store.listGrantsForSubject("user_1")).toHaveLength(2);
  });

  it("still refuses a grant that lost its seal after the sealing finished", () => {
    const kept = insertGrant("grant_kept");
    const unsealed = insertGrant("grant_unsealed");
    store.close();

    const raw = new Database(join(dir, "auth.db"));
    raw
      .prepare("DELETE FROM pdpp_grant_integrity WHERE grant_id = ?")
      .run(unsealed.grant_id);
    raw.close();

    // Not sealed again on start: a missing seal on an existing table is
    // corruption, not an upgrade.
    const missing: number[] = [];
    store = openPdppAuthStore(join(dir, "auth.db"), {
      onUnverifiableActiveGrants: (count) => missing.push(count),
    });
    expect(missing).toEqual([1]);
    expect(store.getGrant(kept.grant_id)).not.toBeNull();
    expect(store.getGrant(unsealed.grant_id)).toBeNull();
    expect(
      store.listGrantsForSubject("user_1").map((g) => g.grant.grant_id),
    ).toEqual([kept.grant_id]);
  });

  it("warns when an otherwise active saved document is damaged even with a seal row", () => {
    const grant = insertGrant("grant_damaged");
    store.close();
    const raw = new Database(join(dir, "auth.db"));
    // An incomplete serialized document models a damaged local write; it cannot authorize anything.
    raw
      .prepare("UPDATE pdpp_grants SET grant_json = ? WHERE grant_id = ?")
      .run("{", grant.grant_id);
    raw.close();

    const warned: number[] = [];
    store = openPdppAuthStore(join(dir, "auth.db"), {
      onUnverifiableActiveGrants: (count) => warned.push(count),
    });
    expect(warned).toEqual([1]);
    expect(store.getGrant(grant.grant_id)).toBeNull();
  });

  it("leaves previously sealed grants unavailable when the integrity table is missing", () => {
    const grant = insertGrant("grant_lost_table");
    store.close();
    const raw = new Database(join(dir, "auth.db"));
    raw.exec("DROP TABLE pdpp_grant_integrity");
    raw.close();

    const warned: number[] = [];
    store = openPdppAuthStore(join(dir, "auth.db"), {
      onUnverifiableActiveGrants: (count) => warned.push(count),
    });
    expect(warned).toEqual([1]);
    expect(store.getGrant(grant.grant_id)).toBeNull();
  });

  it("does not warn about expired, revoked, or consumed grants with a closed read window", () => {
    const expired = insertGrant("grant_expired");
    const revoked = insertGrant("grant_revoked");
    const consumed = insertGrant("grant_consumed");
    store.close();
    const raw = new Database(join(dir, "auth.db"));
    const lastYear = "2000-01-01T00:00:00Z";
    raw
      .prepare("UPDATE pdpp_grants SET expires_at = ? WHERE grant_id = ?")
      .run(lastYear, expired.grant_id);
    raw
      .prepare("UPDATE pdpp_grants SET revoked_at = ? WHERE grant_id = ?")
      .run(lastYear, revoked.grant_id);
    raw
      .prepare(
        "UPDATE pdpp_grants SET access_mode = 'single_use', consumed_at = ? WHERE grant_id = ?",
      )
      .run(lastYear, consumed.grant_id);
    raw.exec("DELETE FROM pdpp_grant_integrity");
    raw.close();

    const warned: number[] = [];
    store = openPdppAuthStore(join(dir, "auth.db"), {
      onUnverifiableActiveGrants: (count) => warned.push(count),
    });
    expect(warned).toEqual([]);
    expect(store.listGrantsForSubject("user_1")).toEqual([]);
  });

  it("refuses an unsupported future state version with a clear diagnostic", () => {
    const location = join(dir, "future.db");
    openPdppAuthStore(location).close();
    const versionFixture = new Database(location);
    versionFixture
      .prepare("UPDATE pdpp_state_meta SET version = 999 WHERE id = 1")
      .run();
    versionFixture.close();

    expect(() => openPdppAuthStore(location)).toThrow(
      /version 999.*supports 2/u,
    );
  });
});

describe("retained grant client binding", () => {
  it.each([undefined, null, {}, { client_id: "" }, { client_id: "other-app" }])(
    "refuses an absent or different approved identity (%j)",
    (client) => {
      expect(hasStoredGrantClientBinding("registered-app", client)).toBe(false);
    },
  );

  it.each([
    "registered-app",
    "previously-registered-app",
    "https://example.test/client",
  ])(
    "validates matching stored facts independently of the identifier format (%s)",
    (clientId) => {
      expect(
        hasStoredGrantClientBinding(clientId, { client_id: clientId }),
      ).toBe(true);
      expect(hasStoredGrantClientBinding("", { client_id: "" })).toBe(false);
    },
  );

  it("keeps valid approvals visible and endable after reopen without a registration lookup", () => {
    const prior = insertGrant("existing-grant");
    store.insertGrant({
      grant: {
        ...prior,
        grant_id: "hosted-grant",
        client: { client_id: "https://example.test/client" },
      },
      subjectId: prior.subject.id,
      reviewDigest: "d".repeat(64),
    });
    const notifications: number[] = [];
    store.close();
    store = openPdppAuthStore(join(dir, "auth.db"), {
      onUnverifiableActiveGrants: (count) => notifications.push(count),
    });

    expect(store.getGrant("existing-grant")?.clientId).toBe(
      prior.client.client_id,
    );
    expect(store.getGrant("hosted-grant")?.clientId).toBe(
      "https://example.test/client",
    );
    expect(
      store
        .listOwnerGrantsForSubject(prior.subject.id)
        .map((entry) => entry.grant.grant_id)
        .sort(),
    ).toEqual(["existing-grant", "hosted-grant"]);
    expect(store.listOwnerGrantsForSubject("different-owner")).toEqual([]);
    expect(store.getGrantForOwner("missing-grant")).toBeNull();
    expect(notifications).toEqual([]);

    expect(store.revokeGrant("existing-grant")).toBe(true);
    expect(store.getGrantForOwner("existing-grant")?.revokedAt).toBeTruthy();
  });
});

describe("sealed mismatched or damaged grant through the store", () => {
  /**
   * Seed a grant whose sealed document the client-binding check refuses.
   *
   * The grant first goes through the store's own insert/seal path (and,
   * when asked, token issuance) as a valid approval for `client_1`.
   * `insertGrant` derives the row's client from the document, so it cannot
   * itself create a mismatch: the narrow test-local bypass below rewrites
   * only `grant_json` and its integrity seal, exactly as an older or
   * damaged install that sealed such a document would have left it. Row
   * identity (grant, subject, client, source) is untouched. The refused
   * document carries distinctive purpose/source/stream values so tests can
   * prove none of them leak into the owner placeholder.
   */
  function seedSealedRefusedGrant(
    grantId: string,
    client: unknown,
    options: { issueToken?: boolean } = {},
  ): { grant: Grant; accessToken?: string; refreshToken?: string } {
    const grant: Grant = {
      version: "0.1.0",
      grant_id: grantId,
      subject: { id: "user_1" },
      client: { client_id: "client_1" },
      source: {
        kind: "connector",
        id: "https://registry.pdpp.dev/connectors/spotify",
      },
      source_declaration: { version: "2026-08-11" },
      purpose_code: "original-purpose",
      access_mode: "continuous",
      streams: [
        {
          name: "top_artists",
          instance_ids: ["spotify-account-a"],
          fields: ["id", "name"],
          required_fields: ["id"],
        },
      ],
      issued_at: new Date().toISOString(),
    };
    store.insertGrant({
      grant,
      subjectId: "user_1",
      reviewDigest: "d".repeat(64),
    });

    let accessToken: string | undefined;
    let refreshToken: string | undefined;
    if (options.issueToken) {
      const tokens = new PdppTokenService(store);
      store.insertAuthCode("code_refused_grant", {
        grantId,
        clientId: "client_1",
        redirectUri: "https://app.example.com/callback",
        codeChallenge: null,
        codeChallengeMethod: null,
        expiresAt: new Date(
          Date.now() + AUTHORIZATION_CODE_TTL_SECONDS * 1000,
        ).toISOString(),
      });
      const redeemed = tokens.redeemAuthorizationCode({
        code: "code_refused_grant",
        clientId: "client_1",
        redirectUri: "https://app.example.com/callback",
      });
      if (!redeemed.ok) throw new Error("setup: redeem failed");
      accessToken = redeemed.issued.access_token;
      refreshToken = redeemed.issued.refresh_token as string;
      expect(tokens.resolveToken(accessToken).active).toBe(true);
    }

    const refusedJson = JSON.stringify({
      ...grant,
      client,
      purpose_code: "refused-purpose",
      source: { kind: "connector", id: "https://refused.example/source" },
      streams: [
        {
          name: "everything",
          instance_ids: ["refused-instance"],
          fields: ["secret"],
          required_fields: ["secret"],
        },
      ],
    });
    const raw = new Database(join(dir, "auth.db"));
    raw
      .prepare("UPDATE pdpp_grants SET grant_json = ? WHERE grant_id = ?")
      .run(refusedJson, grantId);
    raw
      .prepare(
        "UPDATE pdpp_grant_integrity SET integrity = ? WHERE grant_id = ?",
      )
      .run(sha256Hex(refusedJson), grantId);
    raw.close();
    return { grant, accessToken, refreshToken };
  }

  /**
   * The owner still sees the grant, marked unreadable (so it needs fresh
   * consent), built from row identity only. Asserted by every test below:
   * swapping `getGrantForOwner`/`ownerGrantFromRow` back to the validated
   * lookup returns null here and fails each of them.
   */
  function expectOwnerPlaceholder(grantId: string) {
    const owner = store.getGrantForOwner(grantId);
    expect(owner).not.toBeNull();
    expect(owner?.unreadable).toBe(true);
    expect(owner?.clientId).toBe("client_1");
    expect(owner?.subjectId).toBe("user_1");
    expect(owner?.grant.version).toBe("unreadable");
    expect(owner?.grant.client.client_id).toBe("client_1");
    expect(owner?.grant.source.id).toBe(
      "https://registry.pdpp.dev/connectors/spotify",
    );
    expect(owner?.grant.purpose_code).toBe("");
    expect(owner?.grant.streams).toEqual([]);
    expect(isSupportedPersistedGrant(owner?.grant)).toBe(false);
    const serialized = JSON.stringify(owner);
    for (const refused of [
      "other-app",
      "refused-purpose",
      "refused.example",
      "everything",
      "refused-instance",
      "secret",
    ]) {
      expect(serialized).not.toContain(refused);
    }
    return owner!;
  }

  it("lists a sealed mismatched grant for the owner as unreadable, with no refused-document fields", () => {
    seedSealedRefusedGrant("grant_mismatched_list", {
      client_id: "other-app",
    });

    const listed = store.listOwnerGrantsForSubject("user_1");
    expect(listed.map((entry) => entry.grant.grant_id)).toEqual([
      "grant_mismatched_list",
    ]);
    expect(listed[0].unreadable).toBe(true);
    expectOwnerPlaceholder("grant_mismatched_list");
    expect(store.listOwnerGrantsForSubject("different-owner")).toEqual([]);
  });

  it("lets the owner end a sealed grant with a damaged app record", () => {
    seedSealedRefusedGrant("grant_damaged_revoke", null);
    expect(expectOwnerPlaceholder("grant_damaged_revoke").revokedAt).toBeNull();

    expect(store.revokeGrant("grant_damaged_revoke")).toBe(true);

    const ended = expectOwnerPlaceholder("grant_damaged_revoke");
    expect(ended.revokedAt).toBeTruthy();
    expect(store.revokeGrant("grant_damaged_revoke")).toBe(false);
  });

  it("records owner erasure for a sealed mismatched grant without throwing", () => {
    seedSealedRefusedGrant("grant_mismatched_erasure", {
      client_id: "other-app",
    });
    expectOwnerPlaceholder("grant_mismatched_erasure");

    const lifecycle = new GrantLifecycleService(store);
    let result: ReturnType<typeof lifecycle.requestErasureForOwner>;
    expect(() => {
      result = lifecycle.requestErasureForOwner({
        subjectId: "user_1",
        grantId: "grant_mismatched_erasure",
        advance: false,
        actionId: "erase-mismatched",
        inScope: () => true,
      });
    }).not.toThrow();

    expect(result!.ok).toBe(true);
    if (result!.ok) {
      expect(result!.result.grants).toEqual([
        {
          grant_id: "grant_mismatched_erasure",
          state: "recorded",
          ended: true,
          disposition: "delete",
        },
      ]);
    }
    const instruction = store.lifecycle.getInstruction(
      "grant_mismatched_erasure",
    );
    expect(instruction?.clientId).toBe("client_1");
    expect(instruction?.effectiveAt).toBeTruthy();
    expect(
      expectOwnerPlaceholder("grant_mismatched_erasure").revokedAt,
    ).toBeTruthy();
  });

  it("returns nothing to client lookups and refuses a data read under a sealed mismatched grant", () => {
    const { accessToken, refreshToken } = seedSealedRefusedGrant(
      "grant_mismatched_read",
      { client_id: "other-app" },
      { issueToken: true },
    );
    expectOwnerPlaceholder("grant_mismatched_read");

    expect(store.getGrant("grant_mismatched_read")).toBeNull();
    expect(store.listGrantsForSubject("user_1")).toEqual([]);
    expect(store.listAllGrants()).toEqual([]);

    const tokens = new PdppTokenService(store);
    expect(tokens.resolveToken(accessToken!).active).toBe(false);
    expect(tokens.introspect(accessToken!)).toEqual({ active: false });
    const refreshed = tokens.refresh({ refreshToken: refreshToken! });
    expect(refreshed.ok).toBe(false);
    if (!refreshed.ok) expect(refreshed.failure.code).toBe("invalid_grant");
  });

  it("counts sealed mismatched and client-id-less grants as unverifiable at startup", () => {
    seedSealedRefusedGrant("grant_mismatched_startup", {
      client_id: "other-app",
    });
    // A damaged app record with no own client_id at all.
    seedSealedRefusedGrant("grant_no_client_id_startup", {});
    store.close();

    const warned: number[] = [];
    store = openPdppAuthStore(join(dir, "auth.db"), {
      onUnverifiableActiveGrants: (count) => warned.push(count),
    });

    expect(warned).toEqual([2]);
    expectOwnerPlaceholder("grant_mismatched_startup");
    expectOwnerPlaceholder("grant_no_client_id_startup");
    expect(store.getGrant("grant_mismatched_startup")).toBeNull();
    expect(
      store
        .listOwnerGrantsForSubject("user_1")
        .map((entry) => entry.grant.grant_id)
        .sort(),
    ).toEqual(["grant_mismatched_startup", "grant_no_client_id_startup"]);
  });
});
