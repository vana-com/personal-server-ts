import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { initializePdppAuthStore } from "./auth-state.js";
import type { PdppSqlDatabase } from "./sql-database.js";
import { openPdppAuthStore, type PdppAuthStore } from "./store.js";
import type { Grant } from "./types.js";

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
      onMissingGrantSeals: (count) => counts.push(count),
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
      onMissingGrantSeals: (count) => missing.push(count),
    });
    expect(missing).toEqual([1]);
    expect(store.getGrant(kept.grant_id)).not.toBeNull();
    expect(store.getGrant(unsealed.grant_id)).toBeNull();
    expect(
      store.listGrantsForSubject("user_1").map((g) => g.grant.grant_id),
    ).toEqual([kept.grant_id]);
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
