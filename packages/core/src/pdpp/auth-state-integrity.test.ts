import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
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

function insertGrant(): Grant {
  const grant: Grant = {
    version: "0.1.0",
    grant_id: "grant_abc",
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
    raw.exec("DROP TABLE pdpp_grant_integrity");
    raw.close();

    store = openPdppAuthStore(join(dir, "auth.db"));
    expect(store.getGrant(grant.grant_id)).not.toBeNull();
  });
});
