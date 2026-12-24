import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { sha256Hex } from "./crypto.js";
import { MAX_UNBOUND_AUTHORIZATION_ATTEMPTS } from "./auth-state.js";
import { openPdppAuthStore, type PdppAuthStore } from "./store.js";

let dir: string;
let dbPath: string;
let store: PdppAuthStore;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-attempt-cap-"));
  dbPath = join(dir, "auth.db");
  store = openPdppAuthStore(dbPath);
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

const receivedAt = new Date("2026-12-14T12:00:00.000Z");

function record(attemptId: string) {
  store.recordAuthorizationAttempt({
    attempt: {
      attemptId,
      requestDigest: sha256Hex(attemptId),
      instanceIds: ["inst_1"],
    },
    subjectId: "user_1",
    sourceId: "https://registry.pdpp.dev/connectors/spotify",
    receivedAt,
  });
}

/** Rows the way a flood of authorize requests inside one retention window leaves them. */
function seedFlood(rows: number) {
  const db = new Database(dbPath);
  try {
    db.prepare(
      `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
       INSERT INTO authorization_attempts (attempt_id, request_digest, owner_scope, received_at)
       SELECT 'flood_' || i, ?, 'scope', ? FROM n`,
    ).run(rows, "a".repeat(64), receivedAt.toISOString());
  } finally {
    db.close();
  }
}

function count(): number {
  const db = new Database(dbPath, { readonly: true });
  try {
    return (
      db.prepare("SELECT count(*) AS n FROM authorization_attempts").get() as {
        n: number;
      }
    ).n;
  } finally {
    db.close();
  }
}

describe("unbound authorization attempts are capped on write", () => {
  it("keeps a flood inside one retention window to the cap and keeps the newest attempt", () => {
    seedFlood(MAX_UNBOUND_AUTHORIZATION_ATTEMPTS + 500);
    record("newest");
    expect(count()).toBe(MAX_UNBOUND_AUTHORIZATION_ATTEMPTS);
    const db = new Database(dbPath, { readonly: true });
    try {
      expect(
        db
          .prepare(
            "SELECT 1 FROM authorization_attempts WHERE attempt_id = 'newest'",
          )
          .get(),
      ).toBeDefined();
    } finally {
      db.close();
    }
  });

  it("leaves a table under the cap alone", () => {
    seedFlood(10);
    record("newest");
    expect(count()).toBe(11);
  });
});
