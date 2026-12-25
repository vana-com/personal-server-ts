/**
 * `insertGrantWithAuthCode` atomicity.
 *
 * A grant and its authorization code must land together or not at all: a
 * grant with no redeemable code is stranded, and a caller retrying after a
 * failed write must find no partial state left behind.
 */

import { mkdtempSync, rmSync, statSync } from "node:fs";
import Database from "better-sqlite3";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  applyDurabilityPragmas,
  openPdppAuthStore,
  type PdppAuthStore,
} from "./store.js";
import { computeDeclarationDigest } from "./declaration.js";
import type { DeclarationSnapshot, Grant } from "./types.js";

let dir: string;
let store: PdppAuthStore;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "pdpp-store-"));
  store = openPdppAuthStore(join(dir, "auth.db"));
});

afterEach(() => {
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

function grantFixture(overrides: Partial<Grant> = {}): Grant {
  return {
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
    ...overrides,
  };
}

describe("retainDeclaration", () => {
  it("refuses to backfill a retained declaration with bytes from a different digest", () => {
    const original = '{"streams":[]}';
    const changed = '{"streams":[{"name":"other"}]}';
    const snapshot: DeclarationSnapshot = {
      source_id: "https://registry.pdpp.dev/connectors/spotify",
      source_kind: "connector",
      version: "2026-08-11",
      digest: computeDeclarationDigest(original),
      streams: [],
    };
    store.retainDeclaration(snapshot);
    expect(() =>
      store.retainDeclaration(
        { ...snapshot, digest: computeDeclarationDigest(changed) },
        changed,
      ),
    ).toThrow(/digest/i);
    expect(
      store.getDeclarationDocument(snapshot.source_id, snapshot.version),
    ).toBeNull();
    store.retainDeclaration(snapshot, original);
    expect(
      store.getDeclarationDocument(snapshot.source_id, snapshot.version),
    ).toBe(original);
  });
});

describe("insertGrantWithAuthCode", () => {
  it("persists both the grant and the code together", () => {
    const grant = grantFixture();
    store.insertGrantWithAuthCode({
      grant,
      subjectId: "user_1",
      reviewDigest: "d".repeat(64),
      code: "pdpp_code_ok",
      authCode: {
        grantId: grant.grant_id,
        clientId: "client_1",
        redirectUri: "https://app.example.com/callback",
        codeChallenge: null,
        codeChallengeMethod: null,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
    });

    expect(store.getGrant(grant.grant_id)).not.toBeNull();
    expect(store.consumeAuthCode("pdpp_code_ok")).not.toBeNull();
  });

  it("rolls back the grant when the auth-code insert fails, leaving nothing durable", () => {
    const grant = grantFixture();
    const authCode = {
      grantId: grant.grant_id,
      clientId: "client_1",
      redirectUri: "https://app.example.com/callback",
      codeChallenge: null,
      codeChallengeMethod: null,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    };

    // Pre-insert an unrelated grant and a code pointing at it, so the code
    // value is already taken. The transaction's own insertAuthCode call then
    // hits a real PRIMARY KEY (code_hash) violation — a genuine SQLite-level
    // failure, not a mocked throw.
    const priorGrant = grantFixture({ grant_id: "grant_prior" });
    store.insertGrant({
      grant: priorGrant,
      subjectId: "user_1",
      reviewDigest: "e".repeat(64),
    });
    store.insertAuthCode("pdpp_code_collide", {
      ...authCode,
      grantId: priorGrant.grant_id,
    });

    expect(() =>
      store.insertGrantWithAuthCode({
        grant,
        subjectId: "user_1",
        reviewDigest: "d".repeat(64),
        code: "pdpp_code_collide",
        authCode,
      }),
    ).toThrow();

    // The grant must not have survived the failed transaction — otherwise a
    // grant exists with no code a caller could ever redeem for it.
    expect(store.getGrant(grant.grant_id)).toBeNull();
    expect(store.getGrant(priorGrant.grant_id)).not.toBeNull();
    expect(store.consumeAuthCode("pdpp_code_collide")?.grantId).toBe(
      priorGrant.grant_id,
    );
  });
});

describe("pairwise identifiers", () => {
  it("re-derives the same subject id and instance handle after a restore loses the assignment rows", () => {
    const dbPath = join(dir, "auth.db");
    const subjectId = store.pairwiseSubjectId("user_1", "client_1");
    const handle = store
      .assignPairwiseInstanceHandles("user_1", "client_1", ["instance_1"])
      .get("instance_1");
    expect(subjectId).toMatch(/^pws_/);
    expect(handle).toMatch(/^pwi_/);
    // A different client is a different pair and gets a different value.
    expect(store.pairwiseSubjectId("user_1", "client_2")).not.toBe(subjectId);
    store.close();

    // Simulate restoring the database to a snapshot taken before those
    // assignments: the rows are gone, the key file beside it is not.
    const raw = new Database(dbPath);
    raw.exec("DELETE FROM pdpp_pairwise_subjects");
    raw.exec("DELETE FROM pdpp_pairwise_instances");
    raw.close();

    store = openPdppAuthStore(dbPath);
    expect(store.pairwiseSubjectId("user_1", "client_1")).toBe(subjectId);
    expect(
      store
        .assignPairwiseInstanceHandles("user_1", "client_1", ["instance_1"])
        .get("instance_1"),
    ).toBe(handle);
  });

  it("derives a different subject id and instance handle when only the subject, the instance or the issuer changes", () => {
    // Core 1429, 1398: an identifier is scoped to issuer, subject and client
    // (and the instance, for a handle). Each test below changes ONE input and
    // keeps the rest, so a derivation that ignored that input would fail.
    const subjectA = store.pairwiseSubjectId("user_1", "client_1");
    const handleA = store
      .assignPairwiseInstanceHandles("user_1", "client_1", ["instance_1"])
      .get("instance_1");

    // Subject only: same key, same client, same instance.
    expect(store.pairwiseSubjectId("user_2", "client_1")).not.toBe(subjectA);
    expect(
      store
        .assignPairwiseInstanceHandles("user_2", "client_1", ["instance_1"])
        .get("instance_1"),
    ).not.toBe(handleA);

    // Instance only: same key, same subject, same client.
    expect(
      store
        .assignPairwiseInstanceHandles("user_1", "client_1", ["instance_2"])
        .get("instance_2"),
    ).not.toBe(handleA);

    // Field boundaries are length-prefixed: moving a character from the
    // subject into the client does not give the same message.
    expect(store.pairwiseSubjectId("user_1x", "client_1")).not.toBe(
      store.pairwiseSubjectId("user_1", "xclient_1"),
    );

    // A client asking again gets the values it already holds.
    expect(store.pairwiseSubjectId("user_1", "client_1")).toBe(subjectA);
    expect(
      store
        .assignPairwiseInstanceHandles("user_1", "client_1", ["instance_1"])
        .get("instance_1"),
    ).toBe(handleA);

    // Issuer only: a second store has its own derivation key, so the same
    // subject, client and instance yield different values there.
    const otherDir = mkdtempSync(join(tmpdir(), "pdpp-store-issuer-"));
    const otherIssuer = openPdppAuthStore(join(otherDir, "auth.db"));
    try {
      expect(otherIssuer.pairwiseSubjectId("user_1", "client_1")).not.toBe(
        subjectA,
      );
      expect(
        otherIssuer
          .assignPairwiseInstanceHandles("user_1", "client_1", ["instance_1"])
          .get("instance_1"),
      ).not.toBe(handleA);
    } finally {
      otherIssuer.close();
      rmSync(otherDir, { recursive: true, force: true });
    }
  });

  it("keeps an identifier assigned before derivation existed", () => {
    const dbPath = join(dir, "auth.db");
    store.close();
    const raw = new Database(dbPath);
    raw
      .prepare(
        `INSERT INTO pdpp_pairwise_subjects
           (subject_id, client_id, pairwise_id, assigned_at)
         VALUES (?, ?, ?, ?)`,
      )
      .run("user_1", "client_1", "pws_legacy", new Date().toISOString());
    raw.close();

    store = openPdppAuthStore(dbPath);
    expect(store.pairwiseSubjectId("user_1", "client_1")).toBe("pws_legacy");
  });

  it("refuses a new assignment without a key, while existing ones stay readable", () => {
    const dbPath = join(dir, "auth.db");
    const subjectId = store.pairwiseSubjectId("user_1", "client_1");
    store.close();

    store = openPdppAuthStore(dbPath, { pairwiseKey: null });
    expect(store.pairwiseSubjectId("user_1", "client_1")).toBe(subjectId);
    expect(() => store.pairwiseSubjectId("user_1", "client_2")).toThrow(
      /pairwise derivation key/i,
    );
    expect(() =>
      store.assignPairwiseInstanceHandles("user_1", "client_1", ["instance_1"]),
    ).toThrow(/pairwise derivation key/i);
    expect(store.findPairwiseSubjectId("user_1", "client_2")).toBeNull();
  });

  it("creates the derivation key beside the database, owner-only", () => {
    store.pairwiseSubjectId("user_1", "client_1");
    const keyPath = join(dir, "auth.db.pairwise-key");
    expect(statSync(keyPath).mode & 0o777).toBe(0o600);
  });
});

describe("durability pragmas", () => {
  it("asks SQLite for a full flush on every commit, including the drive cache on macOS", () => {
    const file = join(dir, "pragmas.db");
    const db = new Database(file);
    try {
      applyDurabilityPragmas(db);
      expect(db.pragma("journal_mode", { simple: true })).toBe("wal");
      // synchronous: 0 OFF, 1 NORMAL, 2 FULL, 3 EXTRA
      expect(db.pragma("synchronous", { simple: true })).toBe(2);
      expect(db.pragma("fullfsync", { simple: true })).toBe(1);
    } finally {
      db.close();
    }
  });
});
