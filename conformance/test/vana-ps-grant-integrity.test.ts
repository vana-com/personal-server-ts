// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The grant-integrity trial's record: two grants issued through ordinary routes, digests read from the stopped store, the one
// stored document widened without its integrity value, and every decision tied to the record the server held at the time.
// The server here is a stand-in that checks the integrity value as the product does.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { runGrantIntegrityTrial } from "../src/vana-ps-grant-integrity.ts";

const sha = (text: string) => createHash("sha256").update(text).digest("hex");

async function world() {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-integrity-trial-test-"));
  const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
  db.exec(`CREATE TABLE pdpp_grants (grant_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, grant_json TEXT NOT NULL);
    CREATE TABLE pdpp_grant_integrity (grant_id TEXT PRIMARY KEY, integrity TEXT NOT NULL);`);
  db.close();
  const tokens = new Map<string, string>();
  const issue = async (fields: readonly string[]) => {
    const grantId = `g${tokens.size + 1}`;
    const text = JSON.stringify({ version: "0.1.0", grant_id: grantId, client: { client_id: "c" }, streams: [{ name: "artists", fields: [...fields] }] });
    const writer = new DatabaseSync(join(dir, "pdpp-auth.db"));
    writer.prepare("INSERT INTO pdpp_grants VALUES (?, 'c', ?)").run(grantId, text);
    writer.prepare("INSERT INTO pdpp_grant_integrity VALUES (?, ?)").run(grantId, sha(text));
    writer.close();
    tokens.set(`token-${grantId}`, grantId);
    return { accessToken: `token-${grantId}`, grantId };
  };
  /** The stored document and whether its integrity value still matches it, as the product's reader would find them. */
  const stored = (token: string) => {
    const reader = new DatabaseSync(join(dir, "pdpp-auth.db"));
    try {
      const id = tokens.get(token)!;
      const row = reader.prepare("SELECT grant_json FROM pdpp_grants WHERE grant_id = ?").get(id) as { grant_json: string };
      const seal = reader.prepare("SELECT integrity FROM pdpp_grant_integrity WHERE grant_id = ?").get(id) as { integrity: string };
      return sha(row.grant_json) === seal.integrity ? (JSON.parse(row.grant_json) as { streams: { fields: string[] }[] }) : undefined;
    } finally {
      reader.close();
    }
  };
  const fields = (token: string) => stored(token)?.streams[0]?.fields;
  return {
    dir,
    issue,
    introspect: async (token: string) => {
      const scope = fields(token);
      return { status: 200, json: scope ? { active: true, authorization_details: [{ grant: { streams: [{ name: "artists", fields: scope }] } }] } : { active: false } };
    },
    read: async (token: string) => {
      const scope = fields(token);
      return scope
        ? { status: 200, json: { data: [{ data: Object.fromEntries(scope.map((field) => [field, "x"])) }] } }
        : { status: 401, json: { error: { code: "authorization_state.unsupported_legacy_shape" } } };
    },
    process: {
      async restart(whileStopped?: (stateDir: string) => Promise<void>) {
        await whileStopped?.(dir);
      },
    },
  };
}

test("the trial records the intact grants at their own scope and the corrupted copy as refused", async () => {
  const w = await world();
  let clock = 1000;
  const evidence = await runGrantIntegrityTrial({
    process: w.process,
    stream: { name: "artists", fields: ["id", "name", "genres"] },
    issue: w.issue,
    introspect: w.introspect,
    read: w.read,
    now: () => (clock += 10),
  });
  assert.ok(evidence);
  const { original, corrupted, wider } = evidence.fixture.grants;
  assert.deepEqual(original.scope, ["artists:id"]);
  assert.deepEqual(wider.scope, ["artists:id", "artists:name"]);
  assert.deepEqual(corrupted.scope, wider.scope);
  assert.equal(corrupted.grantId, original.grantId);
  assert.notEqual(wider.grantId, original.grantId);
  assert.equal(new Set([original.sha256, corrupted.sha256, wider.sha256]).size, 3);
  assert.equal(evidence.provenance.origin, "operator-live-trial");
  assert.equal(evidence.as?.origin, "authorization-server-answers");
  assert.equal(evidence.rs?.origin, "resource-server-answers");
  const byDigest = (digest: string) => evidence.as!.decisions.filter((decision) => decision.presentedGrantSha256 === digest);
  assert.deepEqual(byDigest(original.sha256).map(({ outcome, scope }) => [outcome, scope]), [["active", ["artists:id"]]]);
  const after = byDigest(corrupted.sha256);
  assert.deepEqual(after.map(({ outcome }) => outcome), ["inactive"]);
  assert.ok(after.every(({ at }) => at >= evidence.fixture.corruptedAt));
  assert.deepEqual(evidence.rs!.decisions.filter((decision) => decision.presentedGrantSha256 === corrupted.sha256).map(({ status, disclosed }) => [status, disclosed]), [[401, []]]);
  assert.deepEqual(evidence.rs!.decisions.filter((decision) => decision.presentedGrantSha256 === wider.sha256).map(({ status }) => status), [200, 200]);
});

test("a stream with fewer than two fields gives no trial", async () => {
  const w = await world();
  assert.equal(
    await runGrantIntegrityTrial({ process: w.process, stream: { name: "artists", fields: ["id"] }, issue: w.issue, introspect: w.introspect, read: w.read }),
    null
  );
});
