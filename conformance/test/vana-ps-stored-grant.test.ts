// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The stored-grant control changes one grant row of a stopped server's authorization database. A sealed change rewrites the
// integrity value beside the document (a record of another writer); an unsealed change leaves it (corruption). Each change is
// read back from the file. The disposable hook for RS-11 mints the two supported versions through the adapter and any other
// version through a stored change followed by a restart.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { withUnsupportedGrantVersions } from "../src/vana-ps-disposable.ts";
import { asText, editStoredGrant, readStoredGrant, withoutClient, withoutRequiredFields, withVersion } from "../src/vana-ps-stored-grant.ts";

const digest = (text: string) => createHash("sha256").update(text).digest("hex");

const DOCUMENT = {
  version: "0.1.0",
  grant_id: "g1",
  client: { client_id: "client-1" },
  streams: [{ name: "notes", fields: ["id", "title"], required_fields: ["id"] }],
};

async function store() {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-stored-grant-test-"));
  const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
  db.exec(`CREATE TABLE pdpp_grants (grant_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, grant_json TEXT NOT NULL);
    CREATE TABLE pdpp_grant_integrity (grant_id TEXT PRIMARY KEY, integrity TEXT NOT NULL);`);
  const text = JSON.stringify(DOCUMENT);
  db.prepare("INSERT INTO pdpp_grants VALUES ('g1', 'client-1', ?)").run(text);
  db.prepare("INSERT INTO pdpp_grant_integrity VALUES ('g1', ?)").run(digest(text));
  db.close();
  const integrity = () => {
    const reader = new DatabaseSync(join(dir, "pdpp-auth.db"));
    try {
      return (reader.prepare("SELECT integrity FROM pdpp_grant_integrity WHERE grant_id = 'g1'").get() as { integrity: string }).integrity;
    } finally {
      reader.close();
    }
  };
  return { dir, integrity };
}

test("a sealed version change is read back from the file and the integrity value matches the new document", async () => {
  const { dir, integrity } = await store();
  const after = editStoredGrant(dir, "g1", withVersion("9000.1.0"), "sealed");
  assert.equal(after.version, "9000.1.0");
  assert.equal(after.grantShape, "object");
  assert.equal(after.hasClientBinding, true);
  assert.deepEqual(after.scope, ["notes:id", "notes:title"]);
  assert.equal(integrity(), after.sha256);
  assert.deepEqual(readStoredGrant(dir, "g1"), after);
});

test("an unsealed change leaves the integrity value as issued", async () => {
  const { dir, integrity } = await store();
  const before = readStoredGrant(dir, "g1");
  const after = editStoredGrant(dir, "g1", (document) => ({ ...document, streams: [{ name: "notes", fields: ["id", "title", "body"] }] }), "unsealed");
  assert.equal(integrity(), before.sha256);
  assert.notEqual(after.sha256, before.sha256);
  assert.deepEqual(after.scope, ["notes:id", "notes:title", "notes:body"]);
});

test("a document with no client reads as unbound, and text where the document belongs reads as another shape", async () => {
  const unbound = editStoredGrant((await store()).dir, "g1", withoutClient, "sealed");
  assert.equal(unbound.hasClientBinding, false);
  assert.equal(unbound.grantShape, "object");
  const older = editStoredGrant((await store()).dir, "g1", withoutRequiredFields, "sealed");
  assert.equal(older.grantShape, "other");
  assert.equal(older.version, "0.1.0");
  assert.equal(older.hasClientBinding, true);
  const text = editStoredGrant((await store()).dir, "g1", asText('"unsupported"'), "sealed");
  assert.equal(text.grantShape, "other");
  assert.equal(text.hasClientBinding, true);
  assert.equal(text.version, "");
});

test("a grant the store does not hold is an error, never a silent no-op", async () => {
  const { dir } = await store();
  assert.throws(() => editStoredGrant(dir, "missing", withVersion("2.0.0"), "sealed"), /no grant missing/u);
});

function adapterWith(log: string[]) {
  return {
    async grantWithSchemaVersion(version: string) {
      log.push(`mint ${version}`);
      return { accessToken: `token-${version}`, grantId: "g1" };
    },
  };
}

test("the two supported versions come from the adapter and any other is a stored change then a restart", async () => {
  const { dir } = await store();
  const log: string[] = [];
  const proc = {
    async restart(whileStopped?: (stateDir: string) => Promise<void>) {
      log.push("restart");
      await whileStopped?.(dir);
    },
  };
  const wired = withUnsupportedGrantVersions(adapterWith(log) as never, proc as never) as ReturnType<typeof adapterWith>;
  assert.deepEqual(await wired.grantWithSchemaVersion("0.2.0"), { accessToken: "token-0.2.0", grantId: "g1" });
  assert.deepEqual(log, ["mint 0.2.0"]);
  const issued = await wired.grantWithSchemaVersion("9000.1.0");
  assert.deepEqual(issued, { accessToken: "token-0.1.0", grantId: "g1" });
  assert.deepEqual(log, ["mint 0.2.0", "mint 0.1.0", "restart"]);
  assert.equal(readStoredGrant(dir, "g1").version, "9000.1.0");
});
