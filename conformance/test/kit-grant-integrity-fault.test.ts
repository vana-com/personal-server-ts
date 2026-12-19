// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The grant-integrity trial's two stored changes (hooks/life/state-fault.mjs, `grant-read` and `grant-widen`), made on a
// stopped server's authorization database. Protected risk: a "widened" grant that was re-sealed (so the trial would test a
// legitimate record, not corruption), or a digest that is not the exact stored text.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";

const HOOK = new URL("../v3/hooks/life/state-fault.mjs", import.meta.url).pathname;
const sha = (text: string) => createHash("sha256").update(text).digest("hex");
const document = JSON.stringify({ version: "1", streams: [{ name: "s", fields: ["id", "granted"], required_fields: ["id"] }] });

function withStore(body: (dir: string, db: () => DatabaseSync) => void) {
  mkdirSync(join(homedir(), ".tmp"), { recursive: true });
  const dir = mkdtempSync(join(homedir(), ".tmp", "grant-integrity-"));
  try {
    const open = () => new DatabaseSync(join(dir, "pdpp-auth.db"));
    const db = open();
    db.exec("CREATE TABLE pdpp_grants (grant_id TEXT PRIMARY KEY, grant_json TEXT); CREATE TABLE pdpp_grant_integrity (grant_id TEXT PRIMARY KEY, integrity TEXT)");
    db.prepare("INSERT INTO pdpp_grants VALUES (?, ?)").run("g1", document);
    db.prepare("INSERT INTO pdpp_grant_integrity VALUES (?, ?)").run("g1", sha(document));
    db.close();
    body(dir, open);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const run = (dir: string, ...args: string[]) => spawnSync("node", [HOOK, "stored-change", dir, ...args], { encoding: "utf8" });

test("grant-read changes nothing and reports the digest of the exact stored text and its stream:field labels", () => {
  withStore((dir, open) => {
    const done = run(dir, "grant-read", "g1");
    assert.equal(done.status, 0, done.stderr);
    const read = JSON.parse(done.stdout);
    assert.deepEqual(read.before, read.after);
    assert.equal(read.after.sha256, sha(document));
    assert.deepEqual(read.after.scope, ["s:id", "s:granted"]);
    const db = open();
    assert.equal((db.prepare("SELECT grant_json FROM pdpp_grants").get() as { grant_json: string }).grant_json, document);
    db.close();
  });
});

test("grant-widen names the wider field list in the stored grant and leaves the integrity value as issued", () => {
  withStore((dir, open) => {
    const done = run(dir, "grant-widen", "g1", "id,granted,denied");
    assert.equal(done.status, 0, done.stderr);
    const read = JSON.parse(done.stdout);
    assert.equal(read.before.sha256, sha(document));
    assert.notEqual(read.after.sha256, read.before.sha256);
    assert.deepEqual(read.after.scope, ["s:id", "s:granted", "s:denied"]);
    const db = open();
    assert.equal((db.prepare("SELECT integrity FROM pdpp_grant_integrity").get() as { integrity: string }).integrity, sha(document));
    db.close();
  });
});

test("grant-widen without a field list or for an unknown grant fails and changes nothing", () => {
  withStore((dir) => {
    assert.notEqual(run(dir, "grant-widen", "g1").status, 0);
    assert.notEqual(run(dir, "grant-widen", "nope", "id").status, 0);
    assert.equal(JSON.parse(run(dir, "grant-read", "g1").stdout).after.sha256, sha(document));
  });
});

test("binding-absent drops the stored grant's client binding and seals the record again", () => {
  const bound = JSON.stringify({ version: "1", client: { id: "c1" }, streams: [] });
  mkdirSync(join(homedir(), ".tmp"), { recursive: true });
  const dir = mkdtempSync(join(homedir(), ".tmp", "grant-binding-"));
  try {
    const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
    db.exec("CREATE TABLE pdpp_grants (grant_id TEXT PRIMARY KEY, grant_json TEXT); CREATE TABLE pdpp_grant_integrity (grant_id TEXT PRIMARY KEY, integrity TEXT)");
    db.prepare("INSERT INTO pdpp_grants VALUES (?, ?)").run("g1", bound);
    db.prepare("INSERT INTO pdpp_grant_integrity VALUES (?, ?)").run("g1", sha(bound));
    db.close();
    const done = run(dir, "binding-absent", "g1");
    assert.equal(done.status, 0, done.stderr);
    assert.deepEqual(JSON.parse(done.stdout), { before: { id: "c1" }, after: null });
    const after = new DatabaseSync(join(dir, "pdpp-auth.db"));
    const stored = (after.prepare("SELECT grant_json FROM pdpp_grants").get() as { grant_json: string }).grant_json;
    assert.equal(JSON.parse(stored).client, undefined);
    assert.equal((after.prepare("SELECT integrity FROM pdpp_grant_integrity").get() as { integrity: string }).integrity, sha(stored));
    after.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
