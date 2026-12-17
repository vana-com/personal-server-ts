// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The record-store fault damages the stopped server's record tables from outside and the repair puts the copy back; the
// operator log reader names the request, code and message of a server-fault entry.

import assert from "node:assert/strict";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { apiErrorReports } from "../src/vana-ps-operator-log.ts";
import { damageRecordStore, discardRecordStoreBackup, faultBackupDir, repairRecordStore } from "../src/vana-ps-record-store-fault.ts";

async function stoppedStore(run: (dir: string) => Promise<void>) {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-record-fault-test-"));
  try {
    const db = new DatabaseSync(join(dir, "index.db"));
    db.exec("PRAGMA journal_mode = WAL");
    db.exec("CREATE TABLE pdpp_records (stream TEXT, key TEXT, body TEXT, PRIMARY KEY (stream, key))");
    db.exec("CREATE TABLE pdpp_record_changes (seq INTEGER PRIMARY KEY, stream TEXT, key TEXT)");
    db.exec("CREATE TABLE other (v TEXT)");
    const insert = db.prepare("INSERT INTO pdpp_records VALUES (?, ?, ?)");
    for (let i = 0; i < 300; i += 1) insert.run("notes", `k${i}`, "x".repeat(200));
    db.exec("INSERT INTO pdpp_record_changes (stream, key) VALUES ('notes', 'k1')");
    db.exec("INSERT INTO other VALUES ('kept')");
    db.close();
    await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
    await rm(faultBackupDir(dir), { recursive: true, force: true });
  }
}

const read = (dir: string, sql: string) => {
  const db = new DatabaseSync(join(dir, "index.db"));
  try {
    return db.prepare(sql).all();
  } finally {
    db.close();
  }
};

test("the record table fails to read with the database's own fault, the history and other tables stay readable, and the repair puts the copy back", async () => {
  await stoppedStore(async (dir) => {
    await damageRecordStore(dir);
    assert.throws(() => read(dir, "SELECT count(*) FROM pdpp_records"), /malformed|corrupt|not a database/iu);
    assert.deepEqual(read(dir, "SELECT key FROM pdpp_record_changes").map((row) => (row as { key: string }).key), ["k1"]);
    assert.deepEqual(read(dir, "SELECT v FROM other").map((row) => (row as { v: string }).v), ["kept"]);
    await repairRecordStore(dir);
    assert.equal(Number((read(dir, "SELECT count(*) AS n FROM pdpp_records")[0] as { n: number }).n), 300);
    await discardRecordStoreBackup(dir);
    await assert.rejects(stat(faultBackupDir(dir)));
  });
});

test("a store with no record tables is refused, not damaged", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-record-fault-test-"));
  try {
    const db = new DatabaseSync(join(dir, "index.db"));
    db.exec("CREATE TABLE other (v TEXT)");
    db.close();
    await assert.rejects(damageRecordStore(dir), /no record tables/u);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a server-fault entry is read in the JSON and the pretty form, with its request id, code and message", () => {
  const json = `{"level":50,"route":"/v1/streams/x/records","requestId":"req_1","errorCode":"api_error","err":{"name":"SqliteError","message":"database disk image is malformed","stack":"a\\nb"},"msg":"PDPP resource server error"}\n`;
  assert.deepEqual(apiErrorReports(json), [{ requestId: "req_1", errorCode: "api_error", message: "database disk image is malformed" }]);
  const pretty = `[12:00:00.000] ERROR (1): PDPP resource server error\n    route: "/v1/streams/x/records"\n    requestId: "req_2"\n    errorCode: "api_error"\n    err: {\n      "type": "Error",\n      "message": "boom",\n      "stack": "x"\n    }\n`;
  assert.deepEqual(apiErrorReports(pretty), [{ requestId: "req_2", errorCode: "api_error", message: "boom" }]);
  assert.deepEqual(apiErrorReports("nothing here\n"), []);
});
