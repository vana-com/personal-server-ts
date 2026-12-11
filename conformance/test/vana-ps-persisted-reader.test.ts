// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The persisted-reader control damages only the candidate's stored grant, while the server is stopped, with the integrity value
// rewritten to match, and names the inputs it read back from the file. The control grant stays as issued.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { persistedReaderMember, SUPPORTED_GRANT_VERSIONS } from "../src/vana-ps-persisted-reader.ts";

const document = (id: string) => ({
  version: "0.1.0",
  grant_id: id,
  client: { client_id: `client-${id}` },
  streams: [{ name: "notes", fields: ["id"], required_fields: ["id"] }],
});

async function store() {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-persisted-reader-test-"));
  const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
  db.exec(`CREATE TABLE pdpp_grants (grant_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, grant_json TEXT NOT NULL);
    CREATE TABLE pdpp_grant_integrity (grant_id TEXT PRIMARY KEY, integrity TEXT NOT NULL);`);
  for (const id of ["control", "candidate"]) {
    const text = JSON.stringify(document(id));
    db.prepare("INSERT INTO pdpp_grants VALUES (?, ?, ?)").run(id, `client-${id}`, text);
    db.prepare("INSERT INTO pdpp_grant_integrity VALUES (?, ?)").run(id, createHash("sha256").update(text).digest("hex"));
  }
  db.close();
  const order: string[] = [];
  const process = {
    async restart(whileStopped?: (stateDir: string) => Promise<void>) {
      order.push("stopped");
      await whileStopped?.(dir);
      order.push("started");
    },
  };
  return { dir, order, open: persistedReaderMember(process as never) };
}

test("an unknown version is stored on the candidate only and read back", async () => {
  const { open, order } = await store();
  const reader = await open("control", "candidate", "unknown-version");
  assert.deepEqual(order, ["stopped", "started"]);
  assert.deepEqual(reader?.inputs, [
    { grantId: "control", grantShape: "object", hasClientBinding: true, version: "0.1.0" },
    { grantId: "candidate", grantShape: "object", hasClientBinding: true, version: "0.9.0" },
  ]);
  assert.equal(SUPPORTED_GRANT_VERSIONS.includes("0.9.0"), false);
  assert.equal(reader?.counts, undefined);
});

test("a missing binding leaves the version and shape as issued", async () => {
  const { open } = await store();
  const reader = await open("control", "candidate", "missing-binding");
  assert.deepEqual(reader?.inputs[1], { grantId: "candidate", grantShape: "object", hasClientBinding: false, version: "0.1.0" });
});

test("an unsupported shape is the shape written before the locked rules, under a supported version and with the client binding", async () => {
  const { open } = await store();
  const reader = await open("control", "candidate", "unsupported-shape");
  assert.deepEqual(reader?.inputs[1], { grantId: "candidate", grantShape: "other", hasClientBinding: true, version: "0.1.0" });
  assert.deepEqual(reader?.inputs[0], { grantId: "control", grantShape: "object", hasClientBinding: true, version: "0.1.0" });
});
