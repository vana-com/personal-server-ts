// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The throwaway server's legacy-authorization probe: installing the unsupported state is a stored change to the named grant
// while the server is stopped, the grant's version stays as issued, the integrity value is rewritten to match, and the probe has
// no per-request trace to give (the server writes none).

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { vanaOpenFailureProbe } from "../src/vana-ps-failure-probes.ts";
import { registerDisposable, unregisterDisposable } from "../src/vana-ps-operator-log.ts";
import { readStoredGrant } from "../src/vana-ps-stored-grant.ts";

const document = {
  version: "0.1.0",
  grant_id: "g1",
  client: { client_id: "c1" },
  streams: [{ name: "notes", fields: ["id"], required_fields: ["id"] }],
};

test("installing the legacy state changes only the named grant's stored shape and restarts the server", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-legacy-probe-test-"));
  const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
  db.exec(`CREATE TABLE pdpp_grants (grant_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, grant_json TEXT NOT NULL);
    CREATE TABLE pdpp_grant_integrity (grant_id TEXT PRIMARY KEY, integrity TEXT NOT NULL);`);
  for (const id of ["g1", "g2"]) {
    const text = JSON.stringify({ ...document, grant_id: id });
    db.prepare("INSERT INTO pdpp_grants VALUES (?, 'c1', ?)").run(id, text);
    db.prepare("INSERT INTO pdpp_grant_integrity VALUES (?, ?)").run(id, createHash("sha256").update(text).digest("hex"));
  }
  db.close();
  const order: string[] = [];
  const origin = "http://127.0.0.1:1";
  registerDisposable(origin, {
    operatorLog: { between: () => "" },
    proxy: { exchanges: () => [], afterNextAnswer: () => undefined } as never,
    restart: async (whileStopped?: (stateDir: string) => Promise<void>) => {
      order.push("stopped");
      await whileStopped?.(dir);
      order.push("started");
    },
  } as never);
  try {
    const open = vanaOpenFailureProbe(origin, () => ({}) as never);
    const probe = await open!("legacy-authorization");
    await probe.installLegacyAuthorization!({ grantId: "g1" } as never);
    assert.deepEqual(order, ["stopped", "started"]);
    const changed = readStoredGrant(dir, "g1");
    assert.equal(changed.version, "0.1.0");
    assert.equal(changed.grantShape, "object");
    assert.equal(JSON.parse(new DatabaseSync(join(dir, "pdpp-auth.db")).prepare("SELECT grant_json FROM pdpp_grants WHERE grant_id = 'g1'").get()!.grant_json as string).streams[0].required_fields, undefined);
    assert.deepEqual(JSON.parse(new DatabaseSync(join(dir, "pdpp-auth.db")).prepare("SELECT grant_json FROM pdpp_grants WHERE grant_id = 'g2'").get()!.grant_json as string), { ...document, grant_id: "g2" });
    assert.equal(await probe.traceFor("any"), null);
  } finally {
    unregisterDisposable(origin);
  }
});

test("the measured server, which has no throwaway handle, gives no legacy-authorization probe", async () => {
  const open = vanaOpenFailureProbe("http://127.0.0.1:2", () => ({}) as never);
  await assert.rejects(open!("legacy-authorization"));
});
