// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The bad-store control damages only the stopped server's version row, reports a refusal only with the product's own
// diagnostic in the server's log, and replaces the whole authorization store on a clean load. The server here is a stand-in
// that records the order of stop and start and whether it "starts".

import assert from "node:assert/strict";
import { mkdtemp, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { createHash } from "node:crypto";
import { badStoreLoader, missingBindingLoader } from "../src/vana-ps-bad-store.ts";

const DIAGNOSTIC = "Persisted PDPP authorization state is version 999, which this build cannot validate (supports 2).";

/** A loopback server that answers the authorization server metadata request with one status. */
async function metadata(status: number): Promise<{ baseUrl: string; close: () => void }> {
  const http = createServer((_request, response) => {
    response.statusCode = status;
    response.end("{}");
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  http.unref();
  return { baseUrl: `http://127.0.0.1:${(http.address() as AddressInfo).port}`, close: () => http.close() };
}

async function server(options: { starts: boolean; log: string; metadataStatus?: number }) {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-bad-store-test-"));
  const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
  db.exec("CREATE TABLE pdpp_state_meta (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL); INSERT INTO pdpp_state_meta VALUES (1, 2);");
  db.close();
  await writeFile(join(dir, "pdpp-auth.db.history-anchor.json"), "{}");
  await writeFile(join(dir, "index.db"), "records");
  const answers = await metadata(options.metadataStatus ?? 200);
  return {
    dir,
    close: answers.close,
    version: () => {
      const reader = new DatabaseSync(join(dir, "pdpp-auth.db"));
      try {
        return (reader.prepare("SELECT version FROM pdpp_state_meta").get() as { version: unknown }).version;
      } finally {
        reader.close();
      }
    },
    process: {
      baseUrl: answers.baseUrl,
      operatorLog: { between: () => options.log },
      restartMayRefuse: async (whileStopped: (stateDir: string) => Promise<void>) => {
        await whileStopped(dir);
        return { started: options.starts, window: { from: 0, to: 1 } };
      },
    },
  };
}

test("an unsupported version is written to the stopped store and the refusal carries the product's diagnostic", async () => {
  const fake = await server({ starts: false, log: `boot\nError: ${DIAGNOSTIC}\n    at open` });
  const answer = await badStoreLoader(fake.process)({ version: "unsupported", grants: [] });
  assert.deepEqual(answer, { refusedToServe: true, diagnostic: DIAGNOSTIC });
  assert.equal(fake.version(), 999);
});

test("a malformed shape puts text where the version belongs", async () => {
  const fake = await server({ starts: false, log: DIAGNOSTIC });
  const answer = await badStoreLoader(fake.process)({ version: "0.1", grants: "malformed" });
  assert.equal(typeof answer, "object");
  assert.equal(fake.version(), "malformed");
});

test("a server that comes up on the damaged store has accepted it", async () => {
  const fake = await server({ starts: true, log: "" });
  assert.equal(await badStoreLoader(fake.process)({ version: "unsupported", grants: [] }), true);
});

test("a server that keeps running without its authorization server and logs the diagnostic has refused the state", async () => {
  const fake = await server({ starts: true, log: `Error: ${DIAGNOSTIC}`, metadataStatus: 404 });
  assert.deepEqual(await badStoreLoader(fake.process)({ version: "unsupported", grants: [] }), { refusedToServe: true, diagnostic: DIAGNOSTIC });
  fake.close();
});

test("a diagnostic in the log does not count as a refusal while the authorization server answers", async () => {
  const fake = await server({ starts: true, log: `Error: ${DIAGNOSTIC}`, metadataStatus: 200 });
  assert.equal(await badStoreLoader(fake.process)({ version: "unsupported", grants: [] }), true);
  fake.close();
});

test("an end with no diagnostic about the state is not a refusal", async () => {
  const fake = await server({ starts: false, log: "Error: listen EADDRINUSE" });
  await assert.rejects(badStoreLoader(fake.process)({ version: "unsupported", grants: [] }), /no diagnostic/u);
});

test("a clean load replaces the whole authorization store and leaves the other files", async () => {
  const fake = await server({ starts: true, log: "" });
  assert.equal(await badStoreLoader(fake.process)({ version: "0.1", grants: [] }), true);
  assert.deepEqual(await readdir(fake.dir), ["index.db"]);
});

test("a state with grants is not something the control can write", async () => {
  const fake = await server({ starts: true, log: "" });
  await assert.rejects(badStoreLoader(fake.process)({ version: "0.1", grants: [{}] }), /cannot write grants/u);
});

test("wiring the loader into the adapter keeps the controls the adapter's class supplies", async () => {
  const { withBadStoreLoader } = await import("../src/vana-ps-disposable.ts");
  class Adapter {
    families = { authorization: { controls: { loadAuthorizationState: async () => false as boolean } } };
    async ownerToken() {
      return "owner";
    }
  }
  const fake = await server({ starts: true, log: "" });
  const adapter = new Adapter();
  const wired = withBadStoreLoader(adapter as never, fake.process) as unknown as Adapter;
  // A copy made by spreading the instance would drop `ownerToken`, and the suite then stops on a missing owner token control.
  assert.equal(await wired.ownerToken(), "owner");
  // The loader in place is the one that restarts this server's own process on an empty store.
  assert.equal(await (wired.families.authorization.controls.loadAuthorizationState as unknown as (state: unknown) => Promise<unknown>)({ version: "0.1", grants: [] }), true);
  assert.deepEqual(await readdir(fake.dir), ["index.db"]);
});

test("the missing-binding control removes the client from one stored grant, reseals it, and leaves the other grant alone", async () => {
  const fake = await server({ starts: true, log: "" });
  const db = new DatabaseSync(join(fake.dir, "pdpp-auth.db"));
  db.exec(
    "CREATE TABLE pdpp_grants (grant_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, grant_json TEXT NOT NULL); CREATE TABLE pdpp_grant_integrity (grant_id TEXT PRIMARY KEY, integrity TEXT NOT NULL);"
  );
  for (const id of ["g1", "g2"]) {
    db.prepare("INSERT INTO pdpp_grants VALUES (?, 'c1', ?)").run(id, JSON.stringify({ grant_id: id, client: { client_id: "c1" }, streams: [] }));
  }
  db.close();
  assert.equal(await missingBindingLoader(fake.process)("g1"), true);
  const reader = new DatabaseSync(join(fake.dir, "pdpp-auth.db"));
  const stored = (id: string) => reader.prepare("SELECT grant_json FROM pdpp_grants WHERE grant_id = ?").get(id) as { grant_json: string };
  assert.equal("client" in JSON.parse(stored("g1").grant_json), false);
  assert.equal("client" in JSON.parse(stored("g2").grant_json), true);
  const integrity = reader.prepare("SELECT integrity FROM pdpp_grant_integrity WHERE grant_id = 'g1'").get() as { integrity: string };
  assert.equal(integrity.integrity, createHash("sha256").update(stored("g1").grant_json).digest("hex"));
  reader.close();
  fake.close();
});
