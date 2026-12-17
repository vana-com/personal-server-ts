// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { vanaResourceIntrospection } from "../src/vana-ps-resources-b6.ts";
import { digestOf } from "../src/vana-ps-token-storage.ts";
import { stoppedWith } from "./stops.ts";

/** A server whose revocation answers 200 and whose introspection answers come from `introspect`, in order. */
function server(introspect: Array<{ status: number; body: unknown }>) {
  const paths: string[] = [];
  const http = (async (input: string | URL | Request) => {
    const path = new URL(String(input)).pathname;
    paths.push(path);
    if (path === "/pdpp/v1/token/revoke") return new Response("{}", { status: 200 });
    const next = introspect.shift() ?? { status: 500, body: {} };
    return new Response(JSON.stringify(next.body), { status: next.status, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { http, paths };
}
const owner = async () => "owner-token";

test("inactive is reported only after the server's own introspection answers active:false", async () => {
  const s = server([{ status: 200, body: { active: true } }, { status: 200, body: { active: false } }]);
  await vanaResourceIntrospection("http://ps.test", "client", s.http, owner).answer("t", "inactive");
  assert.deepEqual(s.paths, ["/pdpp/v1/introspect", "/pdpp/v1/token/revoke", "/pdpp/v1/introspect"]);
});

test("a revocation that leaves the token active is not reported as inactive", async () => {
  const s = server([{ status: 200, body: { active: true } }, { status: 200, body: { active: true } }]);
  await assert.rejects(
    async () => await vanaResourceIntrospection("http://ps.test", "client", s.http, owner).answer("t", "inactive"),
    stoppedWith("control:resources.introspection.answer.inactive")
  );
});

test("with no owner bearer the case is not run and nothing is revoked", async () => {
  const s = server([]);
  await assert.rejects(
    async () => await vanaResourceIntrospection("http://ps.test", "client", s.http, async () => undefined).answer("t", "inactive"),
    stoppedWith("control:resources.introspection.answer.inactive")
  );
  assert.deepEqual(s.paths, []);
});

test("an introspection route that does not answer is not run, and nothing is revoked", async () => {
  const s = server([{ status: 401, body: { error: "invalid_token" } }]);
  await assert.rejects(
    async () => await vanaResourceIntrospection("http://ps.test", "client", s.http, owner).answer("t", "inactive"),
    stoppedWith("control:resources.introspection.answer.inactive")
  );
  assert.deepEqual(s.paths, ["/pdpp/v1/introspect"]);
});

test("advance waits that long in real time and sends nothing to the server", async () => {
  const s = server([]);
  const facet = vanaResourceIntrospection("http://ps.test", "client", s.http, owner);
  const began = Date.now();
  await facet.advance(0.2);
  assert.ok(Date.now() - began >= 190, "a 0.2 s advance waited in real time (timers may fire a few ms early)");
  assert.deepEqual(s.paths, []);
});

test("an advance longer than the real-time limit, or not a finite count, stops with the member named", async () => {
  const facet = vanaResourceIntrospection("http://ps.test", "client", server([]).http, owner);
  for (const seconds of [121, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(async () => await facet.advance(seconds), stoppedWith("control:resources.introspection.advance"));
  }
});

// Stored-state answers (isolated control on a throwaway server): the facet stops the server, changes the stored record of the
// grant the bearer was issued under, reads the file back, and starts the server again.

async function throwaway() {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-b6-stored-"));
  const grant = {
    version: "0.1.0",
    grant_id: "g1",
    streams: [{ name: "notes", fields: ["id", "title"], required_fields: ["id"], instance_ids: ["i1"] }],
  };
  const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
  db.exec(`CREATE TABLE pdpp_grants (grant_id TEXT PRIMARY KEY, client_id TEXT, grant_json TEXT);
    CREATE TABLE pdpp_grant_integrity (grant_id TEXT PRIMARY KEY, integrity TEXT);
    CREATE TABLE pdpp_access_tokens (token_hash TEXT PRIMARY KEY, grant_id TEXT,
      token_kind TEXT NOT NULL CHECK (token_kind IN ('owner','client')));
    INSERT INTO pdpp_access_tokens VALUES ('h1', 'g1', 'client');`);
  db.prepare("INSERT INTO pdpp_grants VALUES ('g1', 'c1', ?)").run(JSON.stringify(grant));
  db.close();
  const log: string[] = [];
  const observe = {
    proxy: {} as never,
    async restart(whileStopped?: (stateDir: string) => Promise<void>) {
      log.push("stop");
      await whileStopped?.(dir);
      log.push("start");
    },
  };
  const read = <T>(sql: string): T[] => {
    const reader = new DatabaseSync(join(dir, "pdpp-auth.db"));
    try {
      return reader.prepare(sql).all().map((row) => ({ ...row })) as T[];
    } finally {
      reader.close();
    }
  };
  return { observe, log, read, dir };
}

const activeClient = { status: 200, body: { active: true, pdpp_token_kind: "client", grant_id: "g1" } };

test("a throwaway facet declares itself co-located; the measured one does not", () => {
  assert.equal(vanaResourceIntrospection("http://ps.test", "client", server([]).http, owner).localEquivalent, undefined);
  assert.equal(
    vanaResourceIntrospection("http://ps.test", "client", server([]).http, owner, { proxy: {} as never, restart: async () => {} }).localEquivalent,
    true
  );
});

test("kind-unknown and kind-case rewrite the stored token kind of the bearer's own grant and read it back", async () => {
  for (const [change, kind] of [["kind-unknown", "https://fixture.invalid/unrecognized-kind"], ["kind-case", "Client"]] as const) {
    const { observe, log, read } = await throwaway();
    const s = server([activeClient]);
    await vanaResourceIntrospection("http://ps.test", "client", s.http, owner, observe).answer("t", change);
    assert.deepEqual(log, ["stop", "start"]);
    assert.deepEqual(read("SELECT token_kind FROM pdpp_access_tokens"), [{ token_kind: kind }]);
  }
});

test("floor-not-granted adds a required field the stream does not grant, sealed as another writer would", async () => {
  const { observe, read } = await throwaway();
  await vanaResourceIntrospection("http://ps.test", "client", server([activeClient]).http, owner, observe).answer("t", "floor-not-granted");
  const [row] = read<{ grant_json: string }>("SELECT grant_json FROM pdpp_grants");
  const stream = JSON.parse(row?.grant_json ?? "{}").streams[0];
  assert.deepEqual(stream.required_fields, ["id", "fixture_field_the_grant_does_not_list"]);
  assert.deepEqual(stream.fields, ["id", "title"]);
  assert.equal(read("SELECT integrity FROM pdpp_grant_integrity").length, 1);
});

test("the four malformed or absent floors are sealed in the stored grant of the named stream and read back", async () => {
  const cases = [
    ["floor-not-array", undefined, "id"],
    ["floor-absent", undefined, undefined],
    ["floor-non-string", "notes", ["id", 1]],
    ["floor-duplicate", "notes", ["id", "id"]],
  ] as const;
  for (const [change, selector, floor] of cases) {
    const { observe, log, read } = await throwaway();
    await vanaResourceIntrospection("http://ps.test", "client", server([activeClient]).http, owner, observe).answer("t", change, selector);
    assert.deepEqual(log, ["stop", "start"], change);
    const stream = JSON.parse(read<{ grant_json: string }>("SELECT grant_json FROM pdpp_grants")[0]?.grant_json ?? "{}").streams[0];
    assert.deepEqual(stream.required_fields, floor, change);
    assert.equal("required_fields" in stream, floor !== undefined, change);
    assert.deepEqual(stream.fields, ["id", "title"], change);
    assert.equal(read("SELECT integrity FROM pdpp_grant_integrity").length, 1, change);
  }
  // A named stream the grant does not hold is not read back as changed, so the case is not run.
  const { observe } = await throwaway();
  await assert.rejects(
    async () =>
      await vanaResourceIntrospection("http://ps.test", "client", server([activeClient]).http, owner, observe).answer("t", "floor-duplicate", "other"),
    /did not read back/
  );
});

test("floor-absent on a named stream removes that StreamGrant's floor only and returns the stored values on both sides", async () => {
  const { observe, read } = await throwaway();
  const changed = await vanaResourceIntrospection("http://ps.test", "client", server([activeClient]).http, owner, observe).answer(
    "t",
    "floor-absent",
    "notes"
  );
  const stream = JSON.parse(read<{ grant_json: string }>("SELECT grant_json FROM pdpp_grants")[0]?.grant_json ?? "{}").streams[0];
  assert.equal("required_fields" in stream, false);
  assert.ok(changed);
  assert.deepEqual((changed.before as { required_fields?: unknown }[])[0]?.required_fields, ["id"]);
  assert.deepEqual(changed.after, [stream]);
});

test("grant-major gives the stored grant the named major, or 9000.1.0 when none is named", async () => {
  for (const [selector, version] of [[undefined, "9000.1.0"], ["7.0.0", "7.0.0"]] as const) {
    const { observe, read } = await throwaway();
    await vanaResourceIntrospection("http://ps.test", "client", server([activeClient]).http, owner, observe).answer("t", "grant-major", selector);
    assert.equal(JSON.parse(read<{ grant_json: string }>("SELECT grant_json FROM pdpp_grants")[0]?.grant_json ?? "{}").version, version);
  }
});

test("a stored change stops with the member named when the server is not a throwaway or the bearer is not an active client", async () => {
  await assert.rejects(
    async () => await vanaResourceIntrospection("http://ps.test", "client", server([activeClient]).http, owner).answer("t", "kind-unknown"),
    stoppedWith("control:resources.introspection.answer.kind-unknown")
  );
  const { observe, log } = await throwaway();
  await assert.rejects(
    async () =>
      await vanaResourceIntrospection("http://ps.test", "client", server([{ status: 200, body: { active: false } }]).http, owner, observe).answer("t", "kind-case"),
    stoppedWith("control:resources.introspection.answer.kind-case")
  );
  assert.deepEqual(log, []);
});

test("kind-case on an owner bearer rewrites only the stored token with that bearer's digest and reads it back", async () => {
  const { observe, log, read, dir } = await throwaway();
  const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
  db.prepare("INSERT INTO pdpp_access_tokens VALUES (?, NULL, 'owner')").run(digestOf("t"));
  db.close();
  const reply = { status: 200, body: { active: true, pdpp_token_kind: "owner" } };
  await vanaResourceIntrospection("http://ps.test", "client", server([reply]).http, owner, observe).answer("t", "kind-case");
  assert.deepEqual(log, ["stop", "start"]);
  assert.deepEqual(read("SELECT token_hash, token_kind FROM pdpp_access_tokens WHERE grant_id IS NULL"), [{ token_hash: digestOf("t"), token_kind: "Client" }]);
  assert.deepEqual(read("SELECT token_kind FROM pdpp_access_tokens WHERE grant_id = 'g1'"), [{ token_kind: "client" }]);
});

test("a change this server cannot make in its stored state still stops with the member named", async () => {
  const { observe, log } = await throwaway();
  for (const change of ["binding-missing", "binding-conflict", "grant-absent"] as const) {
    await assert.rejects(
      async () => await vanaResourceIntrospection("http://ps.test", "client", server([activeClient]).http, owner, observe).answer("t", change),
      stoppedWith(`control:resources.introspection.answer.${change}`)
    );
  }
  assert.deepEqual(log, []);
});
