// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaResourceIntrospection } from "../src/vana-ps-resources-b6.ts";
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
  assert.ok(Date.now() - began >= 200);
  assert.deepEqual(s.paths, []);
});

test("an advance longer than the real-time limit, or not a finite count, stops with the member named", async () => {
  const facet = vanaResourceIntrospection("http://ps.test", "client", server([]).http, owner);
  for (const seconds of [121, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(async () => await facet.advance(seconds), stoppedWith("control:resources.introspection.advance"));
  }
});
