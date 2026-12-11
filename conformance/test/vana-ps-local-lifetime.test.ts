// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The co-located lifetime observation (Core 2732): an in-window read, then a read after the bearer's own exp. The kit records
// when each request was sent, the expiry the server's own introspection named, and the status the server returned.

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaLocalLifetime } from "../src/vana-ps-local-lifetime.ts";

function fixture(options: { lifetimeSeconds: number; servesAfterExp?: boolean }) {
  const exp = Math.ceil(Date.now() / 1000) + options.lifetimeSeconds;
  const reads: number[] = [];
  const http = (async (input: string | URL | Request) => {
    const path = new URL(String(input)).pathname;
    if (path === "/pdpp/v1/introspect") {
      return new Response(JSON.stringify({ active: true, pdpp_token_kind: "client", exp }), { status: 200 });
    }
    reads.push(Date.now());
    const expired = Date.now() >= exp * 1000 && !options.servesAfterExp;
    return new Response(JSON.stringify(expired ? { error: { code: "authentication_error" } } : { data: [] }), { status: expired ? 401 : 200 });
  }) as typeof fetch;
  const family = {
    fixture: { cast: { streams: { primary: "notes" }, instances: { first: "i1" } }, streams: [{ name: "notes", requiredFields: ["id"] }] },
    grant: async () => ({ grantId: "g1", token: "bearer" }),
  };
  return { http, reads, exp, family: () => family as never };
}

test("the kit reads once in the window and once after exp, and reports what the server answered", async () => {
  const { http, reads, exp, family } = fixture({ lifetimeSeconds: 1 });
  const captured = await vanaLocalLifetime("http://ps.test", http, family, async () => "owner")();
  assert.ok(captured?.lifetime);
  const { lifetime } = captured;
  assert.equal(reads.length, 2);
  assert.equal(lifetime.expiresAt, exp * 1000);
  assert.equal(lifetime.withinWindowControl, true);
  assert.equal(lifetime.use, "refused-expired-result");
  assert.equal(lifetime.status, 401);
  assert.ok(lifetime.validationStartedAt < exp * 1000 && lifetime.decisionAt >= exp * 1000);
});

test("a server that still serves the bearer after exp is reported as having used the result", async () => {
  const { http, family } = fixture({ lifetimeSeconds: 1, servesAfterExp: true });
  const captured = await vanaLocalLifetime("http://ps.test", http, family, async () => "owner")();
  assert.equal(captured?.lifetime?.use, "used-original-result");
  assert.equal(captured?.lifetime?.status, 200);
});

test("a bearer that expires further away than the kit waits gives no observation", async () => {
  const { http, reads, family } = fixture({ lifetimeSeconds: 3600 });
  assert.equal(await vanaLocalLifetime("http://ps.test", http, family, async () => "owner")(), null);
  assert.equal(reads.length, 0);
});
