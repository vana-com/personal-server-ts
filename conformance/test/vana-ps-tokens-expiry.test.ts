// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import type { TokenLifecycleFamily } from "@pdpp/conformance-suite";
import { MAX_REAL_WAIT_MS, shortLivedTokenFamily, waitUntil } from "../src/vana-ps-tokens-expiry.ts";

const client = {
  baseUrl: "http://127.0.0.1:1",
  clientId: "short_client",
  grantLifetimeSeconds: 3,
  redirectUri: "https://app.example.com/callback",
  stream: { name: "media", fields: ["caption"] },
};

const approve = async () => "https://app.example.com/callback?code=x";
const introspect = async () => ({ active: true });
const base = {
  kind: "tokens",
  limits: [],
  metadataUrl: "http://127.0.0.1:1/.well-known/oauth-authorization-server/pdpp/v1",
  client: { id: "ordinary", redirectUri: "https://app.example.com/callback", authentication: "public" },
  approve,
  introspect,
  // Members bound to the ordinary client or its owner endings: none of them may reach the short-lived family.
  controls: { endGrant: async () => undefined },
  observeOwnerErasureConfirmation: async () => null,
  openOwnerLifecycle: async () => null,
  introspectAsClient: async () => ({ status: 200, body: { client_id: "ordinary" } }),
  read: async () => new Response("ordinary"),
  ordinaryDetail: { type: "t", source: { id: "s" }, access_mode: "continuous", streams: [{ name: "top", fields: ["a"] }] },
} as unknown as TokenLifecycleFamily;

test("the short-lived family carries only members that take the client from what they are given, and its own", () => {
  const family = shortLivedTokenFamily(base, client, fetch);
  assert.deepEqual(Object.keys(family).sort(), [
    "approve",
    "client",
    "controls",
    "introspect",
    "introspectAsClient",
    "kind",
    "limits",
    "metadataUrl",
    "ordinaryDetail",
    "read",
  ]);
  assert.equal(family.approve, approve);
  assert.equal(family.introspect, introspect);
  assert.equal(family.client.id, "short_client");
  assert.deepEqual(family.ordinaryDetail.streams, [{ name: "media", fields: ["caption"] }]);
  assert.deepEqual(Object.keys(family.controls ?? {}), ["advanceTo"]);
});

test("the client's own introspection and read name the short-lived client and stream, and report the first answer", async () => {
  const seen: { url: string; redirect?: RequestRedirect; body?: unknown }[] = [];
  const http = async (input: string | URL | Request, init?: RequestInit) => {
    seen.push({ url: String(input), ...(init?.redirect ? { redirect: init.redirect } : {}), body: init?.body });
    return new Response(JSON.stringify({ active: false }), { status: 302, headers: { location: "http://elsewhere/" } });
  };
  const family = shortLivedTokenFamily(base, client, http);
  const asked = await family.introspectAsClient?.("tok");
  const read = await family.read("tok");
  assert.equal(asked?.status, 302);
  assert.equal(read.status, 302);
  assert.match(String(seen[0]?.body), /client_id=short_client/u);
  assert.match(seen[1]?.url ?? "", /\/v1\/streams\/media\/records/u);
  assert.deepEqual(
    seen.map(({ redirect }) => redirect),
    ["manual", "manual"]
  );
});

test("waitUntil sleeps, then returns only once the service's own answer is dated at or after the instant", async () => {
  let clock = 5_000;
  const slept: number[] = [];
  const sleep = async (ms: number) => {
    slept.push(ms);
    clock += ms;
  };
  // The service's Date trails this host's clock by 2 s of whole seconds.
  await waitUntil(5_500, async () => clock - 2_000, () => clock, sleep);
  assert.deepEqual(slept[0], 500);
  assert.ok(clock - 2_000 >= 5_500, `clock ${clock}`);
  assert.ok(slept.length > 1, "it kept waiting for the service's time");
});

test("waitUntil refuses a long wait, a service that gives no time and a service that never reaches the instant", async () => {
  let clock = 5_000;
  const sleep = async (ms: number) => {
    clock += ms;
  };
  await assert.rejects(waitUntil(5_000 + MAX_REAL_WAIT_MS + 1, async () => clock, () => clock, sleep), /wait/i);
  await assert.rejects(waitUntil(5_100, async () => Number.NaN, () => clock, sleep), /dated at or after/);
  await assert.rejects(waitUntil(5_100, async () => 1, () => clock, sleep), /dated at or after/);
});
