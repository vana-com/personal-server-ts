// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaLtrs1ExpireSyncCursor } from "../src/vana-ltrs1.ts";

const BASE = "http://127.0.0.1:9999";
const SOURCE = "https://registry.pdpp.dev/connectors/spotify";
const CONN = "spotify:0xabc";

interface Call {
  url: string;
  method: string;
}

/** Run the hook against a canned routing table, recording every request it sends. */
async function run(
  owner: string | null,
  routes: (call: Call) => { status: number; body?: unknown }
): Promise<{ retired: boolean; calls: Call[] }> {
  const calls: Call[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push({ url, method });
    const route = routes({ url, method });
    return new Response(route.body === undefined ? "" : JSON.stringify(route.body), {
      status: route.status,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
  try {
    const { expireSyncCursor: hook } = vanaLtrs1ExpireSyncCursor({ baseUrl: BASE, sourceId: SOURCE, ownerToken: async () => owner });
    const retired = await hook("top_artists", "cs_token");
    return { retired, calls };
  } finally {
    globalThis.fetch = original;
  }
}

test("the hook retires the token through the owner connection route and reports the answer", async () => {
  const { retired, calls } = await run("owner-token", (call) => {
    if (call.method === "GET" && call.url.startsWith(`${BASE}/pdpp/connections`)) {
      assert.ok(call.url.includes("source_id="), "the list is scoped to the deployment's source");
      return { status: 200, body: { connections: [{ connection_id: CONN }] } };
    }
    if (call.method === "DELETE" && call.url === `${BASE}/pdpp/connections/${encodeURIComponent(CONN)}`) {
      return { status: 200 };
    }
    return { status: 404 };
  });
  assert.equal(retired, true);
  assert.deepEqual(calls.map((c) => c.method), ["GET", "DELETE"]);
});

test("the hook reports false when the deployment has no owner token to ask with", async () => {
  const { retired, calls } = await run(null, () => ({ status: 200, body: { connections: [{ connection_id: CONN }] } }));
  assert.equal(retired, false);
  assert.deepEqual(calls, []);
});

test("the hook reports false when the owner route lists no connection to retire", async () => {
  const { retired } = await run("owner-token", () => ({ status: 200, body: { connections: [] } }));
  assert.equal(retired, false);
});

test("the hook reports false when the owner route refuses the list", async () => {
  const { retired, calls } = await run("owner-token", () => ({ status: 404 }));
  assert.equal(retired, false);
  assert.deepEqual(calls.map((c) => c.method), ["GET"]);
});

test("the hook reports false when every connection DELETE is refused", async () => {
  const { retired, calls } = await run("owner-token", (call) =>
    call.method === "GET" ? { status: 200, body: { connections: [{ connection_id: CONN }] } } : { status: 502 }
  );
  assert.equal(retired, false);
  assert.deepEqual(calls.map((c) => c.method), ["GET", "DELETE"]);
});