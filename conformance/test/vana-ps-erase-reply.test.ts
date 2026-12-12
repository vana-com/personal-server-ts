// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaClockFixtures } from "../src/vana-ps-lifecycle.ts";

// The owner's erasure reply is handed to the suite as the product served it, so a refusal by the evidence write can be
// told from an unknown grant or a refused token (D4-7).
async function eraseWith(answer: Response) {
  const fake = {
    baseUrl: "http://127.0.0.1:1",
    ownerBootstrapToken: "boot-1",
    clientId: "c",
    redirectUri: "https://example.invalid/cb",
    sourceId: "https://example.invalid/source",
    now: Date.now,
    close: async () => {},
    restart: async () => {},
  };
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request) =>
    String(url).endsWith("/pdpp/v1/owner/token")
      ? new Response(JSON.stringify({ access_token: "owner-token" }), { status: 200, headers: { "content-type": "application/json" } })
      : answer) as typeof fetch;
  const fixtures = vanaClockFixtures("/synthetic/boot.mts", {
    baseUrl: "http://127.0.0.1:1", clientId: "c", redirectUri: "https://example.invalid/cb", sourceId: "s",
    streams: [{ name: "s", fields: [], primaryKey: [] }],
  } as never, async () => fake as never);
  try {
    const fixture = await fixtures.openOwner();
    return await fixture.ownerErase("g1", "now");
  } finally {
    globalThis.fetch = realFetch;
    await fixtures.close();
  }
}

const json = (body: unknown, status: number, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

test("a not-complete erasure answer reaches the suite with its status, Retry-After and body", async () => {
  const erased = await eraseWith(json({ result: { complete: false } }, 503, { "retry-after": "5" }));
  assert.equal(erased.acknowledged, false);
  assert.deepEqual(erased.reply, { status: 503, retryAfter: "5", body: { result: { complete: false } } });
});

test("a refusal that is not the not-complete answer is told apart by its raw status and body", async () => {
  const erased = await eraseWith(json({ error: "not_found" }, 404));
  assert.equal(erased.acknowledged, false);
  assert.deepEqual(erased.reply, { status: 404, retryAfter: null, body: { error: "not_found" } });
});

test("a complete erasure is acknowledged and its raw 200 reply is carried", async () => {
  const erased = await eraseWith(json({ result: { complete: true }, erasure: {} }, 200));
  assert.equal(erased.acknowledged, true);
  assert.deepEqual(erased.reply, { status: 200, retryAfter: null, body: { result: { complete: true }, erasure: {} } });
});
