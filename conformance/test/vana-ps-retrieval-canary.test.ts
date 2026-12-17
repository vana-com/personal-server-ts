// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { connect } from "node:net";
import { test } from "node:test";
import { createRetrievalCanary, withRetrievalCanary } from "../src/vana-ps-retrieval-canary.ts";

/** A server that answers the source probe the way the product does: 404 until the source is accepted. */
function serverAnswering(statuses: { current: number }) {
  const requests: string[] = [];
  const http: typeof fetch = async (input) => {
    requests.push(String(input));
    return new Response("{}", { status: statuses.current });
  };
  return { http, requests };
}

test("the canary hears its own control and nothing else until a request reaches the named authority", async () => {
  const status = { current: 404 };
  const { http, requests } = serverAnswering(status);
  const canary = createRetrievalCanary({ baseUrl: "https://ps.example", http });
  try {
    const named = await canary.source();
    const before = await canary.activity();
    assert.equal(before.listener?.controlHits, 1);
    assert.deepEqual(before.retrievals, []);
    assert.deepEqual(before.accepted, []);
    assert.match(requests[0] ?? "", /^https:\/\/ps\.example\/pdpp\/connections\?source_id=/);
    assert.ok(requests[0]?.endsWith(encodeURIComponent(named)));

    const quiet = await canary.activity();
    assert.deepEqual(quiet.retrievals, [], "the control connection of an earlier snapshot is not a retrieval");
    assert.equal(quiet.listener?.controlHits, 1);

    // A connection that is not the run's own control is a retrieval, reported at the host the named source has.
    const url = new URL(named);
    const probe = connect({ host: url.hostname, port: Number(url.port) });
    probe.on("error", () => {});
    await new Promise((resolve) => probe.once("connect", resolve));
    probe.destroy();
    const after = await canary.activity();
    assert.equal(after.retrievals.length, 1);
    assert.equal(new URL(after.retrievals[0] ?? "").host, url.host);

    // A server that holds the source reports it accepted.
    status.current = 200;
    assert.deepEqual((await canary.activity()).accepted, [named]);
  } finally {
    await canary.close();
  }
});

test("the canary adds its members only to a fixture without a retrieval audit of its own", async () => {
  const canary = createRetrievalCanary({ baseUrl: "https://ps.example" });
  const own = async () => ({ accepted: [], retrievals: [] });
  const plain = { sourceId: "s" } as never;
  const wrapped = await withRetrievalCanary(async () => plain, canary)();
  assert.equal(wrapped?.declarationActivity, canary.activity);
  assert.equal(wrapped?.unacceptedSource, canary.source);
  const kept = await withRetrievalCanary(async () => ({ declarationActivity: own }) as never, canary)();
  assert.equal(kept?.declarationActivity, own);
  assert.equal(await withRetrievalCanary(async () => null, canary)(), null);
  await canary.close();
});
