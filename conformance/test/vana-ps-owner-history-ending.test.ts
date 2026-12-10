// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner-ending members send what the case gives and pass the server's answer through; the members the server
// has no route for stop with the member named.

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { vanaOwnerHistory } from "../src/vana-ps-owner-history-ending.ts";
import { stoppedWith } from "./stops.ts";

async function server(status: number) {
  const seen: { method: string | undefined; url: string | undefined; auth: string | undefined; body: string }[] = [];
  const http = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk;
    });
    request.on("end", () => {
      seen.push({ method: request.method, url: request.url, auth: request.headers.authorization, body });
      response.writeHead(status, { "content-type": "application/json", "pdpp-version": "0.1" });
      response.end(JSON.stringify(status === 200 ? { data: [{ id: "r1" }] } : { error: "disposition_required" }));
    });
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
  return { baseUrl, seen, close: () => new Promise<void>((resolve) => http.close(() => resolve())) };
}

test("the ending surface sends the choices unchanged and returns the server's refusal", async () => {
  const fake = await server(400);
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => "owner-1" });
    const [surface] = history.endingSurfaces;
    assert.equal(surface?.kind, "programmatic");
    assert.equal(surface?.endpoint, `${fake.baseUrl}/pdpp/v1/owner/grants/end`);
    const choices = { a: "keep", b: "invalid-disposition" } as never;
    const reply = await surface!.submit({ clientId: "c1" }, choices);
    assert.equal(reply.status, 400);
    await surface!.submit({ grantId: "g1" }, {});
    const [first, second] = fake.seen;
    assert.equal(first?.method, "POST");
    assert.equal(first?.url, "/pdpp/v1/owner/grants/end");
    assert.equal(first?.auth, "Bearer owner-1");
    assert.deepEqual(JSON.parse(first!.body), { action: "disconnect_client", client_id: "c1", dispositions: choices });
    assert.deepEqual(JSON.parse(second!.body), { action: "revoke", grant_ids: ["g1"], dispositions: {} });
  } finally {
    await fake.close();
  }
});

test("the ordinary read carries the issued credential and is bound to the records route", async () => {
  const fake = await server(200);
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "a b", ownerToken: async () => null });
    assert.equal(history.captures?.endpoints.read, `${fake.baseUrl}/v1/streams/a%20b/records`);
    const reply = await history.read({ accessToken: "tok" } as never);
    assert.equal(reply.status, 200);
    assert.equal(fake.seen[0]?.auth, "Bearer tok");
    assert.equal(fake.seen[0]?.url, "/v1/streams/a%20b/records?limit=1");
  } finally {
    await fake.close();
  }
});

test("without an owner token the ending stops as a missing fixture and sends nothing", async () => {
  const fake = await server(200);
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => null });
    await assert.rejects(history.endingSurfaces[0]!.submit({ clientId: "c" }, {}), stoppedWith("fixture:disposable-lifecycle-owner"));
    assert.equal(fake.seen.length, 0);
  } finally {
    await fake.close();
  }
});

test("the members the server has no route for stop with the member named", async () => {
  const history = vanaOwnerHistory({ baseUrl: "http://127.0.0.1:1", stream: "s", ownerToken: async () => "o" });
  await assert.rejects(history.instruction("g"), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.instruction"));
  await assert.rejects(history.securityEnd("g", "x"), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.securityEnd"));
  await assert.rejects(history.view("decommission"), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.view.decommission"));
  assert.equal(history.endingSurfaces[0]?.review, undefined);
  assert.equal(history.captures?.endingInventory, undefined);
});

test("the history currency read is the owner's own GET of the history route, bound to that URL", async () => {
  const fake = await server(200);
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => "owner-1" });
    assert.equal(history.captures?.endpoints.historyCurrency, `${fake.baseUrl}/pdpp/v1/owner/lifecycle/history`);
    const reply = await history.historyCurrency!();
    assert.equal(reply.status, 200);
    assert.equal(fake.seen[0]?.method, "GET");
    assert.equal(fake.seen[0]?.url, "/pdpp/v1/owner/lifecycle/history");
    assert.equal(fake.seen[0]?.auth, "Bearer owner-1");
  } finally {
    await fake.close();
  }
});
