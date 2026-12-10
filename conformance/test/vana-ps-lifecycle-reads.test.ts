// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { vanaClientRoster, vanaLifecycleReads } from "../src/vana-ps-lifecycle-reads.ts";

/** A records route that answers by bearer token, with the Core version header the suite requires on a decision. */
async function withServer(run: (baseUrl: string) => Promise<void>) {
  const server = createServer((request, response) => {
    const token = (request.headers.authorization ?? "").replace("Bearer ", "");
    const headers = { "content-type": "application/json", "pdpp-version": "0.1" };
    if (token === "good") response.writeHead(200, headers).end(JSON.stringify({ data: [{ id: "r1" }, { id: "r2" }] }));
    else if (token === "ended") response.writeHead(401, headers).end(JSON.stringify({ error: { code: "invalid_token" } }));
    else response.writeHead(502, headers).end("<html>bad gateway</html>");
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  try {
    await run(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  } finally {
    await new Promise<void>((done) => server.close(() => done()));
  }
}

test("readObservation reports a decision only from a served page or a structured refusal", async () => {
  await withServer(async (baseUrl) => {
    const { readObservation } = vanaLifecycleReads({ baseUrl, introspect: async () => ({}), stream: "s" });
    assert.deepEqual(
      [await readObservation("good"), await readObservation("ended"), await readObservation("other")].map(
        ({ status, decodedDecision }) => ({ status, decodedDecision })
      ),
      [
        { status: 200, decodedDecision: true },
        { status: 401, decodedDecision: true },
        { status: 502, decodedDecision: false },
      ]
    );
  });
});

test("readAsRecipient names the grant and client only as the server's introspection reports them", async () => {
  await withServer(async (baseUrl) => {
    const introspect = async (token: string) =>
      token === "good" ? { active: true, grant_id: "g1", client_id: "c1" } : { active: false };
    const { readAsRecipient } = vanaLifecycleReads({ baseUrl, introspect, stream: "s" });
    const served = await readAsRecipient("good", "another-client");
    assert.equal(served.status, 200);
    assert.equal(served.grantId, "g1");
    assert.equal(served.clientId, "c1");
    assert.deepEqual(served.recordIds, ["r1", "r2"]);
    // The read names the request as sent, so the suite can cite it as an exchange.
    assert.deepEqual(served.request, {
      method: "GET",
      url: `${baseUrl}/v1/streams/s/records?limit=5`,
      headerNames: ["authorization"],
    });
    const refused = await readAsRecipient("ended", "c1");
    assert.equal(refused.status, 401);
    assert.equal(refused.grantId, undefined);
    assert.equal(refused.recordIds, undefined);
  });
});

test("the client roster gives each fixture label its own registered client, and no third", () => {
  const roster = vanaClientRoster("primary", "other");
  assert.equal(roster.clientFor(undefined), "primary");
  assert.equal(roster.clientFor("fixture-a"), "primary");
  assert.equal(roster.clientFor("fixture-b"), "other");
  assert.equal(roster.clientFor("fixture-a"), "primary");
  assert.equal(roster.clientFor("fixture-c"), undefined);
  assert.equal(vanaClientRoster("primary", undefined).clientFor("x"), "primary");
  const withExpiry = vanaClientRoster("primary", "other", "lifecycle_expiry");
  assert.equal(withExpiry.clientFor("lifecycle_expiry"), "lifecycle_expiry");
  assert.equal(withExpiry.clientFor("fixture-a"), "primary");
  assert.equal(withExpiry.clientFor("fixture-b"), "other");
  roster.bind("tok", "other");
  assert.equal(roster.clientOf("tok"), "other");
  assert.equal(roster.clientOf("unknown"), "primary");
});
