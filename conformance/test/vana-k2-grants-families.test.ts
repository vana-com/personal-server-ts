// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { it } from "node:test";
import { VanaPsAdapter } from "../src/vana-ps-adapter.ts";
import { declarePushedEndpoint, issuanceJournal, realWaitUntil } from "../src/vana-ps-families.ts";

function adapter() {
  const target = new VanaPsAdapter({
    baseUrl: "https://ps.example",
    capabilities: {
      blobs: false,
      incrementalSync: false,
      ownerTokens: false,
      refreshTokens: true,
      selfExport: false,
      separatedDeployment: false,
      singleUseGrants: false,
      views: false,
    },
    clientId: "client",
    ownerBootstrapToken: "owner-bootstrap",
    redirectUri: "https://client.example/callback",
    roles: ["authorization-server"],
    sourceId: "https://source.example",
    streams: [],
    targetId: "test-vana",
    targetVersion: "1",
  });
  (target as unknown as { ownerToken: () => Promise<string | null> }).ownerToken = () => Promise.resolve("owner-token");
  return target;
}

const wanted = { accessMode: "continuous", purposeCode: "p", streams: [{ name: "s", fields: ["a"] }] } as never;

it("keeps the product's refusal of the authorization request", async (t) => {
  t.mock.method(globalThis, "fetch", () =>
    new Response(JSON.stringify({ error: "instances_not_supported" }), { status: 400 })
  );
  const result = await adapter().issueGrantOrRefusal(wanted);
  assert.ok(result && "refusal" in result);
  assert.equal(result.refusal.step, "authorize");
  assert.equal(result.refusal.status, 400);
  assert.equal(result.refusal.code, "instances_not_supported");
  assert.equal(result.refusal.request.url, "https://ps.example/pdpp/v1/authorize");
});

it("keeps the product's refusal of the approval", async (t) => {
  t.mock.method(globalThis, "fetch", (input: Parameters<typeof fetch>[0]) => {
    const url = String(input);
    if (url.endsWith("/pdpp/v1/authorize")) {
      return new Response(JSON.stringify({ session_id: "sess" }), { status: 201 });
    }
    if (url.includes("/review")) {
      return new Response(JSON.stringify({ review: { review_digest: "d" } }), { status: 200 });
    }
    return new Response(JSON.stringify({ error: "multiple_instances" }), { status: 409 });
  });
  const result = await adapter().issueGrantOrRefusal(wanted);
  assert.ok(result && "refusal" in result);
  assert.equal(result.refusal.step, "approve");
  assert.equal(result.refusal.status, 409);
  assert.equal(result.refusal.code, "multiple_instances");
});

it("refuses a wait longer than the access-token lifetime plus 60 s, and waits a short one for real", async () => {
  const wait = realWaitUntil({ PDPP_VANA_ACCESS_TOKEN_TTL_SECONDS: "120" });
  await assert.rejects(wait(Date.now() + 181_000));
  const before = Date.now();
  await wait(before + 30);
  assert.ok(Date.now() - before >= 25);
  await wait(before - 1000);
});

it("adds the declared pushed endpoint to metadata that has none, and marks it", async () => {
  const http = () => Promise.resolve(new Response(JSON.stringify({ issuer: "i" }), { status: 200 }));
  const response = await declarePushedEndpoint(http as never, new Request("https://ps.example/m"), "https://a.example/api/pdpp/par");
  assert.equal(response.headers.get("x-kit-declared-member"), "pushed_authorization_request_endpoint");
  assert.deepEqual(await response.json(), { issuer: "i", pushed_authorization_request_endpoint: "https://a.example/api/pdpp/par" });
});

it("lists a grant the listing gained before approval as issued while choices were open, then the final grant", () => {
  const final = { grant_id: "g2", streams: [{ name: "s", fields: ["a"] }] };
  const token = { status: 200, body: { authorization_details: [{ type: "t", grant: final }] } };
  const journal = issuanceJournal([{ grant_id: "g1" }], [{ grant_id: "g1" }, { grant_id: "temp" }], token as never);
  assert.deepEqual(journal?.map((event) => event.phase), ["choices-unresolved", "approved"]);
  assert.equal(journal?.[1]?.grant, final);
  assert.equal(issuanceJournal(undefined, [], token as never), undefined);
  assert.equal(issuanceJournal([], [], { status: 400, body: {} } as never), undefined);
});
