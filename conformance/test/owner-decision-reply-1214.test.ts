// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { it } from "node:test";
import { ownerDecisionReplyOf } from "@pdpp/conformance-suite";
import { accountDecisionRoute, asRedirect } from "../src/vana-ps-families.ts";
import { decisionRouteLabel } from "../src/vana-ps-page.ts";

const callback = "https://client.example/callback?code=abc&state=s";
const approved = () =>
  new Response(JSON.stringify({ redirect_uri: callback, grant_id: "grant-1" }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });

it("keeps the product's JSON reply beside the redirect handed on, when Account fronts the server", async () => {
  const handed = await asRedirect(approved(), accountDecisionRoute("approve"));
  assert.equal(handed.status, 302);
  assert.equal(handed.headers.get("location"), callback);
  const kept = ownerDecisionReplyOf(handed);
  assert.ok(kept);
  assert.equal(kept.status, 200);
  assert.equal(kept.source, "Account owner approval (POST /api/pdpp-consent/{session}/approve)");
  assert.deepEqual(JSON.parse(kept.body), { redirect_uri: callback, grant_id: "grant-1" });
  assert.equal(kept.contentType, "application/json");
});

it("keeps nothing for a deployment without Account, so its report reads as before", async () => {
  const handed = await asRedirect(approved());
  assert.equal(handed.status, 302);
  assert.equal(handed.headers.get("location"), callback);
  assert.equal(ownerDecisionReplyOf(handed), undefined);
});

it("hands a refusal or a reply with no redirect on unchanged", async () => {
  const refused = new Response(JSON.stringify({ error: "invalid_request" }), { status: 400 });
  assert.equal(await asRedirect(refused, accountDecisionRoute("approve")), refused);
  const bare = new Response(JSON.stringify({ grant_id: "grant-1" }), { status: 200 });
  assert.equal(await asRedirect(bare, accountDecisionRoute("approve")), bare);
});

it("names the route that answered a decision, never the session", () => {
  const account = "https://account.example";
  assert.equal(
    decisionRouteLabel("POST", `${account}/api/pdpp-consent/sess_123/deny`, account),
    "Account owner denial (POST /api/pdpp-consent/{session}/deny)"
  );
  assert.equal(
    decisionRouteLabel("POST", "https://ps.example/pdpp/v1/authorize/sess_123/approve", account),
    "Personal Server owner approval (POST /pdpp/v1/authorize/{session}/approve)"
  );
});
