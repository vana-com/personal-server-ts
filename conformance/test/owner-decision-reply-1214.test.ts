// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { it } from "node:test";
import { ownerDecisionReplyOf } from "@pdpp/conformance-suite";
import { throughAccountCompletion } from "../src/vana-ps-account-completion.ts";
import { accountDecisionRoute, asRedirect, navigatedTo } from "../src/vana-ps-families.ts";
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
  assert.equal(
    decisionRouteLabel("POST", "http://localhost:3184/api/pdpp-consent/sess_123/deny"),
    "Account owner denial (POST /api/pdpp-consent/{session}/deny)"
  );
  assert.equal(
    decisionRouteLabel("POST", "http://localhost:3184/api/pdpp-recovery/lrs_123/approve"),
    "Account owner approval (POST /api/pdpp-recovery/{session}/approve)"
  );
  assert.equal(
    decisionRouteLabel("POST", "https://ps.example/pdpp/v1/authorize/sess_123/approve"),
    "Personal Server owner approval (POST /pdpp/v1/authorize/{session}/approve)"
  );
});

it("keeps Account's completion reply beside the redirect it names", async () => {
  const final = "https://client.example/callback?code=abc&state=s&handoff=h";
  const completion = {
    accountOrigin: "http://127.0.0.1:3000",
    sessionCookie: "cookie",
    resource: "https://ps.example",
    clientId: "client",
    requestUri: "urn:ietf:params:oauth:request_uri:x",
    sourceId: "source",
  };
  const http = (async () =>
    new Response(JSON.stringify({ redirect_to: final }), { status: 200, headers: { "content-type": "application/json" } })) as typeof fetch;
  const handed = await throughAccountCompletion(http, completion, "approve", new Response(null, { status: 302, headers: { location: callback } }));
  assert.equal(handed.headers.get("location"), final);
  const kept = ownerDecisionReplyOf(handed);
  assert.ok(kept);
  assert.equal(kept.source, "Account owner completion (POST /api/pdpp/par/complete)");
  assert.equal(kept.redirectMember, "redirect_to");
  assert.deepEqual(JSON.parse(kept.body), { redirect_to: final });
});

it("reports a browser the page sent to the app as a navigation when no reply of the product was read", () => {
  const denied = "https://client.example/callback?error=access_denied&state=s";
  const handed = navigatedTo(denied, undefined);
  assert.equal(handed.headers.get("location"), denied);
  const kept = ownerDecisionReplyOf(handed);
  assert.ok(kept);
  assert.equal(kept.navigation, true);
  assert.equal(kept.location, denied);
  // A reply that was read is kept as it is.
  const reply = { source: "Account owner completion (POST /api/pdpp/par/complete)", status: 200, body: "{}" };
  assert.equal(ownerDecisionReplyOf(navigatedTo(denied, reply)), reply);
});
