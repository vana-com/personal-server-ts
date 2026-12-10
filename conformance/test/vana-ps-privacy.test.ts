// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  vanaAuthorizationPrivacyFixture,
  vanaRedirectValidation,
  vanaResultDelivery,
} from "../src/vana-ps-privacy.ts";

const config = {
  baseUrl: "http://ps.test",
  clientId: "music_recommendations",
  ownerBootstrapToken: "boot-secret",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  redirectUri: "https://app.example.com/callback",
};

/** A stand-in for the routes' wire shapes, to check what the kit sends and keeps; it is not evidence about the server. */
function fakeServer() {
  const calls: string[] = [];
  const sessions = new Map<string, { redirect: string; stream: string }>();
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const body = await request.text();
    calls.push(`${request.method} ${url.pathname}`);
    const json = (value: unknown, status = 200) => Response.json(value, { status, headers: { "request-id": `r${calls.length}` } });
    if (url.pathname === "/pdpp/v1/owner/token") {
      return json({ access_token: "owner" });
    }
    if (url.pathname === "/pdpp/v1/authorize") {
      const sent = JSON.parse(body);
      if (sent.redirect_uri !== config.redirectUri) {
        return json({ error: "invalid_request", error_description: "redirect_uri does not exactly match" }, 400);
      }
      const id = `s${sessions.size + 1}`;
      sessions.set(id, { redirect: sent.redirect_uri, stream: sent.authorization_details[0].streams[0].name });
      return json({ session_id: id, expires_at: `2026-01-01T00:00:0${sessions.size}Z` }, 201);
    }
    const [, , , , id, step] = url.pathname.split("/");
    const session = sessions.get(id ?? "");
    if (step === "review") {
      return session?.stream === "fixture_undeclared_stream"
        ? json({ error: "access_denied", error_description: "stream not declared" }, 403)
        : json({ review: { review_digest: "d", data: { streams: [{ name: session?.stream, instance_ids: ["inst"] }] } } });
    }
    if (step === "deny") {
      return json({ redirect_uri: `${session?.redirect}?error=access_denied&state=synthetic-privacy-state` });
    }
    if (step === "approve") {
      return json({ redirect_uri: `${session?.redirect}?code=c-${id}&state=synthetic-privacy-state` });
    }
    if (url.pathname === "/pdpp/v1/token") {
      const form = new URLSearchParams(body);
      return form.has("code_verifier")
        ? json({ access_token: "a", authorization_details: [{ type: "https://pdpp.dev/data-access", grant: {} }] })
        : json({ error: "invalid_grant" }, 400);
    }
    return json({}, 404);
  }) as typeof fetch;
  return { calls, http };
}

test("the paired refusals carry the callback the server sent, and the owner steps in order", async () => {
  const { http } = fakeServer();
  const fixture = await vanaAuthorizationPrivacyFixture(config, http)();
  assert.ok(fixture?.declined && fixture.ineligible && fixture.reviewBoundary);
  assert.deepEqual(fixture.declined, fixture.ineligible);
  assert.equal(fixture.declined.callback?.error, "access_denied");
  assert.equal(fixture.declined.requestState, fixture.declined.callback?.state);
  const kinds = (events: readonly { kind: string }[]) => events.map(({ kind }) => kind);
  assert.deepEqual(kinds(fixture.reviewBoundary.declined), [
    "client",
    "owner-authenticated",
    "owner-interaction-completed",
    "client",
  ]);
  assert.deepEqual(kinds(fixture.reviewBoundary.ineligible), [
    "client",
    "owner-authenticated",
    "owner-eligibility-explained",
    "owner-interaction-completed",
    "client",
  ]);
  assert.equal(fixture.successful?.approved.instanceId, "inst");
  // The opening request carries no kit label; two identical requests are recorded for the suite to compare.
  const [opening] = fixture.reviewBoundary.declined;
  assert.equal(opening?.kind === "client" ? opening.transcript.responseCorrelation : "not a client event", undefined);
  assert.equal(fixture.reviewBoundary.control?.length, 2);
});

test("a request the server refuses at the first step is its answer, and a capture that cannot be taken is left out", async () => {
  const http = (async () => Response.json({}, { status: 404 })) as typeof fetch;
  await assert.rejects(vanaAuthorizationPrivacyFixture(config, http)());
});

test("redirect validation sends the same request with a registered and an unregistered callback", async () => {
  const { http } = fakeServer();
  const traces = await vanaRedirectValidation(config, http)();
  assert.equal(traces?.length, 1);
  const [trace] = traces ?? [];
  assert.equal(trace?.registered.responses.at(-1)?.location?.startsWith(config.redirectUri), true);
  assert.deepEqual(trace?.unregistered.responses, [{ status: 400, decodedDecision: true }]);
});

test("result delivery redeems one code with its proof and a fresh one without", async () => {
  const { calls, http } = fakeServer();
  const trace = await vanaResultDelivery(config, http)();
  assert.equal(trace?.withProof.status, 200);
  assert.equal(trace?.withoutProof.status, 400);
  assert.deepEqual(trace?.proofsPresent, ["code_verifier"]);
  assert.equal(Object.hasOwn(trace?.callback ?? {}, "access_token"), false);
  assert.equal(calls.filter((call) => call === "POST /pdpp/v1/token").length, 2);
});
