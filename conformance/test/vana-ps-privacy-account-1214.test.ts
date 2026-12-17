// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The authorization privacy captures in Account entry: the client pushes its request to Account, the owner's page opens the
// session, shows the review (or the server's refusal) and ends the request, and the app redeems the code. The kit sends
// no owner-session request of its own.

import assert from "node:assert/strict";
import { test } from "node:test";
import { registerOwnerPage, unregisterOwnerPage } from "../src/vana-account-routes.ts";
import type { OwnerPage } from "../src/vana-ps-page.ts";
import { vanaAuthorizationPrivacyFixture, vanaRedirectValidation, vanaResultDelivery } from "../src/vana-ps-privacy.ts";

const BASE = "http://ps.test";
const ACCOUNT = "http://acct.test";
const config = {
  baseUrl: BASE,
  clientId: "music_recommendations",
  ownerBootstrapToken: "boot-secret",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  redirectUri: "https://app.example.com/callback",
};

/** Stand-ins for Account and its owner page; what they answer is set here, and it is not evidence about the product. */
function account() {
  const calls: string[] = [];
  const pushed: { stream: string; redirect: string }[] = [];
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const { pathname } = new URL(request.url);
    calls.push(`${request.method} ${pathname}`);
    const body = await request.text();
    if (pathname === "/api/pdpp/par") {
      const sent = JSON.parse(body) as { redirect_uri: string; requests: { authorization_details: { streams: { name: string }[] }[] }[] };
      pushed.push({ stream: sent.requests[0]?.authorization_details[0]?.streams[0]?.name ?? "", redirect: sent.redirect_uri });
      return sent.redirect_uri.includes("unregistered")
        ? Response.json({ error: "invalid_request" }, { status: 400 })
        : Response.json({ request_uri: `urn:par:${pushed.length}`, expires_in: 600 }, { status: 201 });
    }
    if (pathname === "/pdpp/v1/token") {
      return new URLSearchParams(body).has("code_verifier")
        ? Response.json({ access_token: "a", authorization_details: [{ type: "https://pdpp.dev/data-access", grant: {} }] })
        : Response.json({ error: "invalid_grant" }, { status: 400 });
    }
    return Response.json({}, { status: 404 });
  }) as typeof fetch;
  const decisions: string[] = [];
  const page = {
    personalServerOrigin: BASE,
    openPushed: async (requestUri: string) => {
      const sent = pushed[Number(requestUri.split(":")[2]) - 1];
      const id = `s${requestUri.split(":")[2]}`;
      if (sent?.stream === "fixture_undeclared_stream") {
        return {
          kind: "unreachable",
          reason: "the page showed no review",
          returned: `${sent.redirect}?error=access_denied&state=synthetic-privacy-state`,
          refusal: {
            body: JSON.stringify({ error: "access_denied", error_description: "stream not declared" }),
            member: "authorization.review",
            method: "GET",
            status: 400,
            url: `${ACCOUNT}/api/pdpp-consent/${id}/review`,
          },
        };
      }
      return {
        kind: "review",
        review: {
          session: id,
          envelope: { review: { review_digest: "d", data: { streams: [{ instance_ids: ["inst"] }] } } },
          decide: async (decision: string) => {
            decisions.push(decision);
            const query = decision === "approve" ? `code=c-${id}` : "error=access_denied";
            return { kind: "redirect", location: `${sent?.redirect}?${query}&state=synthetic-privacy-state` };
          },
        },
      };
    },
  } as unknown as OwnerPage;
  return { calls, decisions, http, page };
}

async function inAccountEntry<T>(run: (fake: ReturnType<typeof account>) => Promise<T>): Promise<T> {
  const saved = { ...process.env };
  process.env.PDPP_VANA_ENTRY = "account";
  process.env.PDPP_VANA_ACCOUNT_URL = ACCOUNT;
  process.env.PDPP_VANA_ACCOUNT_SESSION = "sid";
  const fake = account();
  registerOwnerPage(fake.page);
  try {
    return await run(fake);
  } finally {
    unregisterOwnerPage(BASE);
    for (const key of ["PDPP_VANA_ENTRY", "PDPP_VANA_ACCOUNT_URL", "PDPP_VANA_ACCOUNT_SESSION"]) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  }
}

test("account entry: the paired refusals end on the page, and the client's answer is the callback the page sent the app to", async () => {
  await inAccountEntry(async ({ calls, decisions, http }) => {
    const fixture = await vanaAuthorizationPrivacyFixture(config, http)();
    assert.ok(fixture?.declined && fixture.ineligible && fixture.reviewBoundary);
    const callback = "https://app.example.com/callback?error=access_denied&state=synthetic-privacy-state";
    // The page's own browser carried the callback to the app: the recorded request is that one, not a kit stand-in.
    assert.deepEqual(fixture.declined.recorded, { method: "GET", url: callback });
    assert.deepEqual(fixture.ineligible.recorded, { method: "GET", url: callback });
    const events = fixture.reviewBoundary.ineligible;
    assert.deepEqual(events.map(({ kind }) => kind), [
      "client",
      "owner-authenticated",
      "owner-eligibility-explained",
      "owner-interaction-completed",
      "client",
    ]);
    const explained = events.find((event) => event.kind === "owner-eligibility-explained");
    assert.equal(explained?.kind === "owner-eligibility-explained" ? explained.text : "", "stream not declared");
    assert.equal(fixture.successful?.approved.instanceId, "inst");
    // The eligible request is declined on the page's own Deny, and the approved one on its Approve.
    assert.deepEqual(decisions.filter((decision) => decision === "decline").length > 0 && decisions.includes("approve"), true);
    // The prompt probes come first, so their page requests are the first of their target in the case's exchanges.
    assert.equal(calls[0], "POST /mcp/oauth/register");
    // The kit sends no owner-session request to the server and calls no consent or completion route of Account's.
    assert.equal(calls.some((call) => call === "POST /pdpp/v1/authorize" || /\/api\/pdpp-consent\/|\/par\/complete/u.test(call)), false);
  });
});

test("account entry: redirect validation and result delivery end the same way", async () => {
  await inAccountEntry(async ({ calls, http }) => {
    const traces = await vanaRedirectValidation(config, http)();
    const [trace] = traces ?? [];
    assert.equal(trace?.registered.responses.at(-1)?.location?.startsWith(config.redirectUri), true);
    // Account refuses the unregistered callback at the push: that refusal is the client's answer.
    assert.deepEqual(trace?.unregistered.responses, [{ status: 400, decodedDecision: true }]);
    const delivered = await vanaResultDelivery(config, http)();
    assert.equal(delivered?.withProof.status, 200);
    assert.equal(delivered?.withoutProof.status, 400);
    assert.equal(calls.some((call) => call === "POST /pdpp/v1/authorize" || call.includes("/api/pdpp-consent/")), false);
  });
});
