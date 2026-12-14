// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Under Account entry with the owner's page, a grant the adapter issues starts as an app's does: the request is pushed to
// Account and Account's page opens the server session. The adapter does not open it with the owner's token, and a plain
// approval is the owner's click on Account's page.

import assert from "node:assert/strict";
import { afterEach, it } from "node:test";
import { VanaPsAdapter } from "../src/vana-ps-adapter.ts";
import type { OwnerPage, PageReview } from "../src/vana-ps-page.ts";

const ACCOUNT = "https://account.example";
const PS = "https://ps.example";

const saved = { fetch: globalThis.fetch, entry: process.env.PDPP_VANA_ENTRY, url: process.env.PDPP_VANA_ACCOUNT_URL, session: process.env.PDPP_VANA_ACCOUNT_SESSION };
afterEach(() => {
  globalThis.fetch = saved.fetch;
  for (const [name, value] of [["PDPP_VANA_ENTRY", saved.entry], ["PDPP_VANA_ACCOUNT_URL", saved.url], ["PDPP_VANA_ACCOUNT_SESSION", saved.session]] as const) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

function adapter() {
  return new VanaPsAdapter({
    baseUrl: PS,
    capabilities: { blobs: false, incrementalSync: false, ownerTokens: false, refreshTokens: true, selfExport: false, separatedDeployment: false, singleUseGrants: false, views: false },
    clientId: "client",
    ownerBootstrapToken: "owner-bootstrap",
    redirectUri: "https://client.example/callback",
    roles: ["authorization-server"],
    sourceId: "https://source.example",
    streams: [],
    targetId: "test-vana",
    targetVersion: "1",
    account: { origin: ACCOUNT, sessionCookie: "session" },
  });
}

function pageThatOpens(decisions: string[], pushed: Record<string, unknown>[]): OwnerPage {
  const review = {
    session: "as_from_page",
    completedGrantId: "grt_page",
    decide: (decision: string) => {
      decisions.push(decision);
      return Promise.resolve({ kind: "redirect", location: "https://client.example/callback?code=c1&state=s" });
    },
  } as unknown as PageReview;
  return { open: (parameters: Record<string, unknown>) => {
    pushed.push(parameters);
    return Promise.resolve({ kind: "review", review });
  } } as unknown as OwnerPage;
}

it("opens the server session through Account's page and approves on it", async () => {
  process.env.PDPP_VANA_ENTRY = "account";
  process.env.PDPP_VANA_ACCOUNT_URL = ACCOUNT;
  process.env.PDPP_VANA_ACCOUNT_SESSION = "session";
  const calls: string[] = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    calls.push(`${init?.method ?? "GET"} ${url}`);
    if (url.endsWith("/pdpp/v1/owner/token")) return Response.json({ access_token: "owner" });
    if (url.includes("/review")) return Response.json({ review: { review_digest: "d" } });
    if (url.endsWith("/pdpp/v1/token")) return Response.json({ access_token: "at", token_type: "Bearer" });
    return Response.json({}, { status: 404 });
  }) as typeof fetch;
  const decisions: string[] = [];
  const pushed: Record<string, unknown>[] = [];
  const target = adapter();
  target.attachOwnerPage(pageThatOpens(decisions, pushed));
  const staged = await target.stageApproval({ streams: [{ name: "posts", fields: ["id"] }] } as never);
  assert.ok(staged, "the approval is staged");
  assert.equal(pushed.length, 1, "the request went to Account's page once");
  assert.equal(calls.some((call) => call === `POST ${PS}/pdpp/v1/authorize`), false, "the kit did not open the session");
  assert.ok(calls.some((call) => call.startsWith(`GET ${ACCOUNT}/api/pdpp-consent/as_from_page/review`)), "the review is read for the page's session");
  const grant = await staged.approve();
  assert.deepEqual(decisions, ["approve"], "the owner approved on Account's page");
  assert.equal(grant?.grantId, "grt_page");
  assert.equal(calls.some((call) => call.includes("/approve")), false, "no approval went to the consent route");
});
