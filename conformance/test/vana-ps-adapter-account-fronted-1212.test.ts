// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Under Account entry the owner's review goes to Account only for a server Account fronts. A server with no Account in
// front (the lifecycle fixture's separate server) keeps its own consent routes; sending its review to Account made
// Account answer for the measured server, which refused this server's owner token (401), so no grant was ever issued.

import assert from "node:assert/strict";
import { afterEach, it } from "node:test";
import { VanaPsAdapter, type VanaPsConfig } from "../src/vana-ps-adapter.ts";

const ACCOUNT = "https://account.example";
const PS = "https://ps.example";

function adapter(account?: VanaPsConfig["account"]) {
  return new VanaPsAdapter({
    baseUrl: PS,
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
    ...(account ? { account } : {}),
  });
}

const saved = { fetch: globalThis.fetch, entry: process.env.PDPP_VANA_ENTRY, url: process.env.PDPP_VANA_ACCOUNT_URL, session: process.env.PDPP_VANA_ACCOUNT_SESSION };
afterEach(() => {
  globalThis.fetch = saved.fetch;
  for (const [name, value] of [["PDPP_VANA_ENTRY", saved.entry], ["PDPP_VANA_ACCOUNT_URL", saved.url], ["PDPP_VANA_ACCOUNT_SESSION", saved.session]] as const) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

/** Account entry on, and a product that answers each step; returns the review request the adapter sent. */
async function reviewRequest(account?: VanaPsConfig["account"]) {
  process.env.PDPP_VANA_ENTRY = "account";
  process.env.PDPP_VANA_ACCOUNT_URL = ACCOUNT;
  process.env.PDPP_VANA_ACCOUNT_SESSION = "session";
  const reviews: { url: string; headers: Headers }[] = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.endsWith("/pdpp/v1/owner/token")) return Response.json({ access_token: "owner" });
    if (url.endsWith("/pdpp/v1/authorize")) return Response.json({ session_id: "s1" }, { status: 201 });
    if (url.includes("/review")) {
      reviews.push({ url, headers: new Headers(init?.headers) });
      return Response.json({ review: { review_digest: "d" } });
    }
    return Response.json({}, { status: 404 });
  }) as typeof fetch;
  await adapter(account).stageApproval({ streams: [{ name: "posts", fields: ["id"] }] } as never);
  assert.equal(reviews.length, 1);
  return reviews[0]!;
}

it("a server with no Account in front is reviewed on its own consent route under Account entry", async () => {
  const review = await reviewRequest();
  assert.ok(review.url.startsWith(`${PS}/pdpp/v1/authorize/s1/review`), review.url);
  assert.equal(review.headers.get("authorization"), "Bearer owner");
});

it("a server Account fronts is reviewed on Account, naming the server when it is not Account's configured one", async () => {
  const measured = await reviewRequest({ origin: ACCOUNT, sessionCookie: "session" });
  assert.ok(measured.url.startsWith(`${ACCOUNT}/api/pdpp-consent/s1/review`), measured.url);
  assert.equal(measured.headers.get("x-personal-server-origin"), null);
  const disposable = await reviewRequest({ origin: ACCOUNT, sessionCookie: "session", personalServerOrigin: PS });
  assert.ok(disposable.url.startsWith(`${ACCOUNT}/api/pdpp-consent/s1/review`), disposable.url);
  assert.equal(disposable.headers.get("x-personal-server-origin"), PS);
});
