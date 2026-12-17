// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Account's consent route cannot decode a recovery session's review, so a recovery request's owner review is on the
// server's own route; a data-access request still goes through Account.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaFamilies } from "../src/vana-ps-families.ts";
import { ownerHeadersFor } from "../src/vana-w4-acc-b.ts";

const config: VanaFamilyConfig = {
  baseUrl: "http://ps.test",
  clientId: "music_recommendations",
  redirectUri: "https://app.example.com/callback",
  ownerBootstrapToken: "boot-secret",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  sourceId: "https://registry.pdpp.dev/connectors/spotify",
  stream: { name: "top_artists", fields: ["id", "name"] },
  account: { origin: "http://account.test", sessionCookie: "cookie" },
};
const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
  const request = new Request(input, init);
  const { pathname } = new URL(request.url);
  if (pathname === "/pdpp/v1/owner/token") {
    return Promise.resolve(Response.json({ access_token: "owner" }));
  }
  // The advertised endpoint serves no client GET, so the owner's session step is played.
  return Promise.resolve(
    request.method === "GET" ? new Response(null, { status: 404 }) : Response.json({ session_id: "as_1" }, { status: 201 })
  );
}) as typeof fetch;
const common = {
  client_id: config.clientId,
  redirect_uri: config.redirectUri,
  response_type: "code",
  state: "s",
  code_challenge: "c",
  code_challenge_method: "S256",
};
const enter = async (details: unknown) => {
  const request = vanaFamilies(config, http).authorization?.request;
  assert.ok(request);
  const entered = await request(
    new Request(
      `http://ps.test/pdpp/v1/authorize?${new URLSearchParams({ ...common, authorization_details: JSON.stringify(details) })}`
    )
  );
  assert.equal(entered.status, 302);
  return entered.headers.get("location");
};

test("a recovery request is reviewed on the server's route and a data-access request through Account", async () => {
  assert.equal(
    await enter([{ type: "https://pdpp.dev/grant-lifecycle", grant_ids: ["grt_1"] }]),
    "http://ps.test/pdpp/v1/authorize/as_1/review"
  );
  assert.equal(
    await enter([{ type: "https://pdpp.dev/data-access", source: { id: config.sourceId } }]),
    "http://account.test/api/pdpp-consent/as_1/review"
  );
});

test("Account's cookie pair goes only to Account's origin", () => {
  assert.deepEqual(ownerHeadersFor(new URL("http://ps.test/x"), config.account, "t"), { authorization: "Bearer t" });
  assert.deepEqual(ownerHeadersFor(new URL("http://account.test/x"), config.account, "t"), {
    cookie: "vana_account_session=cookie",
    "x-pdpp-owner-token": "t",
  });
});
