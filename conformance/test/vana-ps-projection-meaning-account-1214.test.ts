// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The projection-meaning fixture in Account entry: both client grants (whole and restricted) are asked for on Account's
// page and redeemed by the app; the kit sends no owner-session request of its own. The plain data-access type is asked
// for, as for every other case.

import assert from "node:assert/strict";
import { test } from "node:test";
import { registerOwnerPage, unregisterOwnerPage } from "../src/vana-account-routes.ts";
import type { OwnerPage } from "../src/vana-ps-page.ts";
import { vanaProjectionMeaningFixture } from "../src/vana-ps-selection-s4.ts";

const BASE = "http://ps.test";
const ACCOUNT = "http://acct.test";
const config = {
  baseUrl: BASE,
  clientId: "music_recommendations",
  ownerBootstrapToken: "boot-secret",
  redirectUri: "https://app.example.com/callback",
  sourceId: "https://registry.example/seed",
};

/** Stand-ins for the server, Account and its owner page; what they answer is set here, and it is not evidence about the product. */
function account() {
  const calls: string[] = [];
  const pushed: { fields: string[]; type: string; redirect: string }[] = [];
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const { pathname } = new URL(request.url);
    calls.push(`${request.method} ${pathname}`);
    const body = await request.text();
    if (pathname === "/pdpp/v1/owner/token") return Response.json({ access_token: "owner" });
    if (pathname.startsWith("/pdpp/connections/")) return Response.json({}, { status: 200 });
    if (pathname.endsWith("/records/ingest")) return Response.json({ rejected: [] });
    if (pathname === "/pdpp/v1/token") {
      const code = new URLSearchParams(body).get("code") ?? "";
      const sent = pushed[Number(code.split("-")[1]) - 1];
      return Response.json({
        access_token: `token-${code}`,
        authorization_details: [
          {
            type: "https://pdpp.dev/data-access",
            grant: { streams: [{ name: "seed_priced", fields: sent?.fields, instance_ids: [`handle-${code}`] }] },
          },
        ],
      });
    }
    return Response.json({}, { status: 404 });
  }) as typeof fetch;
  const page = {
    personalServerOrigin: BASE,
    open: async (parameters: { redirect_uri: string; authorization_details: { type: string; streams: { fields: string[] }[] }[] }) => {
      const detail = parameters.authorization_details[0];
      pushed.push({ fields: detail?.streams[0]?.fields ?? [], type: detail?.type ?? "", redirect: parameters.redirect_uri });
      const n = pushed.length;
      return {
        kind: "review",
        review: {
          session: `s${n}`,
          envelope: { review: { review_digest: "d", data: { streams: [{ instance_ids: ["inst"] }] } } },
          decide: async () => ({ kind: "redirect", location: `${parameters.redirect_uri}?code=c-${n}&state=x` }),
        },
      };
    },
  } as unknown as OwnerPage;
  return { calls, http, page, pushed };
}

test("account entry: both grants are approved on Account's page, for the plain data-access type", async () => {
  const saved = { ...process.env };
  process.env.PDPP_VANA_ENTRY = "account";
  process.env.PDPP_VANA_ACCOUNT_URL = ACCOUNT;
  process.env.PDPP_VANA_ACCOUNT_SESSION = "sid";
  const fake = account();
  registerOwnerPage(fake.page);
  try {
    const fixture = await vanaProjectionMeaningFixture(config, fake.http)();
    assert.ok(fixture);
    assert.deepEqual(fake.pushed.map(({ fields }) => fields), [["id", "amount", "unit"], ["id", "amount"]]);
    assert.deepEqual(fake.pushed.map(({ type }) => type), ["https://pdpp.dev/data-access", "https://pdpp.dev/data-access"]);
    assert.equal(fixture.whole.accessToken, "token-c-1");
    assert.equal(fixture.restricted.accessToken, "token-c-2");
    assert.equal(fixture.whole.instanceId, "handle-c-1");
    assert.equal(fake.calls.some((call) => call === "POST /pdpp/v1/authorize" || call.includes("/review")), false);
  } finally {
    unregisterOwnerPage(BASE);
    for (const key of ["PDPP_VANA_ENTRY", "PDPP_VANA_ACCOUNT_URL", "PDPP_VANA_ACCOUNT_SESSION"]) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  }
});
