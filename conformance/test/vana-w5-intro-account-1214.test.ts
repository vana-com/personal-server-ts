// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The separated-introspection fixture and the other-source handle in Account entry: the grant is the one Account's page
// issues to the app, and the kit sends no owner-session request of its own to the server.

import assert from "node:assert/strict";
import { test } from "node:test";
import { registerOwnerPage, unregisterOwnerPage } from "../src/vana-account-routes.ts";
import { vanaOtherSourceInstance } from "../src/vana-elig3.ts";
import type { OwnerPage } from "../src/vana-ps-page.ts";
import type { VanaSeedKit } from "../src/vana-ps-seed-fixtures.ts";
import { vanaW5IntroFixture } from "../src/vana-w5-intro.ts";

const BASE = "http://ps.test";

/** A stand-in for Account's owner page: what it shows and sends is set here; it is not evidence about Account. */
function fakePage(seen: unknown[], review: unknown): OwnerPage {
  return {
    personalServerOrigin: BASE,
    open: async (parameters: unknown, choice: unknown) => {
      seen.push({ parameters, choice });
      return {
        kind: "review",
        review: {
          envelope: review,
          session: "sess",
          decide: async () => ({ kind: "redirect", location: "https://client.test/callback?code=pagecode&state=s" }),
        },
      };
    },
  } as unknown as OwnerPage;
}

test("an Account-entry request for another source's instance is read from the review Account's page was given", async (context) => {
  process.env.PDPP_VANA_ENTRY = "account";
  context.after(() => {
    delete process.env.PDPP_VANA_ENTRY;
    unregisterOwnerPage(BASE);
  });
  const calls: string[] = [];
  const seen: unknown[] = [];
  registerOwnerPage(fakePage(seen, { review: { data: { streams: [{ instance_ids: ["spotify:one"] }] } } }));
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const { pathname } = new URL(new Request(input, init).url);
    calls.push(`${init?.method ?? "GET"} ${pathname}`);
    return Response.json({ connections: [{ connection_id: "conn_1" }] });
  }) as typeof fetch;
  const handle = await vanaOtherSourceInstance({
    baseUrl: BASE,
    clientId: "client",
    redirectUri: "https://client.test/callback",
    purposeCode: "https://pdpp.dev/purpose/personalization",
    ownerBearer: async () => "owner",
    http,
  });
  assert.equal(handle, "spotify:one");
  assert.equal(seen.length, 1);
  // The source holds an instance, so the owner's pick on the page's choice step is that connection.
  assert.deepEqual((seen[0] as { choice: unknown }).choice, { streams: { seed_records: { instanceIds: ["conn_1"] } } });
  assert.deepEqual(calls, ["GET /pdpp/connections"]);
});

test("the introspection fixture's client grant is the code Account's page sent the app, redeemed by the app", async (context) => {
  process.env.PDPP_VANA_ENTRY = "account";
  context.after(() => {
    delete process.env.PDPP_VANA_ENTRY;
    unregisterOwnerPage(BASE);
  });
  const calls: string[] = [];
  const seen: unknown[] = [];
  registerOwnerPage(fakePage(seen, { review: { review_digest: "d", data: { source_declaration_version: "rev-1" } } }));
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const { pathname } = new URL(request.url);
    calls.push(`${request.method} ${pathname}`);
    const body = await request.text();
    if (pathname === "/pdpp/v1/owner/token") return Response.json({ access_token: "owner" });
    if (pathname === "/pdpp/v1/introspect") return Response.json({ active: true, subject_id: "sub" });
    if (pathname === "/pdpp/v1/token") {
      assert.equal(new URLSearchParams(body).get("code"), "pagecode");
      return Response.json({
        access_token: "client-token",
        expires_in: 3600,
        authorization_details: [
          { type: "https://pdpp.dev/data-access", grant: { streams: [{ name: "seed_records", instance_ids: ["h1"] }] } },
        ],
      });
    }
    return Response.json({ data: [], next_cursor: null });
  }) as typeof fetch;
  const seed = {
    sourceOwner: async () => "owner",
    openInstance: async () => ({ id: "conn_1" }),
    ingest: async () => false,
  } as unknown as VanaSeedKit;
  const fixture = await vanaW5IntroFixture(
    {
      baseUrl: BASE,
      clientId: "client",
      ownerBootstrapToken: "boot",
      purposeCode: "https://pdpp.dev/purpose/personalization",
      redirectUri: "https://client.test/callback",
      sourceId: "source",
    },
    seed,
    http
  )();
  assert.equal(fixture?.client?.approved.revision, "rev-1");
  assert.equal(fixture?.client?.approved.streams[0]?.instances[0]?.handle, "h1");
  assert.equal(calls.includes("POST /pdpp/v1/authorize"), false);
  assert.equal(seen.length > 0, true);
});
