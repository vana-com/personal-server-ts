// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// An owner token is scoped to one source, and the server answers a token of another source "inactive". With Account
// entry, Account's page opens the server session, so the source a client pushed for is known only from its push. The
// token of a grant for that source is asked about with an owner token of that source, and the server's answer stands.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaFamilies } from "../src/vana-ps-families.ts";

const PUSHED_SOURCE = "https://pdpp-conformance.invalid/source/selection";
const REQUEST_URI = "urn:ietf:params:oauth:request_uri:entry-1";

const config: VanaFamilyConfig = {
  baseUrl: "http://ps.test",
  clientId: "music_recommendations",
  redirectUri: "https://app.example.com/callback",
  ownerBootstrapToken: "boot-secret",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  sourceId: "https://registry.pdpp.dev/connectors/spotify",
  stream: { name: "top_artists", fields: ["id", "name"] },
  account: { origin: "http://account.test", sessionCookie: "account-session" },
};

/** A server whose owner token names its source, and whose introspection finds grant-token only with its source's token. */
function deployment() {
  const introspectedWith: string[] = [];
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const body = await request.text();
    const route = `${request.method} ${request.url}`;
    if (route === "POST http://ps.test/pdpp/v1/owner/token") {
      return Response.json({ access_token: `owner:${(JSON.parse(body) as { source_id: string }).source_id}` });
    }
    if (route === "POST http://account.test/api/pdpp/par") {
      return Response.json({ request_uri: REQUEST_URI, expires_in: 60 }, { status: 201 });
    }
    if (request.method === "GET" && request.url.startsWith("http://account.test/pdpp/authorize?")) {
      return new Response(null, { status: 307, headers: { location: "/login?next=%2Fpdpp%2Fauthorize" } });
    }
    if (route === "POST http://ps.test/pdpp/v1/introspect") {
      const bearer = request.headers.get("authorization") ?? "";
      introspectedWith.push(bearer.slice("Bearer owner:".length));
      const found = bearer === `Bearer owner:${PUSHED_SOURCE}` && new URLSearchParams(body).get("token") === "grant-token";
      return Response.json(found ? { active: true, grant_id: "grt_1", source_id: PUSHED_SOURCE } : { active: false });
    }
    return Response.json({ error: "not_found" }, { status: 404 });
  }) as typeof fetch;
  return { http, introspectedWith };
}

test("a grant from an Account-entry request is introspected with an owner token of the source the client pushed for", async () => {
  const { http, introspectedWith } = deployment();
  const authorization = vanaFamilies(config, http).authorization;
  assert.ok(authorization?.request && authorization.introspect);
  const pushed = await authorization.request(
    new Request("http://account.test/api/pdpp/par", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: config.clientId,
        response_type: "code",
        redirect_uri: config.redirectUri,
        state: "s1",
        authorization_details: JSON.stringify([{ type: "https://pdpp.dev/data-access", source: { id: PUSHED_SOURCE } }]),
      }).toString(),
    })
  );
  assert.equal(pushed.status, 201);
  const entry = await authorization.request(
    new Request(`http://account.test/pdpp/authorize?${new URLSearchParams({ client_id: config.clientId, request_uri: REQUEST_URI })}`)
  );
  assert.equal(entry.status, 307);

  const answer = await authorization.introspect("grant-token");

  assert.deepEqual(answer, { active: true, grant_id: "grt_1", source_id: PUSHED_SOURCE });
  // The deployment's source is asked first and finds the token inactive; the pushed source's token then finds it.
  assert.deepEqual(introspectedWith, [config.sourceId, PUSHED_SOURCE]);
});

test("when no source's owner token finds the token active, the server's inactive answer stands", async () => {
  const { http, introspectedWith } = deployment();
  const answer = await vanaFamilies(config, http).authorization?.introspect?.("unknown-token");
  assert.deepEqual(answer, { active: false });
  assert.ok(introspectedWith.length >= 1);
});
