// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// An owner token is scoped to one source, and the server answers a token of another source "inactive". With Account
// entry, Account's page opens the server session, so the source a client pushed for is known only from its push. The
// grant for that source is introspected and ended with an owner token of that source, and the server's answer stands.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaFamilies } from "../src/vana-ps-families.ts";

const PUSHED_SOURCE = "https://pdpp-conformance.invalid/source/selection";
const UNREACHABLE_SOURCE = "https://pdpp-conformance.invalid/source/unreachable";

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
  const revokedWith: string[] = [];
  let pushes = 0;
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const body = await request.text();
    const route = `${request.method} ${request.url}`;
    if (route === "POST http://ps.test/pdpp/v1/owner/token") {
      const source = (JSON.parse(body) as { source_id: string }).source_id;
      // The server cannot mint an owner token for this source: the step answers 500.
      return source === UNREACHABLE_SOURCE
        ? Response.json({ error: "server_error" }, { status: 500 })
        : Response.json({ access_token: `owner:${source}` });
    }
    if (route === "POST http://account.test/api/pdpp/par") {
      pushes += 1;
      return Response.json({ request_uri: `urn:ietf:params:oauth:request_uri:entry-${pushes}`, expires_in: 60 }, { status: 201 });
    }
    if (request.method === "GET" && request.url.startsWith("http://account.test/pdpp/authorize?")) {
      const next = new URL(request.url);
      // Account sends a signed-out owner to sign in, then back to this same request.
      return new Response(null, {
        status: 307,
        headers: { location: `/login?${new URLSearchParams({ next: next.pathname + next.search })}` },
      });
    }
    if (route === "POST http://ps.test/pdpp/v1/introspect") {
      const bearer = request.headers.get("authorization") ?? "";
      introspectedWith.push(bearer.slice("Bearer owner:".length));
      const found = bearer === `Bearer owner:${PUSHED_SOURCE}` && new URLSearchParams(body).get("token") === "grant-token";
      return Response.json(found ? { active: true, grant_id: "grt_1", source_id: PUSHED_SOURCE } : { active: false });
    }
    const ofPushedSource = request.headers.get("authorization") === `Bearer owner:${PUSHED_SOURCE}`;
    if (request.method === "GET" && request.url.startsWith("http://ps.test/pdpp/v1/owner/grants/affected?")) {
      return ofPushedSource ? Response.json({ grants: [] }) : Response.json({ error: "not_found" }, { status: 404 });
    }
    if (route === "POST http://ps.test/pdpp/v1/revoke") {
      revokedWith.push(request.headers.get("authorization") ?? "");
      return ofPushedSource
        ? Response.json({ grant_id: "grt_1", status: "revoked" })
        : Response.json({ error: "not_found" }, { status: 404 });
    }
    return Response.json({ error: "not_found" }, { status: 404 });
  }) as typeof fetch;
  return { http, introspectedWith, revokedWith };
}

/** The client pushes its request for `source` to Account and sends the owner to Account's page, which asks them to sign in. */
async function enterThroughAccount(
  authorization: NonNullable<ReturnType<typeof vanaFamilies>["authorization"]>,
  source: string = PUSHED_SOURCE
) {
  assert.ok(authorization.request);
  const pushed = await authorization.request(
    new Request("http://account.test/api/pdpp/par", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: config.clientId,
        response_type: "code",
        redirect_uri: config.redirectUri,
        state: "s1",
        authorization_details: JSON.stringify([{ type: "https://pdpp.dev/data-access", source: { id: source } }]),
      }).toString(),
    })
  );
  assert.equal(pushed.status, 201);
  const { request_uri } = (await pushed.json()) as { request_uri: string };
  const entry = await authorization.request(
    new Request(`http://account.test/pdpp/authorize?${new URLSearchParams({ client_id: config.clientId, request_uri })}`)
  );
  assert.equal(entry.status, 307);
}

test("a grant from an Account-entry request is introspected with an owner token of the source the client pushed for", async () => {
  const { http, introspectedWith } = deployment();
  const authorization = vanaFamilies(config, http).authorization;
  assert.ok(authorization?.request && authorization.introspect);
  await enterThroughAccount(authorization);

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

test("a grant from an Account-entry request is ended with an owner token of the source the client pushed for", async () => {
  const { http, revokedWith } = deployment();
  const families = vanaFamilies(config, http);
  assert.ok(families.authorization && families.tokens?.controls?.endGrant);
  await enterThroughAccount(families.authorization);

  await families.tokens.controls.endGrant("grt_1", "keep");

  assert.deepEqual(revokedWith, [`Bearer owner:${PUSHED_SOURCE}`]);
});

test("a source another set of families pushed for is not asked about by this one", async () => {
  const first = deployment();
  const earlier = vanaFamilies(config, first.http).authorization;
  assert.ok(earlier);
  await enterThroughAccount(earlier);
  const second = deployment();
  const later = vanaFamilies(config, second.http).authorization;
  assert.ok(later?.introspect);

  const answer = await later.introspect("grant-token");

  // Only the earlier families pushed for PUSHED_SOURCE, so the later families' inactive answer stands.
  assert.deepEqual(answer, { active: false });
  assert.deepEqual(second.introspectedWith, [config.sourceId]);
});

test("a pushed source whose owner token cannot be had does not stop the next source being asked", async () => {
  const { http, introspectedWith } = deployment();
  const authorization = vanaFamilies(config, http).authorization;
  assert.ok(authorization?.introspect);
  await enterThroughAccount(authorization, UNREACHABLE_SOURCE);
  await enterThroughAccount(authorization, PUSHED_SOURCE);

  const answer = await authorization.introspect("grant-token");

  assert.deepEqual(answer, { active: true, grant_id: "grt_1", source_id: PUSHED_SOURCE });
  assert.deepEqual(introspectedWith, [config.sourceId, PUSHED_SOURCE]);
});
