// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A lifecycle recovery request names grants, not a source. The server checks each grant against the owner's token, which is
// scoped to one source, so the owner's surface tries the source of each grant the run opened a session for.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaFamilies } from "../src/vana-ps-families.ts";

const OTHER_SOURCE = "https://registry.pdpp.dev/connectors/conformance-notes";
const config: VanaFamilyConfig = {
  baseUrl: "http://ps.test",
  clientId: "music_recommendations",
  redirectUri: "https://app.example.com/callback",
  ownerBootstrapToken: "boot-secret",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  sourceId: "https://registry.pdpp.dev/connectors/spotify",
  stream: { name: "top_artists", fields: ["id", "name"] },
};

/** A server that holds one grant under OTHER_SOURCE: its recovery is accepted only with that source's token. */
function server() {
  const authorizeTokens: string[] = [];
  const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    return request.text().then((body) => {
      const { pathname } = new URL(request.url);
      if (pathname === "/pdpp/v1/owner/token") {
        const { source_id: source } = JSON.parse(body) as { source_id: string };
        return Response.json({ access_token: `token-for:${source}` });
      }
      if (pathname === "/pdpp/v1/authorize" && request.method === "POST") {
        const token = (request.headers.get("authorization") ?? "").replace("Bearer ", "");
        authorizeTokens.push(token);
        const { authorization_details: details } = JSON.parse(body) as { authorization_details: { type: string }[] };
        const recovery = details[0]?.type === "https://pdpp.dev/grant-lifecycle";
        const allowed = recovery ? token === `token-for:${OTHER_SOURCE}` : true;
        return allowed
          ? Response.json({ session_id: `as_${authorizeTokens.length}` }, { status: 201 })
          : Response.json({ error: "invalid_authorization_details" }, { status: 400 });
      }
      return Response.json({ error: "not_found" }, { status: 404 });
    });
  }) as typeof fetch;
  return { authorizeTokens, http };
}

const get = (query: Record<string, string>) =>
  new Request(`http://ps.test/pdpp/v1/authorize?${new URLSearchParams(query)}`);

const common = {
  client_id: config.clientId,
  redirect_uri: config.redirectUri,
  response_type: "code",
  state: "s",
  code_challenge: "c",
  code_challenge_method: "S256",
};

test("a recovery request is retried under the source of a grant the run opened a session for, and the server decides", async () => {
  const { authorizeTokens, http } = server();
  const request = vanaFamilies(config, http).authorization?.request;
  assert.ok(request);
  const dataAccess = await request(
    get({
      ...common,
      authorization_details: JSON.stringify([{ type: "https://pdpp.dev/data-access", source: { id: OTHER_SOURCE } }]),
    })
  );
  assert.equal(dataAccess.status, 302);
  const recovery = await request(
    get({
      ...common,
      authorization_details: JSON.stringify([{ type: "https://pdpp.dev/grant-lifecycle", grant_ids: ["grt_1"] }]),
    })
  );
  assert.equal(recovery.status, 302);
  assert.deepEqual(authorizeTokens, [
    `token-for:${OTHER_SOURCE}`,
    `token-for:${config.sourceId}`,
    `token-for:${OTHER_SOURCE}`,
  ]);
});

test("a recovery request no source's token satisfies is the server's own refusal, unchanged", async () => {
  const { http } = server();
  const request = vanaFamilies(config, http).authorization?.request;
  assert.ok(request);
  const recovery = await request(
    get({
      ...common,
      authorization_details: JSON.stringify([{ type: "https://pdpp.dev/grant-lifecycle", grant_ids: ["grt_1"] }]),
    })
  );
  assert.equal(recovery.status, 400);
});
