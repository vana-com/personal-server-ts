// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { it } from "node:test";
import { vanaFamilies } from "../src/vana-ps-families.ts";

const config = {
  baseUrl: "https://ps.example",
  clientId: "client",
  ownerBootstrapToken: "bootstrap",
  purposeCode: "https://pdpp.dev/purpose/test",
  redirectUri: "https://client.example/callback",
  sourceId: "https://source.example",
  stream: { name: "items", fields: ["id"] },
};

const review = "https://ps.example/pdpp/v1/oauth/sessions/as_one/review";

function fetchOf(reviewAnswer: Response, seen: string[]): typeof fetch {
  return ((input: Request | string | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    seen.push(`${init?.method ?? "GET"} ${new URL(url).pathname}`);
    if (url.endsWith("/owner/token")) return Promise.resolve(Response.json({ access_token: "owner" }));
    if (url.includes("/review")) return Promise.resolve(reviewAnswer);
    if (url.endsWith("/deny")) {
      return Promise.resolve(
        Response.json({ redirect_uri: "https://client.example/callback?error=access_denied&state=s" })
      );
    }
    return Promise.resolve(new Response(null, { status: 500 }));
  }) as typeof fetch;
}

it("a review the server refused ends with the owner's deny, and the client's callback is the answer", async () => {
  const seen: string[] = [];
  const families = vanaFamilies(
    config,
    fetchOf(Response.json({ error: "access_denied", error_description: "stream is not declared" }, { status: 403 }), seen)
  );
  const reply = await families.authorization?.observeReviewEntry?.(review);
  assert.ok(reply instanceof Response);
  assert.equal(reply.status, 302);
  assert.equal(reply.headers.get("location"), "https://client.example/callback?error=access_denied&state=s");
  assert.ok(seen.includes("POST /pdpp/v1/oauth/sessions/as_one/deny"), seen.join(", "));
});

it("a review the server did not refuse is not denied by the entry follow", async () => {
  const seen: string[] = [];
  const families = vanaFamilies(config, fetchOf(Response.json({ error: "unavailable" }, { status: 503 }), seen));
  await assert.rejects(() => families.authorization?.observeReviewEntry?.(review) ?? Promise.resolve());
  assert.ok(!seen.some((entry) => entry.endsWith("/deny")), seen.join(", "));
});
