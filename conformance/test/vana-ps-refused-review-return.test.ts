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

it("when the owner's page cannot show the request, the refused review ends with the same deny on Account's route", async () => {
  const seen: string[] = [];
  const base = fetchOf(Response.json({ error: "access_denied", error_description: "stream is not declared" }, { status: 403 }), seen);
  const http = ((input: Request | string | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (new URL(url).pathname === "/pdpp/v1/authorize") {
      // The server serves no client GET at its authorize route: the entry is played on the owner's route.
      return Promise.resolve(
        (input instanceof Request ? input.method : init?.method) === "POST"
          ? Response.json({ session_id: "as_one" }, { status: 201 })
          : new Response(null, { status: 405 })
      );
    }
    return base(input, init);
  }) as typeof fetch;
  const noted: unknown[] = [];
  const page = {
    open: async () => ({ kind: "unreachable", reason: "the page showed no review (offline)" }),
    note: (entry: unknown) => noted.push(entry),
  } as unknown as NonNullable<Parameters<typeof vanaFamilies>[0]["page"]>;
  const families = vanaFamilies({ ...config, page }, http);
  const entered = await families.authorization?.request?.(
    new Request(`${config.baseUrl}/pdpp/v1/authorize?client_id=client&redirect_uri=${encodeURIComponent(config.redirectUri)}`)
  );
  const location = entered?.headers.get("location") ?? "";
  assert.ok(location, "the entry names a review");
  const reply = await families.authorization?.observeReviewEntry?.(location);
  assert.ok(reply instanceof Response);
  assert.equal(reply.headers.get("location"), "https://client.example/callback?error=access_denied&state=s");
  assert.ok(seen.some((entry) => entry.startsWith("POST ") && entry.endsWith("/deny")), seen.join(", "));
  assert.equal((noted[0] as { path?: string })?.path, "json-fallback");
});
