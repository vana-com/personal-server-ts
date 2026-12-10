// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaOtherSourceInstance } from "../src/vana-elig3.ts";

/** A fake server whose review of the seed-source request answers with the given body. */
function server(review: unknown) {
  const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const { pathname } = new URL(request.url);
    if (pathname === "/pdpp/v1/owner/token") {
      return Promise.resolve(Response.json({ access_token: "owner" }));
    }
    if (pathname === "/pdpp/connections") {
      return Promise.resolve(Response.json({ connections: [{ connection_id: "conn_1" }] }));
    }
    if (pathname === "/pdpp/v1/authorize") {
      return Promise.resolve(Response.json({ session_id: "as_1" }, { status: 201 }));
    }
    return Promise.resolve(Response.json(review));
  }) as typeof fetch;
  return vanaOtherSourceInstance({
    baseUrl: "http://ps.test",
    clientId: "client",
    redirectUri: "https://app.example/cb",
    purposeCode: "https://pdpp.dev/purpose/personalization",
    ownerBearer: () => Promise.resolve("owner"),
    http,
  });
}

test("the handle a review names for the one eligible instance", async () => {
  const handle = await server({ review: { data: { streams: [{ instance_ids: ["spotify:one"] }] } } });
  assert.equal(handle, "spotify:one");
});

test("the first candidate of the owner's choice step when several instances are eligible", async () => {
  const handle = await server({
    session_id: "as_1",
    instance_choice_required: [{ stream: "seed_records", candidates: ["spotify:a", "spotify:b"] }],
  });
  assert.equal(handle, "spotify:a");
});

test("no handle when the answer names none", async () => {
  assert.equal(await server({ session_id: "as_1" }), null);
});
