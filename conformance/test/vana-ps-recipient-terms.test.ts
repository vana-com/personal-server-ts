// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { VANA_REQUEST_TERMS_ID, vanaRecipientAuthority } from "../src/vana-ps-recipient-terms.ts";

const config = {
  baseUrl: "http://ps.invalid",
  clientId: "app",
  redirectUri: "http://app.invalid/cb",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  ownerBearer: async () => "owner",
};

const server = (review: { status: number; body: unknown }): typeof fetch =>
  (async (url: string | URL | Request) => {
    const path = new URL(String(url)).pathname;
    if (path === "/pdpp/v1/authorize") return Response.json({ session_id: "s1" }, { status: 201 });
    if (path === "/pdpp/v1/authorize/s1/review") return Response.json(review.body, { status: review.status });
    return new Response(null, { status: 404 });
  }) as typeof fetch;

test("the terms in force are the request's own, at the declaration revision the owner's review names", async () => {
  const read = vanaRecipientAuthority({
    ...config,
    http: server({ status: 200, body: { review: { data: { source_declaration_version: "selection-base-3" } } } }),
  });
  assert.deepEqual(await read(), { id: VANA_REQUEST_TERMS_ID, version: "selection-base-3" });
});

test("a review without a declaration revision reads nothing", async () => {
  const read = vanaRecipientAuthority({ ...config, http: server({ status: 200, body: { review: { data: {} } } }) });
  assert.equal(await read(), null);
  const refused = vanaRecipientAuthority({ ...config, http: server({ status: 403, body: {} }) });
  assert.equal(await refused(), null);
});
