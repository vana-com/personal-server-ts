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

// Any request the family makes rejects, so a passing test shows the identity control sends nothing to the server.
const offline = (() => Promise.reject(new Error("the identity control must not reach the server"))) as typeof fetch;
const authorization = () => vanaFamilies(config, offline).authorization;

it("supplies identityClient from the boot registry and sends nothing to the server", async () => {
  const identityClients = {
    named: { clientId: "named", registration: "Registered Requester" },
    approved: { clientId: "approved", registration: "Registered Requester" },
  };
  const family = vanaFamilies({ ...config, identityClients }, offline).authorization;
  const ask = family?.controls?.identityClient;
  assert.ok(ask, "the authorization family must supply the identity control");
  assert.equal((await ask({ sources: [], trusted: false }))?.id, "client");
  assert.equal((await ask({ sources: ["registration"], trusted: true }))?.id, "approved");
  assert.equal(await ask({ sources: ["binding"], trusted: false }), null);
  // The control that changed one client's identity does not exist, and the family names no product gap for it.
  assert.equal((family?.controls as Record<string, unknown> | undefined)?.setClientIdentityNames, undefined);
  assert.equal(family?.unavailable?.setClientIdentityNames, undefined);
});
