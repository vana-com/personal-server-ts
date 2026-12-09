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

it("supplies no setClientIdentityNames control, because the server has no route or store that sets a client's name or trust", () => {
  assert.equal(authorization()?.controls?.setClientIdentityNames, undefined);
});

it("names the product gap for setClientIdentityNames, so its records read Not run with a reason and no code path", () => {
  const gap = authorization()?.unavailable?.setClientIdentityNames;
  assert.ok(typeof gap === "string", "the authorization family must name why the identity control is absent");
  // The reason says what Vana's server lacks, in words a published report can carry.
  assert.match(gap, /client registry/u);
  assert.match(gap, /trust status/u);
  assert.match(gap, /public HTTPS/u);
  // A published report names no private source file or line (see the families header).
  assert.doesNotMatch(gap, /packages\/|\.ts\b|:\d+/u);
});
