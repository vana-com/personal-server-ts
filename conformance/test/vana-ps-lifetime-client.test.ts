// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Vana as shipped gives no app a grant lifetime, so under Account entry the run's ordinary app is a client document with
// none. The kit offers the cases about the expiry the product assigns a second configuration: a registered client that
// has a lifetime. It is offered only when the ordinary app is a client document.

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaFamilies, type VanaFamilyConfig } from "../src/vana-ps-families.ts";

const base: VanaFamilyConfig = {
  baseUrl: "http://127.0.0.1:1",
  clientId: "https://docs.example/r/1/client-metadata-1.json",
  redirectUri: "https://client.example/callback",
  ownerBootstrapToken: "token",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  sourceId: "spotify",
  stream: { name: "top_artists", fields: ["id"] },
};

test("the authorization family offers the registered lifetime client beside a client-document app", () => {
  const family = vanaFamilies({ ...base, lifetimeClientId: "music_recommendations" }).authorization;
  assert.equal(family?.client.id, base.clientId);
  assert.deepEqual(family?.lifetimeClient, { id: "music_recommendations", redirectUri: base.redirectUri });
});

test("with no lifetime client named, the family offers none", () => {
  assert.equal(vanaFamilies(base).authorization?.lifetimeClient, undefined);
});
