// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The requester-identity states Vana is booted with: which registered client a case gets for a state, and the launcher's boot registry entries, which must agree with the target configuration the cases read.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { vanaIdentityClientFor, type VanaIdentityClients } from "../src/vana-registry-identity.ts";

const identityClients: VanaIdentityClients = {
  named: { clientId: "identity_named", registration: "Registered Requester" },
  approved: { clientId: "identity_approved", registration: "Registered Requester" },
};
const config = { clientId: "main", redirectUri: "https://app.example/cb", identityClients };

test("a case gets the client registered in the state it asks for", () => {
  assert.deepEqual(vanaIdentityClientFor(config, { sources: [], trusted: false }), {
    id: "main",
    names: {},
    redirectUri: config.redirectUri,
  });
  assert.equal(vanaIdentityClientFor(config, { sources: ["registration"], trusted: false })?.id, "identity_named");
  const approved = vanaIdentityClientFor(config, { sources: ["registration"], trusted: true });
  assert.equal(approved?.id, "identity_approved");
  assert.deepEqual(approved?.names, { registration: "Registered Requester" });
});

test("a state the registry cannot hold has no client", () => {
  assert.equal(vanaIdentityClientFor(config, { sources: ["binding"], trusted: false }), null);
  assert.equal(vanaIdentityClientFor(config, { sources: ["binding", "statement"], trusted: false }), null);
  assert.equal(vanaIdentityClientFor(config, { sources: [], trusted: true }), null);
  assert.equal(vanaIdentityClientFor({ ...config, identityClients: undefined }, { sources: ["registration"], trusted: false }), null);
});

test("the launcher and the target configuration name the same clients", () => {
  const sh = readFileSync(new URL("../scripts/vana-target.sh", import.meta.url), "utf8");
  const json = JSON.parse(readFileSync(new URL("../vana-personal-server.target.json", import.meta.url), "utf8")) as {
    identityClients: VanaIdentityClients;
  };
  const shValue = (name: string) => new RegExp(`^${name}="([^"]+)"`, "m").exec(sh)?.[1];
  assert.equal(shValue("IDENTITY_NAMED_CLIENT_ID"), json.identityClients.named.clientId);
  assert.equal(shValue("IDENTITY_APPROVED_CLIENT_ID"), json.identityClients.approved.clientId);
  assert.equal(shValue("IDENTITY_REGISTERED_NAME"), json.identityClients.named.registration);
  assert.equal(shValue("IDENTITY_REGISTERED_NAME"), json.identityClients.approved.registration);
  assert.match(sh, /clientId: IDENTITY_APPROVED_CLIENT_ID,[^}]*app_approved: true/);
  assert.doesNotMatch(sh, /clientId: IDENTITY_NAMED_CLIENT_ID,[^}]*app_approved/);
});
