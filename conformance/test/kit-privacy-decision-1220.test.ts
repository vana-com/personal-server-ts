// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// AS-52: the ineligible flow's deny must be answered from an authorization endpoint origin, or the
// recorded-client-answers gate cannot tie the client's callback to the server's answer. The kit
// therefore declares the suite-known `privacyDecision` route on the authorization server ({as}),
// and the privacy fixture prefers it over the owner app's reviewDecision route. The suite governs
// the route's case values (route-rules requires {sessionId} and {decision}); the template names no
// authorization header, because the suite sends the owner's credential itself.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { KIT_ROUTE_NAMES } from "../_suite/src/harness/kit/kit-config.ts";
import { ROUTE_RULES } from "../_suite/src/harness/kit/route-rules.ts";

const privacyPart = JSON.parse(readFileSync(new URL("../v3/parts/privacy.json", import.meta.url), "utf8")) as {
  routes: Record<string, { as: string; method: string; url: string; headers?: Record<string, string> }>;
};
const fixture = readFileSync(new URL("../_suite/src/harness/families/flip-auth-privacy.ts", import.meta.url), "utf8");

test("privacyDecision is a suite-known owner route carrying the session and the decision", () => {
  assert.ok((KIT_ROUTE_NAMES as readonly string[]).includes("privacyDecision"));
  assert.deepEqual(ROUTE_RULES.privacyDecision, {
    actors: ["owner"],
    requires: [["sessionId"], ["decision"]],
  });
});

test("the kit declares privacyDecision on the authorization server, with no authorization header", () => {
  const route = privacyPart.routes.privacyDecision;
  assert.ok(route);
  assert.equal(route.as, "owner");
  assert.equal(route.method, "POST");
  assert.ok(route.url.startsWith("{as}/"), route.url);
  assert.ok(route.url.includes("{sessionId}") && route.url.includes("{decision}"), route.url);
  assert.ok(!Object.keys(route.headers ?? {}).some((name) => name.toLowerCase() === "authorization"));
});

test("both privacy deny branches prefer privacyDecision over reviewDecision", () => {
  const denies = fixture.match(/run\.parameters\.routes\?\.privacyDecision \? "privacyDecision" : "reviewDecision"/gu) ?? [];
  assert.equal(denies.length, 2);
});
