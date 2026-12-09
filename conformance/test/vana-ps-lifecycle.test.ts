// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The lifecycle fixtures this server cannot open refuse with the missing member named; they never open a fixture
// that would answer on another clock.

import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeRead, openVanaOwnerLifecycle, vanaLifecycleDeployment } from "../src/vana-ps-lifecycle.ts";
import { stoppedWith } from "./stops.ts";

test("the lifecycle deployment declares its surfaces and refuses to open without a test clock", () => {
  const deployment = vanaLifecycleDeployment();
  assert.ok(deployment.operationSurfaces.length > 0);
  assert.ok(deployment.failureDomains.length > 0);
  assert.throws(() => deployment.open(0), stoppedWith("control:lifecycleDeployment.open.advanceTo"));
});

test("the owner lifecycle fixture names the owner history the server does not serve", () => {
  assert.throws(() => openVanaOwnerLifecycle(), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory"));
});

test("a read decodes to a decision only for a listed status and code, and returns the code", () => {
  assert.deepEqual(decodeRead(200, { object: "list", data: [] }), { decodedDecision: true });
  assert.deepEqual(decodeRead(200, { error: { code: "grant_revoked" } }), { decodedDecision: false });
  assert.deepEqual(decodeRead(401, { error: { code: "grant_revoked" } }), { decodedDecision: true, errorCode: "grant_revoked" });
  assert.deepEqual(decodeRead(401, { error: { code: "authentication_error" } }), { decodedDecision: true, errorCode: "authentication_error" });
  assert.deepEqual(decodeRead(403, { error: { code: "grant_invalid" } }), { decodedDecision: true, errorCode: "grant_invalid" });
  // A 500, a refusal with the wrong code for its status, an unlisted code, and a body with no code decide nothing.
  assert.deepEqual(decodeRead(500, { error: { code: "api_error" } }), { decodedDecision: false, errorCode: "api_error" });
  assert.deepEqual(decodeRead(500, { error: { code: "authentication_error" } }), { decodedDecision: false, errorCode: "authentication_error" });
  assert.deepEqual(decodeRead(403, { error: { code: "grant_revoked" } }), { decodedDecision: false, errorCode: "grant_revoked" });
  assert.deepEqual(decodeRead(401, { error: { code: "not_found" } }), { decodedDecision: false, errorCode: "not_found" });
  assert.deepEqual(decodeRead(401, "gateway"), { decodedDecision: false });
});
