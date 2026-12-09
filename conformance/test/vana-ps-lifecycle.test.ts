// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The lifecycle fixtures this server cannot open refuse with the missing member named; they never open a fixture
// that would answer on another clock.

import assert from "node:assert/strict";
import { test } from "node:test";
import { openVanaOwnerLifecycle, vanaLifecycleDeployment } from "../src/vana-ps-lifecycle.ts";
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

test("the lifecycle deployment declares the issuance paths and the multi-grant package the token endpoint does not offer", () => {
  const { capabilities } = vanaLifecycleDeployment();
  for (const path of ["device-code", "token-redelivery", "packages"] as const) {
    assert.equal(capabilities?.[path]?.supported, false);
    assert.ok(capabilities?.[path]?.source.trim());
  }
});
