// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The browser's trace of a review's assets reaches the suite with the logo policy the product's own review states for the
// requester, so a client-supplied logo the browser asked for or showed is judged against the right branch.

import assert from "node:assert/strict";
import { test } from "node:test";
import { assetTraceOf } from "../src/vana-ps-families.ts";

const LOGO = "https://logo.conformance.invalid/uncached.png";
const assets = { requestedUrls: ["http://account.test/pdpp/authorize", LOGO], visibleIconUrl: null, complete: true };

test("a requester that is neither approved nor domain-verified is under the denied logo policy", () => {
  const trace = assetTraceOf({ requester: { client_id: "c", app_approved: false } }, assets);
  assert.deepEqual(trace.assetTrace, { ...assets, logoPolicy: "denied" });
});

test("an approved app and a domain-verified client are named from the same two fields", () => {
  assert.equal(assetTraceOf({ requester: { app_approved: true } }, assets).assetTrace?.logoPolicy, "approved-proxied");
  assert.equal(
    assetTraceOf({ requester: { app_approved: false, verified_domain: "app.example" } }, assets).assetTrace?.logoPolicy,
    "verified"
  );
});

test("a review the browser did not trace carries no trace", () => {
  assert.deepEqual(assetTraceOf({ requester: {} }, undefined), {});
});
