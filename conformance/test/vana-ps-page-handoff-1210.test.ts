// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk: Account's hand-off (POST /api/pdpp/par/complete) answered 200 with an empty body, the run went on to
// redeem the approval code, got invalid_grant, and the case reported a fail the product's answer did not earn. An empty,
// non-JSON or redirect-less hand-off answer leaves the step undecided; only a 200 with a redirect_to carries on.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { handoffGap } from "../src/vana-ps-page.ts";

describe("Account's hand-off answer", () => {
  it("is undecided when empty, so the run does not go on to redeem", () => {
    const gap = handoffGap({ status: 200, body: "" });
    assert.match(gap ?? "", /par\/complete.*HTTP 200 with an empty body/u);
  });
  it("is undecided when not JSON, without redirect_to, or not a 200", () => {
    assert.notEqual(handoffGap({ status: 200, body: "<html>" }), null);
    assert.notEqual(handoffGap({ status: 200, body: "{}" }), null);
    assert.notEqual(handoffGap({ status: 200, body: '{"redirect_to":""}' }), null);
    assert.notEqual(handoffGap({ status: 500, body: '{"redirect_to":"https://app.example.com/cb?code=x"}' }), null);
  });
  it("carries on when a 200 answer holds redirect_to, as before", () => {
    assert.equal(handoffGap({ status: 200, body: '{"redirect_to":"https://app.example.com/cb?code=x&handoff=y"}' }), null);
  });
  it("carries on when the page made no hand-off request", () => {
    assert.equal(handoffGap(undefined), null);
  });
});
