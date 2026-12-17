// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { ProductAnswer } from "@pdpp/conformance-suite";
import { reviewRefusalOf } from "../src/vana-ps-families.ts";

test("a client-error answer of the owner review is the transaction's refusal", () => {
  const refusal = reviewRefusalOf(new ProductAnswer("authorization.review", { status: 400, body: { error: "invalid_time_range" } }));
  assert.equal(refusal?.status, 400);
  assert.equal(refusal?.errorCode, "invalid_time_range");
});

test("a service failure, another step or another error is not a refusal", () => {
  assert.equal(reviewRefusalOf(new ProductAnswer("authorization.review", { status: 503 })), undefined);
  assert.equal(reviewRefusalOf(new ProductAnswer("authorization.submit", { status: 400 })), undefined);
  assert.equal(reviewRefusalOf(new Error("boom")), undefined);
});
