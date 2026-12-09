// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_REVIEW_STATEMENT_CHARS, recoveryReviewStatement } from "../src/vana-ps-tokens-revprose.ts";

test("the served statement is relayed unchanged", () => {
  const statement = "Approving lets this app check X. It gives the app no access to read your data.";
  assert.equal(recoveryReviewStatement({ recovery: { statement, grants: [] } }), statement);
});

test("a review without a string statement relays nothing", () => {
  for (const body of [undefined, null, {}, { recovery: {} }, { recovery: { statement: 3 } }]) {
    assert.equal(recoveryReviewStatement(body), undefined);
  }
});

test("a long statement is bounded", () => {
  const out = recoveryReviewStatement({ recovery: { statement: "a".repeat(MAX_REVIEW_STATEMENT_CHARS + 10) } });
  assert.equal(out?.length, MAX_REVIEW_STATEMENT_CHARS);
});
