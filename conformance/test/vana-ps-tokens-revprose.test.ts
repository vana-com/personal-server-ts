// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_REVIEW_STATEMENT_CHARS, recoveryReviewStatement, statementOf } from "../src/vana-ps-tokens-revprose.ts";

test("the served statement is relayed unchanged", () => {
  const statement = "Approving lets this app check X. It gives the app no access to read your data.";
  assert.equal(recoveryReviewStatement({ recovery: { statement, grants: [] } }), statement);
});

test("a review without a string statement relays nothing", () => {
  for (const body of [undefined, null, {}, { recovery: {} }, { recovery: { statement: 3 } }]) {
    assert.equal(recoveryReviewStatement(body), undefined);
  }
});

test("a statement at the bound is relayed whole", () => {
  const statement = "a".repeat(MAX_REVIEW_STATEMENT_CHARS);
  assert.equal(recoveryReviewStatement({ recovery: { statement } }), statement);
});

test("a statement over the bound is omitted, never clipped", () => {
  const body = { recovery: { statement: "a".repeat(MAX_REVIEW_STATEMENT_CHARS + 1) } };
  assert.equal(recoveryReviewStatement(body), undefined);
  assert.deepEqual(statementOf(body), {});
});
