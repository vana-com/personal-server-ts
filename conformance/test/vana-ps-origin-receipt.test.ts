// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { compareOriginReceipt } from "../src/vana-ps-origin-receipt.ts";

test("the Personal Server request digest says nothing about an absent Account receipt", () => {
  const personalServerRequestDigest = "a".repeat(64);
  assert.equal(compareOriginReceipt(undefined, personalServerRequestDigest), "not-supplied");
  assert.equal(compareOriginReceipt(personalServerRequestDigest, personalServerRequestDigest), "equal");
  assert.equal(compareOriginReceipt("b".repeat(64), personalServerRequestDigest), "different");
  assert.equal(compareOriginReceipt("wrong", "wrong"), "different");
});
