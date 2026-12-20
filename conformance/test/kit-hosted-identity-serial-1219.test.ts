// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// AS-50a hosted identity: the valid identity's entry points must be sent and finished one at a time. Sending
// every entry first and finishing them in parallel races two pending transactions for the same hosted identity
// against the single owner approval, so one final can return unanswered (rerun) while another issued a code.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const admission = readFileSync(
  new URL("../_suite/src/tests/authorization-family-admission.ts", import.meta.url),
  "utf8"
);

test("AS-50a judges hosted-identity entry points serially, not in parallel", () => {
  assert.doesNotMatch(admission, /Promise\.all\(entryPointsOf\(valid\)/u);
  assert.match(admission, /for \(const entry of entryPointsOf\(valid\)\) \{/u);
  assert.match(admission, /const sent = await sendOn\(valid, entry, \[selection\(\)\]\);/u);
});

test("a serial AS-50a failure or rerun still decides the case", () => {
  assert.match(admission, /admittedOutcomes\.find\(\(outcome\) => outcome\.outcome === "fail"\)/u);
  assert.match(admission, /admittedOutcomes\.find\(\(outcome\) => outcome\.outcome === "inconclusive"\)/u);
});

