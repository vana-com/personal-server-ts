// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// AS-52 owner-eligibility explanation: an ineligible review page that explains/returns instead of awaiting a
// decision must not drop the captured explanation or the client's answer. reviewFlow captures the explanation
// in the non-awaiting branch and ends the same session on the decision route (signed adapter: refusedFlow in
// _answerkey/src/vana-ps-privacy.ts reads the refused review's explanation, then denies for the callback).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const privacy = readFileSync(new URL("../_suite/src/harness/families/flip-auth-privacy.ts", import.meta.url), "utf8");

test("AS-52 captures the explanation and client callback when the review is not awaiting a decision", () => {
  const branch = privacy.slice(
    privacy.indexOf('opened.outcome.kind !== "awaiting-decision"'),
    privacy.indexOf('events.push({ kind: "owner-authenticated" });\n  const explained = explanationOf')
  );
  assert.match(branch, /explanationOf\(opened\.outcome\)/u);
  assert.match(branch, /owner-eligibility-explained/u);
  assert.match(branch, /decideOnRoute\(run, owner, \{ sessionId, revision: undefined \}, "deny"\)/u);
  assert.match(branch, /return \{ events, receipt, callback \}/u);
});
