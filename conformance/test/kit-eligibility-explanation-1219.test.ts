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
  assert.match(branch, /decideOnRoute\(run, owner, \{ sessionId, revision: undefined \}, "deny", \{\}, run\.parameters\.routes\?\.privacyDecision \? "privacyDecision" : "reviewDecision"\)/u);
  assert.match(branch, /return \{ events, receipt, callback \}/u);
});

test("AS-52 falls back to the refused review route's error body when the page captured no explanation", () => {
  // The signed adapter read error_description (else message) from the refused review read (403; Account 400),
  // pushed owner-eligibility-explained, then denied. Both reviewFlow branches use that fallback.
  assert.match(privacy, /async function reviewExplanation\(run: KitRun, owner: PushedOwner, url: string\)/u);
  assert.match(privacy, /run\.parameters\.routes\?\.reviewRead/u);
  assert.match(privacy, /read\.reply\.status !== 403 && read\.reply\.status !== 400/u);
  assert.match(privacy, /text\(body\.error_description\) \?\? text\(body\.message\)/u);
  const fallbacks = privacy.match(/explanationOf\(opened\.outcome\) \?\? \(await reviewExplanation\(run, owner, opened\.outcome\.url\)\)/gu) ?? [];
  assert.equal(fallbacks.length, 2);
});

test("AS-52 delivers the callback through the recorder and names the delivered request", () => {
  // Signed adapter: deliverCallback GETs the callback path+query on a 127.0.0.1 loopback listener via the
  // process fetch so the recorder keeps it, and denialTranscript names that delivered URL. An arrival parsed
  // from a decision reply was never a recorded request, so naming redirectUri?arrival fails the gate.
  assert.match(privacy, /export async function deliverCallback\(callback: string, http: typeof fetch = fetch\)/u);
  assert.match(privacy, /server\.listen\(0, "127\.0\.0\.1", resolve\)/u);
  assert.match(privacy, /`http:\/\/127\.0\.0\.1:\$\{address\.port\}\$\{parsed\.pathname\}\$\{parsed\.search\}`/u);
  assert.match(privacy, /recorded: \{ method: "GET", url: delivered \?\? callback \}/u);
  const calls = privacy.match(/const callback = await callbackOf\(/gu) ?? [];
  assert.equal(calls.length, 3);
});
