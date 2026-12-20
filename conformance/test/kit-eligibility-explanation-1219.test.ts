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
  assert.match(branch, /decideOnRoute\(run, owner, \{ sessionId, revision: undefined, sourceAlias: selectionSourceAlias\(run\) \}, "deny"\)/u);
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

test("AS-52 ineligible flow pushes the signed adapter's undeclared-stream request", () => {
  // Signed adapter: vana-ps-privacy.ts UNDECLARED_STREAM/refusedFlow -- a stream the source's retained declaration
  // does not declare, fields [floor], same source/purpose/mode; the review then refuses with the explanation.
  // A second instance with no connection was ordinary/reviewable live (par49), so no explanation existed.
  assert.match(privacy, /export const UNDECLARED_STREAM = "fixture_undeclared_stream";/u);
  const body = privacy.slice(privacy.indexOf("export function ineligibleRequest()"), privacy.indexOf("/** Push the request"));
  assert.match(body, /source: \{ id: SELECTION_SOURCE\.id \}/u);
  assert.match(body, /purpose_code: "https:\/\/pdpp\.dev\/purpose\/export"/u);
  assert.match(body, /access_mode: "continuous"/u);
  assert.match(body, /streams: \[\{ name: UNDECLARED_STREAM, fields: \[SELECTION_FIXTURE\.floor\] \}\]/u);
  assert.match(privacy, /const ineligible = await reviewFlow\(ineligibleRun, journey, state, ineligibleRequest\(\)\);/u);
  assert.match(privacy, /const eligible = await reviewFlow\(run, owner, state, details\);/u);
});

test("AS-52 owner review/decision routes carry the selection source for the owner credential", () => {
  // Without sourceAlias the {ownerToken} mint is for the default source and the decision address answers 401
  // first try (live par49); the pushed-selection family passes the request's source the same way.
  const decisions = privacy.match(/decideOnRoute\(run, owner, \{ sessionId, revision: undefined, sourceAlias: SELECTION_SOURCE\.id \}, "deny"\)/gu) ?? [];
  assert.equal(decisions.length, 2);
  const reads = privacy.match(/sessionId, sourceAlias: SELECTION_SOURCE\.id \}, routeContext\(run, await owner\.ownerSession\(\)\)/gu) ?? [];
  assert.equal(reads.length, 2);
});
