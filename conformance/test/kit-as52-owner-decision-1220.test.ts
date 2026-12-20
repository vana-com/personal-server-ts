// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// AS-52 owner-eligibility: the privacy deny must be answered from the authorization endpoint's origin the
// metadata names, or the recorded-client-answers gate stops the case. The kit declares that base as the
// `ownerDecision` address (no case values in it, so intake section 6.3 admits it where a privacyDecision
// route carrying {sessionId}/{decision} was refused); the suite builds the deny address from it.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { ownerDecisionDenyUrl, ownerDecisionReviewUrl } from "../_suite/src/harness/families/flip-auth-privacy.ts";
import { KIT_ADDRESS_NAMES } from "../_suite/src/harness/kit/kit-config.ts";
import { reviewContract3 } from "../_suite/src/run/intake-3.ts";

const json = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

test("the kit declares the owner-decision base on the authorization server, with no case values", () => {
  assert.ok(KIT_ADDRESS_NAMES.includes("ownerDecision"));
  assert.equal(json("../v3/parts/auth.json").addresses.ownerDecision, "{as}/authorize");
});

test("the suite builds the deny address from the declared base and the session", () => {
  assert.equal(
    ownerDecisionDenyUrl("{as}/authorize", { as: "https://as.example/pdpp/v1" }, "sess 1"),
    "https://as.example/pdpp/v1/authorize/sess%201/deny"
  );
  assert.equal(ownerDecisionDenyUrl(undefined, { as: "https://as.example" }, "s"), undefined);
});

test("intake admits the assembled kit parameters: no refusal names the owner-decision address", () => {
  const base = json("../v3/parameters.base.json");
  const auth = json("../v3/parts/auth.json");
  const parameters = { ...base, addresses: { ...base.addresses, ...auth.addresses }, routes: { ...base.routes, ...auth.routes } };
  const world = { suitePin: "", isKitFile: () => false, statementList: new Set<string>(), probesWritten: new Set<string>() };
  const review = reviewContract3({}, parameters, world);
  assert.deepEqual(review.refusals.filter((r: string) => /ownerDecision|privacyDecision/u.test(r)), []);
});

// AS-52 flow B (live round par50): the ineligible flow recorded no review exchange at all, because the page's
// captured explanation short-circuited the review read, and every deny was first 401 (bootstrap credential)
// then 200 under the source-scoped mint. The signed run read the review on the authorization server itself
// (_answerkey/src/vana-ps-privacy.ts Flow.review: GET {base}/pdpp/v1/authorize/{sessionId}/review with the
// owner bearer for the selection source; the ineligible review answered 403 with the explanation), then
// denied the same session once (Flow.deny).

const privacy = readFileSync(new URL("../_suite/src/harness/families/flip-auth-privacy.ts", import.meta.url), "utf8");
const routeTemplate = readFileSync(new URL("../_suite/src/harness/kit/route-template.ts", import.meta.url), "utf8");

test("AS-52 builds the server review address from the declared owner-decision base and the session", () => {
  assert.equal(
    ownerDecisionReviewUrl("{as}/authorize", { as: "https://as.example/pdpp/v1" }, "sess 1"),
    "https://as.example/pdpp/v1/authorize/sess%201/review"
  );
  assert.equal(ownerDecisionReviewUrl(undefined, { as: "https://as.example" }, "s"), undefined);
});

test("AS-52 flow B always records the server review read; the page explanation is only a fallback", () => {
  // reviewExplanation prefers the authorization-server review (ownerDecision base + /review) over the kit's
  // consent-page reviewRead route, sent as the owner for the selection source.
  assert.match(privacy, /ownerDecisionReviewUrl\(run\.parameters\.addresses\?\.ownerDecision, values, sessionId\)/u);
  assert.match(privacy, /sourceAlias: selectionSourceAlias\(run\)/u);
  // Both reviewFlow branches ask the recorded review first, so a page explanation cannot skip the exchange.
  assert.match(privacy, /await reviewExplanation\(run, owner, reviewUrl\)\) \?\?\s+explanationOf\(opened\.outcome\)/u);
  assert.match(privacy, /\(await reviewExplanation\(run, owner, opened\.outcome\.url\)\) \?\? explanationOf\(opened\.outcome\)/u);
  assert.doesNotMatch(privacy, /explanationOf\(opened\.outcome\) \?\?/u);
});

test("AS-52 owner routes naming a source mint the scoped credential before the first send (single deny)", () => {
  // callRoute mints preemptively when an owner route names sourceAlias and places no {ownerToken} header,
  // instead of recording a bootstrap-credential 401 and retrying; the retry remains for a failed mint.
  const mintAt = routeTemplate.indexOf("scoped = await context.mintOwnerToken(values).catch(() => undefined);");
  const sendAt = routeTemplate.indexOf("let reply = await send();");
  assert.ok(mintAt !== -1 && sendAt !== -1 && mintAt < sendAt);
  assert.match(routeTemplate, /typeof values\.sourceAlias === "string"/u);
  assert.match(routeTemplate, /reply\.status === 401 && scoped === undefined/u);
});
