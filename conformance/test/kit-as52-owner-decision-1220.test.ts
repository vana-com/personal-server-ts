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
import { ownerDecisionDenyUrl } from "../_suite/src/harness/families/flip-auth-privacy.ts";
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
