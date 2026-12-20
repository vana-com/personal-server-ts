// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Account's review and decision routes take the owner's PS token from `x-pdpp-owner-token` (apps/account
// src/lib/pdpp-consent/proxy-handler.ts `resolveProxy`); with no header they answer 503 `transport_unavailable`, and
// every case that reads a review ends inconclusive. The suite fills `{ownerToken}` by minting through `ownerTokenMint`.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const auth = JSON.parse(readFileSync(new URL("../v3/parts/auth.json", import.meta.url), "utf8")) as {
  routes: Record<string, { headers?: Record<string, string> }>;
};

test("the review read and the decision both carry the owner's token for Account", () => {
  assert.equal(auth.routes.reviewRead?.headers?.["x-pdpp-owner-token"], "{ownerToken}");
  assert.equal(auth.routes.reviewDecision?.headers?.["x-pdpp-owner-token"], "{ownerToken}");
});

test("the kit holds no token value of its own: the header is the suite's placeholder", () => {
  assert.doesNotMatch(readFileSync(new URL("../v3/parts/auth.json", import.meta.url), "utf8"), /\$\{[A-Z_]+\}/u);
});

test("the public-entry instance list is read under the minted source-wide owner credential", () => {
  // AS-52 public-capability: the signed run listed connections with a source-scoped owner token. The boot owner
  // credential alone may read none, so eligibleInstances must mint through mintedOwner().reader() (contract 6.3),
  // as eligibility removal already does, instead of sending instanceList under the plain route context.
  const selection = readFileSync(
    new URL("../_suite/src/harness/families/flip-auth-pushed-selection.ts", import.meta.url),
    "utf8"
  );
  assert.match(selection, /mintedOwner\(run, context, values\)/u);
  assert.match(selection, /await minted\.reader\(\)/u);
});
