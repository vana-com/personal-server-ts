// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("the package declaration does not claim that a single-detail refusal proves the whole feature absent", () => {
  const declaration = JSON.parse(readFileSync(new URL("../statements/declarations/packages.json", import.meta.url), "utf8"));
  assert.equal(declaration.feature, "packages");
  assert.equal(declaration.evidenceMethod, "declaration");
  assert.equal(declaration.status, "blocked");
  assert.match(declaration.evidence, /does not establish the absence of package credential issuance or refresh/);
  // The tie exists (each listed test cites only records conditioned on a companion credential binding), so the pinned signing
  // guard no longer blocks it; the slot stays blocked because a refusal of one request does not show the absence.
  assert.deepEqual(declaration.tests, [
    "legacy:AS-32/package-token-result-contains-distinct-immutable-grants",
    "legacy:AS-32/package-refresh-preserves-distinct-immutable-grants",
    "family:AS-26/token-family-shared-credential-ending",
  ]);
});
