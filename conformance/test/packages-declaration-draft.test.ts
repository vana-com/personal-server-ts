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
  assert.equal(declaration.tests.length, 2);
});
