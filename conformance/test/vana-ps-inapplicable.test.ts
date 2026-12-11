// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { INAPPLICABILITY_EVIDENCE_COMMIT, vanaInapplicable, vanaInapplicableFor } from "../src/vana-ps-inapplicable.ts";

test("static evidence applies only to the full commit it actually describes", () => {
  assert.ok(vanaInapplicableFor(INAPPLICABILITY_EVIDENCE_COMMIT).length > 0);
  assert.deepEqual(vanaInapplicableFor(INAPPLICABILITY_EVIDENCE_COMMIT), vanaInapplicable);
  for (const candidate of [undefined, "", INAPPLICABILITY_EVIDENCE_COMMIT.slice(0, 9), "0".repeat(40)]) {
    assert.deepEqual(vanaInapplicableFor(candidate), []);
  }
});
