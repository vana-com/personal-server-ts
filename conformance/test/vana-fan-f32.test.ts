// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaF32Inapplicable } from "../src/vana-fan-f32.ts";

// The suite does not export a lookup from record id to record, so each row is checked against the Core condition
// text copied from src/requirements/records/sec8.ts (trigger.condition and trigger.coreLine of the same record).
const PLANNED = new Map<string, { coreLine: number; condition: string }>([
  ["8.L2373a", { coreLine: 2372, condition: "Redirect response (HTTP 302)" }],
  ["8.L2374a", { coreLine: 2372, condition: "Redirect response (HTTP 302)" }],
  [
    "8.12-34",
    {
      coreLine: 2234,
      condition:
        "Owner-token current-capability reads MAY accept exact filters on declared top-level scalar fields and range filters explicitly declared by current serving metadata",
    },
  ],
]);

test("f32 declarations name only records whose Core condition is the planned one", () => {
  assert.deepEqual(
    vanaF32Inapplicable.map((row) => row.recordId).sort(),
    [...PLANNED.keys()].sort()
  );
  for (const row of vanaF32Inapplicable) {
    const planned = PLANNED.get(row.recordId);
    assert.ok(planned, `${row.recordId} has no planned condition`);
    assert.equal(row.condition.coreLine, planned.coreLine, row.recordId);
    assert.equal(row.condition.condition, planned.condition, row.recordId);
    assert.ok(row.evidence.length > 0, `${row.recordId} has no evidence`);
    for (const { source, observation } of row.evidence) {
      assert.ok(source.trim().length > 0 && observation.trim().length > 0, `${row.recordId} has blank evidence`);
    }
  }
});
