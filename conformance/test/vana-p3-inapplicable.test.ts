// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { CORE_RECORDS, inapplicabilityProblem } from "@pdpp/conformance-suite";
import { vanaInapplicable } from "../src/vana-ps-inapplicable.ts";
import { vanaF32Inapplicable } from "../src/vana-fan-f32.ts";
import { vanaP3Inapplicable } from "../src/vana-p3-inapplicable.ts";

// The suite's own check decides each row: the record must be a conditional MAY/MUST (never SHOULD or unconditional),
// and the declared line and condition must be the record's own.
test("every P3 declaration is accepted by the suite for its record", () => {
  for (const row of vanaP3Inapplicable) {
    const record = CORE_RECORDS.find(({ id }) => id === row.recordId);
    assert.ok(record, `${row.recordId} is not a Core record`);
    assert.equal(inapplicabilityProblem(record, row), undefined, row.recordId);
  }
});

test("no record is declared twice across the kit's declarations", () => {
  const ids = [...vanaInapplicable, ...vanaF32Inapplicable, ...vanaP3Inapplicable].map(({ recordId }) => recordId);
  assert.equal(new Set(ids).size, ids.length);
});

test("every P3 declaration cites Core and the product's own code", () => {
  for (const row of vanaP3Inapplicable) {
    assert.ok(row.evidence.some(({ source }) => source.startsWith("PDPP Core")), `${row.recordId} cites no Core line`);
    assert.ok(row.evidence.some(({ source }) => source.includes("packages/") || source.includes("docs/")), `${row.recordId} cites no product code`);
  }
});
