// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { CORE_RECORDS, declarationFor, inapplicabilityProblem } from "@pdpp/conformance-suite";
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

// The evidence duties whose own Core condition presupposes a delivered item. Vana delivers none, so the suite plans
// each as Not applicable on the record's own condition; the unconditional delivery records stay out of the list.
test("the conditional evidence-delivery duties are declared on their own Core condition", () => {
  const declared = new Map(vanaP3Inapplicable.map((row) => [row.recordId, row]));
  for (const id of ["4.7-8a", "4.7-8b", "4.7-29a", "RS-28b"]) {
    const record = CORE_RECORDS.find((candidate) => candidate.id === id);
    assert.ok(record, id);
    const planned = declarationFor(record, { inapplicable: [...vanaP3Inapplicable] });
    assert.equal(planned?.kind, "not-applicable", id);
    assert.ok(declared.has(id), id);
  }
  for (const id of ["4.7-28.1", "4.7-28.2a", "4.7-28.2b", "4.7-28.3", "4.7-28.4", "RS-28a", "RS-28c", "RS-28e"]) {
    assert.equal(declared.has(id), false, `${id} is unconditional and cannot be declared`);
  }
});
