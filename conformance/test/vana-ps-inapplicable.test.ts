// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { CORE_RECORDS, declarationFor, inapplicabilityProblem } from "@pdpp/conformance-suite";
import { vanaInapplicable } from "../src/vana-ps-inapplicable.ts";

const records = new Map(CORE_RECORDS.map((record) => [record.id, record]));

test("every declared inapplicability names a Core record once", () => {
  const ids = vanaInapplicable.map(({ recordId }) => recordId);
  assert.deepEqual(
    ids.filter((id, index) => ids.indexOf(id) !== index),
    [],
    "a record is declared once"
  );
  assert.deepEqual(
    ids.filter((id) => !records.has(id)),
    [],
    "each declared id is a Core record"
  );
});

test("the suite accepts every declared inapplicability (conditional duty, its own condition, sourced evidence)", () => {
  const problems = vanaInapplicable.flatMap((declared) => {
    const record = records.get(declared.recordId);
    const problem = record && inapplicabilityProblem(record, declared);
    return problem ? [`${declared.recordId}: ${problem}`] : [];
  });
  assert.deepEqual(problems, []);
});

test("the suite applies every declared inapplicability to its record as Not applicable", () => {
  const unapplied = vanaInapplicable.filter(({ recordId }) => {
    const record = records.get(recordId);
    return declarationFor(record!, { inapplicable: vanaInapplicable })?.kind !== "not-applicable";
  });
  assert.deepEqual(
    unapplied.map(({ recordId }) => recordId),
    []
  );
});
