// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { CORE_RECORDS, declarationFor, inapplicabilityProblem } from "@pdpp/conformance-suite";
import { EVIDENCE_COMMIT, vanaInapplicableFor } from "../src/vana-ps-inapplicable.ts";

const PINNED = `personal-server-ts@${EVIDENCE_COMMIT} ${EVIDENCE_COMMIT.slice(0, 9)}`;
const vanaInapplicable = vanaInapplicableFor(PINNED);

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

test("the declarations attach only to a launch of the commit the evidence was read at", () => {
  const OTHER = "0".repeat(40);
  assert.ok(vanaInapplicable.length > 0, "the evidence commit gets the declarations");
  const refused: Array<[string, string | undefined]> = [
    ["another commit", `personal-server-ts@${OTHER} ${OTHER.slice(0, 9)}`],
    ["the evidence commit's ref but another built tree", `personal-server-ts@${EVIDENCE_COMMIT} ${OTHER.slice(0, 9)}`],
    ["a local merge", `${PINNED} +merged feat@${OTHER} (local merge)`],
    ["a branch name", `personal-server-ts@main ${EVIDENCE_COMMIT.slice(0, 9)}`],
    ["a short ref", `personal-server-ts@${EVIDENCE_COMMIT.slice(0, 9)} ${EVIDENCE_COMMIT.slice(0, 9)}`],
    ["no report", undefined],
    ["an empty report", ""],
  ];
  for (const [label, version] of refused) {
    assert.deepEqual(vanaInapplicableFor(version), [], label);
  }
});

test("the noninteractive-request duties are not declared (an unauthenticated POST /authorize answers 401)", () => {
  const ids = new Set(vanaInapplicable.map(({ recordId }) => recordId));
  assert.equal(ids.has("6.12-26"), false);
  assert.equal(ids.has("6.12-27"), false);
});
