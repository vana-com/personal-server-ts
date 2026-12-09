// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { CORE_RECORDS, declarationFor, inapplicabilityProblem } from "@pdpp/conformance-suite";
import { vanaInapplicable } from "../src/vana-ps-inapplicable.ts";
import { vanaTopologyInapplicable } from "../src/vana-ps-inapplicable-topology.ts";

const record = (id: string) => {
  const found = CORE_RECORDS.find((candidate) => candidate.id === id);
  assert.ok(found, `Core has a record ${id}`);
  return found;
};

test("every topology row is accepted by the suite's inapplicabilityProblem", () => {
  assert.ok(vanaTopologyInapplicable.length > 0);
  for (const row of vanaTopologyInapplicable) {
    assert.equal(inapplicabilityProblem(record(row.recordId), row), undefined, row.recordId);
  }
});

test("every topology row is a record whose own Core condition is a separated deployment", () => {
  for (const { recordId } of vanaTopologyInapplicable) {
    const { trigger } = record(recordId);
    assert.equal(trigger.kind, "core-condition", `${recordId} is conditional`);
    assert.match(trigger.kind === "core-condition" ? trigger.condition : "", /separated/i, recordId);
  }
});

test("each topology row stands as a declaration for its record, with a source and an observation per item", () => {
  const declarations = { inapplicable: vanaTopologyInapplicable };
  for (const row of vanaTopologyInapplicable) {
    const planned = declarationFor(record(row.recordId), declarations);
    assert.equal(planned?.kind, "not-applicable", row.recordId);
    assert.ok(row.evidence.length >= 3);
    for (const { source, observation } of row.evidence) {
      assert.ok(source.trim() && observation.trim(), row.recordId);
    }
  }
});

test("no record is declared twice, and no duty Core imposes whatever the shape is excused", () => {
  const declared = [...vanaInapplicable, ...vanaTopologyInapplicable].map(({ recordId }) => recordId);
  assert.equal(new Set(declared).size, declared.length);
  const topology = new Set(vanaTopologyInapplicable.map(({ recordId }) => recordId));
  for (const id of [
    "8.3-11", "RS-3b", "8.L2006a", "8.3-3", "8.3-12", "8.3-15", "RS-24b", "RS-30a", "RS-30b", "RS-4",
    "7-1387-5", "7-1469-1", "8.4-4a", "8.4-4b", "8.L2028b", "8.L1959c", "8.L1960a", "8.L1960b", "7.7-2", "7.4-6",
  ]) {
    assert.ok(!topology.has(id), `${id} stays in`);
  }
});
