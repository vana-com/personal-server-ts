// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { createVanaTarget, VANA_TARGET_CONFIG } from "../src/vana-personal-server.ts";
import {
  HELD_BACK_ROW_IDS,
  INAPPLICABILITY_EVIDENCE_PACKAGES_TREE,
  vanaInapplicable,
  vanaInapplicableFor,
  vanaStaticRows,
} from "../src/vana-ps-inapplicable.ts";

test("static evidence applies only to the packages tree it actually describes", () => {
  assert.ok(vanaInapplicableFor(INAPPLICABILITY_EVIDENCE_PACKAGES_TREE).length > 0);
  const unheld = vanaStaticRows.filter(({ recordId }) => !HELD_BACK_ROW_IDS.includes(recordId));
  // With an Account reading that holds, the rows are the module's, with the Account line naming the commit the run executed.
  const reading = { commit: "a".repeat(40), holds: true };
  assert.deepEqual(
    vanaInapplicableFor(INAPPLICABILITY_EVIDENCE_PACKAGES_TREE, undefined, reading).map(({ recordId, evidence }) => [recordId, evidence.length]),
    unheld.map(({ recordId, evidence }) => [recordId, evidence.length])
  );
  // Without one (no Account in front of the server) the same rows apply, minus the line that cites Account.
  assert.deepEqual(
    vanaInapplicableFor(INAPPLICABILITY_EVIDENCE_PACKAGES_TREE).map(({ recordId }) => recordId),
    unheld.map(({ recordId }) => recordId)
  );
  for (const candidate of [undefined, "", INAPPLICABILITY_EVIDENCE_PACKAGES_TREE.slice(0, 9), "0".repeat(40)]) {
    assert.deepEqual(vanaInapplicableFor(candidate), []);
  }
});

test("on another built tree only the rows the launcher read again on that exact tree apply, with that reading as evidence", () => {
  const built = "d".repeat(40);
  const rows = vanaInapplicableFor(built, `${built} AS-48a,5.R944-2,RS-18c`);
  assert.deepEqual(
    rows.map(({ recordId }) => recordId),
    ["AS-48a", "5.R944-2"],
    "held-back rows stay out even when listed"
  );
  assert.match(rows[0]?.evidence.at(-1)?.source ?? "", /packages tree dddddddddddd \(the build under assessment\)/);
  // The module's lines, less the Account line (no Account reading was passed), plus the reading of the build.
  assert.equal(rows[0]?.evidence.length, (vanaInapplicable.find(({ recordId }) => recordId === "AS-48a")?.evidence.length ?? 0));
  assert.deepEqual(vanaInapplicableFor(built, `${"e".repeat(40)} AS-48a`), [], "a reading of another tree does not count");
  assert.deepEqual(vanaInapplicableFor(built, `${built} `), []);
  assert.deepEqual(vanaInapplicableFor(built), []);
  assert.deepEqual(vanaInapplicableFor(undefined, `${built} AS-48a`), []);
  assert.deepEqual(vanaInapplicableFor(INAPPLICABILITY_EVIDENCE_PACKAGES_TREE, `${built} AS-48a`), vanaInapplicableFor(INAPPLICABILITY_EVIDENCE_PACKAGES_TREE));
});

const ENV = {
  PDPP_VANA_BASE_URL: "http://127.0.0.1:8420",
  PDPP_VANA_TARGET_VERSION: "abc123",
  PDPP_VANA_OWNER_TOKEN: "owner",
  PDPP_VANA_OPERATOR_TOKEN: "operator",
  PDPP_VANA_BLOB_ID: "blob",
  PDPP_VANA_OUT_OF_GRANT_BLOB_ID: "other",
  PDPP_VANA_BLOB_SHA256: "0".repeat(64),
  PDPP_VANA_BLOB_SIZE: "1",
  PDPP_VANA_DISPOSABLE_INSTANCE: "disposable-instance",
};
const declared = (extra: NodeJS.ProcessEnv) =>
  new Set(createVanaTarget(VANA_TARGET_CONFIG, { ...ENV, ...extra }).declarations?.inapplicable?.map(({ recordId }) => recordId));

test("the run reads the build's packages tree, so a kit-only commit keeps the rows and a product change drops them", () => {
  // The launcher exports the built worktree's commit and its packages tree; only the tree is what the rows cite.
  assert.ok(declared({ PDPP_VANA_TARGET_PACKAGES_TREE: INAPPLICABILITY_EVIDENCE_PACKAGES_TREE }).has("8.17-18"));
  assert.ok(
    declared({
      PDPP_VANA_TARGET_COMMIT: "f".repeat(40),
      PDPP_VANA_TARGET_PACKAGES_TREE: INAPPLICABILITY_EVIDENCE_PACKAGES_TREE,
    }).has("AS-48a")
  );
  assert.ok(!declared({ PDPP_VANA_TARGET_PACKAGES_TREE: "e".repeat(40) }).has("8.17-18"));
  assert.ok(!declared({ PDPP_VANA_TARGET_COMMIT: "f".repeat(40) }).has("8.17-18"));
  // Packet P3 and slice f32 keep no static row: 3.0-1 and 8.L2000b are settled by a signed declaration, a recorded reply, or Not run.
  for (const id of ["3.0-1", "8.L2000b"]) {
    assert.ok(!declared({ PDPP_VANA_TARGET_PACKAGES_TREE: INAPPLICABILITY_EVIDENCE_PACKAGES_TREE }).has(id), id);
  }
  assert.ok(
    declared({ PDPP_VANA_TARGET_PACKAGES_TREE: "e".repeat(40), PDPP_VANA_STATIC_ROWS_HOLD: `${"e".repeat(40)} 8.17-18` }).has("8.17-18")
  );
});

test("a server that retrieves no declaration is declared out of every retrieval duty, on the record's own condition", () => {
  const rows = new Map(vanaInapplicable.map((row) => [row.recordId, row]));
  for (const id of ["AS-48a", "AS-48b", "AS-48c", "AS-48d", "5.R942-1", "5.R942-2"]) {
    assert.deepEqual(rows.get(id)?.condition, { coreLine: 942, condition: "When retrieving a declaration" });
  }
  assert.equal(rows.get("5.R942-3b")?.condition.condition, "when any check fails");
  assert.equal(rows.get("5.R944-2")?.condition.coreLine, 944);
  assert.equal(rows.get("AS-48a")?.evidence.length, 7);
});

// Every optional-feature fact a signed declaration settles has no static row: a row would decide the record before the
// declaration (or before a measurement) could, on the kit's word.
test("no static row exists for a record a declaration settles or a case must measure", () => {
  const ids = new Set(vanaStaticRows.map(({ recordId }) => recordId));
  const SETTLED_OR_MEASURED = [
    "6.12-2", "7.5-1a", "7.5-1b", "7.5-1c", "7.5-1d", "7.5-1e", "7.5-1f", "7-1390-5", "7-1390-8", "7-1390-9", "7-1390-10", "7-1390-11",
    "AS-23a", "AS-23b", "AS-23c", "4.7-3", "8.2-4", "8.2-5", "8.2-6", "8.2-7", "8.2-8", "8.2-9", "8.2-10", "8.2-11", "7.23-36b",
    "RS-25b", "RS-25c", "8.L2373a", "8.L2374a", "8.12-34", "8.L2018c", "8.3-21", "7.15-4", "AS-18a",
    "7.3-9", "7.3-10", "AS-26", "S10-revocation-7",
  ];
  assert.deepEqual(SETTLED_OR_MEASURED.filter((id) => ids.has(id)), []);
});
