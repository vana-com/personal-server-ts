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
  assert.deepEqual(
    vanaInapplicableFor(INAPPLICABILITY_EVIDENCE_PACKAGES_TREE),
    vanaStaticRows.filter(({ recordId }) => !HELD_BACK_ROW_IDS.includes(recordId))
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
  assert.equal(rows[0]?.evidence.length, (vanaInapplicable.find(({ recordId }) => recordId === "AS-48a")?.evidence.length ?? 0) + 1);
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
  // Slice f32 and packet P3 rows cite product lines too, so they follow the same tree gate.
  assert.ok(declared({ PDPP_VANA_TARGET_PACKAGES_TREE: INAPPLICABILITY_EVIDENCE_PACKAGES_TREE }).has("8.12-34"));
  assert.ok(declared({ PDPP_VANA_TARGET_PACKAGES_TREE: INAPPLICABILITY_EVIDENCE_PACKAGES_TREE }).has("7.15-4"));
  assert.ok(!declared({ PDPP_VANA_TARGET_PACKAGES_TREE: "e".repeat(40) }).has("8.12-34"));
  assert.ok(!declared({ PDPP_VANA_TARGET_PACKAGES_TREE: "e".repeat(40) }).has("7.15-4"));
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
