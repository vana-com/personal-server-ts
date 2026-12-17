// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaF32Inapplicable } from "../src/vana-fan-f32.ts";
import { vanaInapplicable, vanaStaticRows } from "../src/vana-ps-inapplicable.ts";
import { vanaP3Inapplicable } from "../src/vana-p3-inapplicable.ts";

// These rules used to be excused by a static row the kit wrote. A static row outranks the suite's own reading of a recorded
// reply and a signed declaration, so a row for any of them hides the result the report should show. Each now ends in a
// reply the suite read, a signed declaration tied to the tests that cite only the feature's records, or "not run".
const NO_STATIC_ROW = [
  // The suite reads the sampled replies: no evidence member, every token expires, a blob read answers 200 with no Location.
  "4.7-2",
  "4.7-4",
  "4.7-11",
  "4.7-24",
  "8.L2000b",
  "S10-token-security-8",
  "S10-token-security-9",
  "8.L2374a",
  "8.15-7",
  "8.15-8",
  "8.15-9",
  // A condition no reply shows: closed by the signed `evidence-profiles` and `live-passthrough` declarations, else not run.
  "4.7-8a",
  "4.7-8b",
  "4.7-25",
  "4.7-26",
  "4.7-27",
  "4.7-29a",
  "4.7-29b",
  "RS-28b",
  "3.0-1",
] as const;

test("no static row excuses a rule the suite reads from a reply or a signed declaration closes", () => {
  assert.deepEqual(vanaP3Inapplicable, []);
  const declared = new Set(vanaStaticRows.map(({ recordId }) => recordId));
  for (const id of NO_STATIC_ROW) {
    assert.equal(declared.has(id), false, `${id} still has a static row`);
  }
});

test("no record is declared twice across the kit's declarations", () => {
  const ids = [...vanaInapplicable, ...vanaF32Inapplicable, ...vanaP3Inapplicable].map(({ recordId }) => recordId);
  assert.equal(new Set(ids).size, ids.length);
});
