// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { SELECTION_FIXTURE as FIXTURE } from "@pdpp/conformance-suite";
import {
  VANA_SELECTION_CURSOR_ONLY, VANA_SELECTION_STREAMS, vanaSelectionDeclaration, vanaSelectionScopes, vanaSelectionSeedRecords, vanaSelectionTimeType,
} from "../src/vana-ps-selection.ts";

test("the cursor-only selection fixture declares and seeds a cursor without a consent-time field", () => {
  const { stream, field } = VANA_SELECTION_CURSOR_ONLY;
  const declaration = vanaSelectionDeclaration();
  assert.ok(Array.isArray(declaration.streams));
  const declared = declaration.streams.find((entry) => entry.name === stream);
  assert.ok(declared);
  assert.equal(declared.cursor_field, field);
  assert.equal(Object.hasOwn(declared, "consent_time_field"), false);
  assert.equal(vanaSelectionTimeType(stream, field), undefined);
  assert.ok(vanaSelectionScopes().some((scope) => scope.endsWith(`.${stream}`)));
  const fixture = VANA_SELECTION_STREAMS.find((entry) => entry.name === stream);
  assert.ok(fixture);
  const rows = vanaSelectionSeedRecords(fixture);
  assert.equal(rows.length, 3);
  assert.equal(new Set(rows.map((row) => row[FIXTURE.floor])).size, 3);
  assert.ok(rows.every((row) => Number.isFinite(Date.parse(String(row[field])))));
  const existing = VANA_SELECTION_STREAMS.find((entry) => entry.name === FIXTURE.stream);
  assert.ok(existing);
  assert.equal(vanaSelectionSeedRecords(existing).length, 1);
});
