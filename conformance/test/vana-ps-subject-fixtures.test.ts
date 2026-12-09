// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_NAMES, resourceData } from "@pdpp/conformance-suite";
import { seededKey, vanaInternalSubjectId, vanaOwnerExportRecords } from "../src/vana-ps-subject-fixtures.ts";

test("owner export records are supplied only when the product acknowledged every wanted record", () => {
  const { cast, initialRecords } = resourceData();
  const stored = [cast.instances.first, cast.instances.second];
  const records = initialRecords();
  const all = new Set(records.map(seededKey));
  assert.deepEqual(vanaOwnerExportRecords(cast, stored, records, all), {
    [DEFAULT_NAMES.streams.primary]: [cast.records.blobbed, cast.records.secondOnly],
  });
  // Nothing acknowledged, or one wanted record missing: no member, so the case stays Not run.
  assert.deepEqual(vanaOwnerExportRecords(cast, stored, records, new Set()), {});
  const wantedKey = records.find(({ id }) => id === cast.records.secondOnly)!;
  const missingOne = new Set([...all].filter((key) => key !== seededKey(wantedKey)));
  assert.deepEqual(vanaOwnerExportRecords(cast, stored, records, missingOne), {});
  assert.deepEqual(vanaOwnerExportRecords(cast, [], records, all), {});
});

test("the internal subject is the launcher-derived address, and absent without one", () => {
  const derived = `0x${"ab".repeat(20)}`;
  assert.equal(vanaInternalSubjectId(derived), derived);
  assert.equal(vanaInternalSubjectId(undefined), undefined);
  assert.equal(vanaInternalSubjectId(""), undefined);
  // Not the lowercased form the launcher writes: refuse rather than guess.
  assert.equal(vanaInternalSubjectId(derived.toUpperCase()), undefined);
  assert.equal(vanaInternalSubjectId("0x1234"), undefined);
});
