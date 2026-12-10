// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_NAMES, resourceData } from "@pdpp/conformance-suite";
import { seededKey, vanaInternalSubjectId, vanaOwnerExportRecords } from "../src/vana-ps-subject-fixtures.ts";

const primary = DEFAULT_NAMES.streams.primary;

test("single-placement acknowledged ids are supplied; incomplete evidence is undefined, never empty", () => {
  const { cast } = resourceData();
  const stored = [cast.instances.first, cast.instances.second];
  const place = (id: string, instance_id: string) => ({ stream: primary, instance_id, id });
  const records = [place(cast.records.blobbed, stored[0]!), place(cast.records.secondOnly, stored[1]!)];
  const all = new Set(records.map(seededKey));
  assert.deepEqual(vanaOwnerExportRecords(cast, stored, records, all), {
    [primary]: [cast.records.blobbed, cast.records.secondOnly],
  });
  // One wanted id not acknowledged: the whole member is unavailable, never a partial witness list.
  const onlyBlobbed = new Set([seededKey(records[0]!)]);
  assert.equal(vanaOwnerExportRecords(cast, stored, records, onlyBlobbed), undefined);
  // Nothing acknowledged, or nothing placed in a stored instance: unavailable, not an empty map.
  assert.equal(vanaOwnerExportRecords(cast, stored, records, new Set()), undefined);
  assert.equal(vanaOwnerExportRecords(cast, [], records, all), undefined);
});

test("an id placed in two stored instances omits the whole member because bare-id matching cannot tell the placements apart", () => {
  const { cast } = resourceData();
  const stored = [cast.instances.first, cast.instances.second];
  const place = (id: string, instance_id: string) => ({ stream: primary, instance_id, id });
  const records = [
    place(cast.records.blobbed, stored[0]!),
    place(cast.records.blobbed, stored[1]!),
    place(cast.records.secondOnly, stored[1]!),
  ];
  const all = new Set(records.map(seededKey));
  assert.equal(vanaOwnerExportRecords(cast, stored, records, all), undefined);
  const bothRepeated = [...records, place(cast.records.secondOnly, stored[0]!)];
  assert.equal(vanaOwnerExportRecords(cast, stored, bothRepeated, new Set(bothRepeated.map(seededKey))), undefined);
  // A placement outside the stored instances does not count as a second placement.
  const outside = [
    place(cast.records.blobbed, stored[0]!),
    place(cast.records.blobbed, cast.instances.absent),
    place(cast.records.secondOnly, stored[1]!),
  ];
  assert.deepEqual(vanaOwnerExportRecords(cast, stored, outside, new Set(outside.map(seededKey))), {
    [primary]: [cast.records.blobbed, cast.records.secondOnly],
  });
});

test("the seeded default cast places each named record once, so the member is supplied", () => {
  const { cast, initialRecords } = resourceData();
  const stored = [cast.instances.first, cast.instances.second];
  const records = initialRecords();
  const result = vanaOwnerExportRecords(cast, stored, records, new Set(records.map(seededKey)));
  assert.deepEqual(result, { [primary]: [cast.records.blobbed, cast.records.secondOnly] });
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
