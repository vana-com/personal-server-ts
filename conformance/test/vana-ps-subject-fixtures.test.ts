// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_NAMES, resourceData } from "@pdpp/conformance-suite";
import { vanaInternalSubjectId, vanaOwnerExportRecords } from "../src/vana-ps-subject-fixtures.ts";

const ADDRESS = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";

test("the internal subject is the launcher's owner address, lowercase, only with the launcher's key", () => {
  assert.equal(vanaInternalSubjectId({ PDPP_VANA_OWNER_ADDRESS: ADDRESS, PDPP_VANA_OWNER_KEY: "0x01" }), ADDRESS.toLowerCase());
  assert.equal(vanaInternalSubjectId({ PDPP_VANA_OWNER_ADDRESS: ADDRESS }), undefined);
  assert.equal(vanaInternalSubjectId({ PDPP_VANA_OWNER_KEY: "0x01" }), undefined);
  assert.equal(vanaInternalSubjectId({ PDPP_VANA_OWNER_ADDRESS: "not-an-address", PDPP_VANA_OWNER_KEY: "0x01" }), undefined);
});

test("owner export records come from the seed cast, for the primary stream and stored instances only", () => {
  const { cast, initialRecords } = resourceData();
  const stored = [cast.instances.first, cast.instances.second];
  const out = vanaOwnerExportRecords(cast, stored, initialRecords());
  assert.deepEqual(out, { [DEFAULT_NAMES.streams.primary]: [cast.records.blobbed, cast.records.secondOnly] });
  assert.deepEqual(vanaOwnerExportRecords(cast, [], initialRecords()), {});
});
