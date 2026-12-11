// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's answer to Core 2777: the suite accepts the captured document (digest, member, source) and reads "no security ending".

import assert from "node:assert/strict";
import { test } from "node:test";
import { parseApplicabilityDeclarations } from "@pdpp/conformance-suite";
import { VANA_SECURITY_ENDING } from "../src/vana-ps-security-ending.ts";

test("the suite parses the security-ending declaration and reads it as not supported", () => {
  const parsed = parseApplicabilityDeclarations({ securityEnding: VANA_SECURITY_ENDING });
  assert.equal(parsed.securityEnding?.supported, false);
  assert.equal(parsed.securityEnding?.observedSupported, false);
  assert.deepEqual(JSON.parse(VANA_SECURITY_ENDING.document), { "security-ending": false });
});
