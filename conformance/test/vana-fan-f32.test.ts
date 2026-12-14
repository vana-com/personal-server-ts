// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaF32Inapplicable } from "../src/vana-fan-f32.ts";

// Each record this slice once declared is now decided elsewhere: 8.L2373a by the signed `signed-blob-redirect` declaration,
// 8.L2374a by its own case (RS-1/get-blob-bytes), 8.12-34 is a permission no case measures. The kit states none of them.
test("f32 declares no record", () => {
  assert.deepEqual(vanaF32Inapplicable, []);
});
