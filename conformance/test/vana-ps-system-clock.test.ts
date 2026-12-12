// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import test from "node:test";
import { restoreSystemClock, SYSTEM_CLOCK_CONTROL_MARKER, systemClockControl } from "../src/vana-ps-system-clock.ts";

test("the system clock control is offered only on a machine the operator marked as throwaway", { skip: existsSync(SYSTEM_CLOCK_CONTROL_MARKER) }, async () => {
  assert.equal(systemClockControl("http://127.0.0.1:1"), undefined);
  // Nothing was set back, so restoring changes nothing and needs no privilege.
  await restoreSystemClock();
});
