// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A server whose wall clock is moved (RS-3 clock rollback, D1a): the launcher's `clock` verb stops the server and starts it
// again under libfaketime at a running offset, and the foreground `up` loop must not end because of that stop.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const launch = readFileSync(new URL("../v3/launch", import.meta.url), "utf8");
const target = readFileSync(new URL("../scripts/vana-target.sh", import.meta.url), "utf8");

test("the launcher offers `clock` with --advance and --set-back, adds moves up, and refuses a host without libfaketime", () => {
  assert.match(launch, /--advance\)/);
  assert.match(launch, /--set-back\)/);
  assert.match(launch, /clock\)[\s\S]*not_offered "clock \(no libfaketime/);
  assert.match(launch, /offset=\$\(\(offset - clock_seconds\)\)/);
});

test("the restart carries the offset to libfaketime and leaves the monotonic clock alone", () => {
  assert.match(launch, /PDPP_VANA_FAKETIME_OFFSET="\$offset" .*reboot/);
  assert.match(target, /FAKETIME_DONT_FAKE_MONOTONIC=1/);
});

test("`up` waits through the stop of a clock move and follows the new pid", () => {
  assert.match(launch, /clock-moving/);
  assert.match(launch, /next="\$\(cat -- "\$PDPP_VANA_STATE_DIR\/server\.pid"/);
});

test("the tokens of the new boot go to the env file", () => {
  assert.match(launch, /d\[n\] = os\.environ\[n\]/);
});
