// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A window opened by a hook that holds a request or keeps a code waiting keeps the owner's actions on their route until it is closed or lapses.

import assert from "node:assert/strict";
import test from "node:test";
import { openTimedWindow, timedWindowOpen } from "../src/vana-timed-window.ts";

test("a window is open until it is closed, and lapses by itself at its limit", () => {
  assert.equal(timedWindowOpen(), false);
  const close = openTimedWindow(1_000);
  assert.equal(timedWindowOpen(999), true);
  assert.equal(timedWindowOpen(1_000), false, "a window that has reached its limit is gone");
  const again = openTimedWindow(5_000);
  const other = openTimedWindow(5_000);
  again();
  assert.equal(timedWindowOpen(100), true, "one closed window leaves the other open");
  other();
  close();
  assert.equal(timedWindowOpen(100), false);
});
