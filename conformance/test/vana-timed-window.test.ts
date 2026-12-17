// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A window opened by a hook that holds a request or keeps a code waiting keeps that server's owner actions on their route
// until it is closed or lapses.

import assert from "node:assert/strict";
import test from "node:test";
import { closeTimedWindows, openTimedWindow, timedWindowOpen } from "../src/vana-timed-window.ts";

const A = "http://127.0.0.1:1";
const B = "http://127.0.0.1:2";

test("a window is open until it is closed, and lapses by itself at its limit", () => {
  assert.equal(timedWindowOpen(A), false);
  const close = openTimedWindow(1_000, A);
  assert.equal(timedWindowOpen(A, 999), true);
  assert.equal(timedWindowOpen(A, 1_000), false, "a window that has reached its limit is gone");
  const again = openTimedWindow(5_000, A);
  const other = openTimedWindow(5_000, A);
  again();
  assert.equal(timedWindowOpen(A, 100), true, "one closed window leaves the other open");
  other();
  close();
  assert.equal(timedWindowOpen(A, 100), false);
});

test("a window belongs to its server: another server's endings are not kept on their route", () => {
  const close = openTimedWindow(5_000, A);
  assert.equal(timedWindowOpen(A, 100), true);
  assert.equal(timedWindowOpen(B, 100), false, "the other server's owner actions are not timed by it");
  close();
});

test("the teardown closes every window of its server and no other", () => {
  openTimedWindow(5_000, A);
  openTimedWindow(5_000, A);
  openTimedWindow(5_000, B);
  closeTimedWindows(A);
  assert.equal(timedWindowOpen(A, 100), false, "a hook that never closed its window leaves nothing behind");
  assert.equal(timedWindowOpen(B, 100), true);
  closeTimedWindows(B);
});

test("one server spelled two ways is one server, and a window is shared by the cases on it", () => {
  const close = openTimedWindow(5_000, "http://127.0.0.1:18421/");
  assert.equal(timedWindowOpen("http://localhost:18421", 100), true, "the machine's own names are one host");
  assert.equal(timedWindowOpen("http://127.0.0.1:18421/some/path", 100), true, "a trailing slash or a path is not another server");
  assert.equal(timedWindowOpen("http://127.0.0.1:18422", 100), false, "another port is another server");
  assert.equal(timedWindowOpen("https://127.0.0.1:18421", 100), false, "another scheme is another server");
  closeTimedWindows("http://localhost:18421/");
  assert.equal(timedWindowOpen("http://127.0.0.1:18421", 100), false);
  close();
});
