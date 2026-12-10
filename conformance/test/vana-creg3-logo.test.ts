// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { connect } from "node:net";
import test from "node:test";
import { startLogoHostRecorder } from "../src/vana-creg3-logo.ts";

test("the logo host recorder names an https loopback origin and counts each connection to it", async () => {
  const recorder = startLogoHostRecorder();
  try {
    const origin = new URL(await recorder.origin());
    assert.equal(origin.protocol, "https:");
    assert.equal(origin.hostname, "127.0.0.1");
    assert.equal(recorder.hits(), 0);
    for (let n = 1; n <= 2; n += 1) {
      // biome-ignore lint/performance/noAwaitInLoops: connections are counted one at a time.
      await new Promise<void>((resolve) => {
        const socket = connect(Number(origin.port), "127.0.0.1", () => socket.end());
        socket.on("close", () => resolve());
        socket.on("error", () => resolve());
      });
      assert.equal(recorder.hits(), n);
    }
  } finally {
    await recorder.close();
  }
});

test("a fetch from the run to the https loopback origin registers as one counted connection, then the log keeps it", async () => {
  const recorder = startLogoHostRecorder();
  try {
    const origin = await recorder.origin();
    assert.equal(recorder.hits(), 0);
    const control = await recorder.control();
    assert.equal(control.hits, 1);
    assert.equal(recorder.hits(), 1);
    assert.equal(recorder.connections().length, 1);
    assert.ok(Date.parse(control.at) >= Date.parse(recorder.startedAt() ?? ""));
    assert.ok(origin.startsWith("https://127.0.0.1:"));
  } finally {
    await recorder.close();
  }
});
