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
