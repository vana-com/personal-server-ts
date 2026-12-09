// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { vanaFanF04 } from "../src/vana-fan-f04.ts";

test("declaredStreams names the streams of the launcher's declaration, and nothing without one", async () => {
  const dir = await mkdtemp(join(tmpdir(), "f04-"));
  try {
    const file = join(dir, "spotify.json");
    await writeFile(file, JSON.stringify({ streams: [{ name: "a" }, { name: "b" }, {}] }));
    assert.deepEqual(await vanaFanF04(file).declaredStreams(), ["a", "b"]);
    assert.equal(await vanaFanF04(undefined).declaredStreams(), null);
    assert.equal(await vanaFanF04(join(dir, "missing.json")).declaredStreams(), null);
  } finally {
    await rm(dir, { recursive: true });
  }
});
