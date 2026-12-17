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

test("declaredStreamFields gives each declared stream's permitted field set, schema-required names included", async () => {
  const dir = await mkdtemp(join(tmpdir(), "f04-fields-"));
  try {
    const file = join(dir, "spotify.json");
    await writeFile(
      file,
      JSON.stringify({
        streams: [
          { name: "artists", schema: { properties: { id: {}, name: {} }, required: ["id", "uri"] } },
          { name: "plays", schema: { properties: { played_at: {} } } },
        ],
      })
    );
    assert.deepEqual(await vanaFanF04(file).declaredStreamFields("handle"), [
      { name: "artists", fields: ["id", "name", "uri"] },
      { name: "plays", fields: ["played_at"] },
    ]);
    assert.equal(await vanaFanF04(undefined).declaredStreamFields("handle"), null);
    assert.equal(await vanaFanF04(join(dir, "missing.json")).declaredStreamFields("handle"), null);
  } finally {
    await rm(dir, { recursive: true });
  }
});

test("declaredStreamFields is null when a declared stream names no field, so the wildcard set is not invented", async () => {
  const dir = await mkdtemp(join(tmpdir(), "f04-nofields-"));
  try {
    const file = join(dir, "spotify.json");
    await writeFile(file, JSON.stringify({ streams: [{ name: "artists", schema: { properties: { id: {} } } }, { name: "bare" }] }));
    assert.equal(await vanaFanF04(file).declaredStreamFields("handle"), null);
    assert.deepEqual(await vanaFanF04(file).declaredStreams(), ["artists", "bare"]);
  } finally {
    await rm(dir, { recursive: true });
  }
});
