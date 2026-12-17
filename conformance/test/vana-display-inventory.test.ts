// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { type DisplayInventoryReading, finalPageInventoryOf, inventoryDigest, readDisplayInventories } from "../src/vana-display-inventory.ts";
import { readingSubject } from "../src/vana-page-readings.ts";

const page = (label: string, handle = "0xabcdef0123456789") =>
  `<h1>Fixture Reader wants your data</h1><section data-category="data"><h2>Data requested</h2><p>${label}</p><p>Accounts: selection:${handle}</p></section>`;

const reading = (html: string, over: Partial<DisplayInventoryReading> = {}): DisplayInventoryReading => ({
  textSha256: inventoryDigest(readingSubject("declaration-text-beyond-name", html, "Fixture Reader") as string),
  complete: true,
  values: [{ member: "streams[items].display.label", kind: "stream-label", stream: "items", language: null, text: "Records" }],
  reader: "a reader separate from the kit",
  readAt: "2026-12-14T00:00:00Z",
  reasoning: "test",
  ...over,
});

test("an inventory is found only for the exact page text, and its page digest is the captured page's", () => {
  const html = page("Records");
  const found = finalPageInventoryOf(html, "Fixture Reader", "rev-1", [reading(html)]);
  assert.equal(found?.provenance, "independent-final-owner-page");
  assert.equal(found?.complete, true);
  assert.equal(found?.revision, "rev-1");
  assert.equal(found?.htmlSha256, createHash("sha256").update(html, "utf8").digest("hex"));
  // The values that change between runs are masked, so the same page under another handle is the same page.
  assert.ok(finalPageInventoryOf(page("Records", "0x1111111111111111"), "Fixture Reader", "rev-2", [reading(html)]));
  // One character of difference finds nothing: the reader did not see that page.
  assert.equal(finalPageInventoryOf(page("Records!"), "Fixture Reader", "rev-1", [reading(html)]), null);
});

test("a missing, incomplete or self-disagreeing record finds no inventory", () => {
  const html = page("Records");
  assert.equal(finalPageInventoryOf(html, "Fixture Reader", "rev-1", []), null);
  assert.equal(finalPageInventoryOf(html, "Fixture Reader", "rev-1", [reading(html, { complete: false })]), null);
  const other = reading(html, { values: [{ member: "streams[items].display.detail", kind: "other", stream: "items", language: null, text: "Entries" }] });
  assert.equal(finalPageInventoryOf(html, "Fixture Reader", "rev-1", [reading(html), other]), null);
  assert.equal(finalPageInventoryOf(undefined, "Fixture Reader", "rev-1", [reading(html)]), null);
  assert.equal(finalPageInventoryOf(html, "Fixture Reader", undefined, [reading(html)]), null);
});

test("the recorded file is well formed: every entry is complete, bounded and names its reader", () => {
  for (const entry of readDisplayInventories()) {
    assert.match(entry.textSha256, /^[0-9a-f]{64}$/u);
    assert.equal(entry.complete, true);
    assert.ok(entry.values.length > 0);
    assert.ok(entry.reader.length > 0);
  }
});
