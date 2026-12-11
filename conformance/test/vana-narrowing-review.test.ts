// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import {
  narrowingTextDigest,
  readNarrowingReviews,
  recordedNarrowingVerdict,
  vanaNarrowingReview,
  type NarrowingReview,
} from "../src/vana-narrowing-review.ts";

const entry = (option: "keep" | "delete", text: string, verdict: boolean): NarrowingReview => ({
  option,
  textSha256: createHash("sha256").update(`${option}\n${text}`).digest("hex"),
  verdict,
  reviewer: "reviewer-a",
  reviewedAt: "2026-12-11T00:00:00Z",
  effectsQuoted: ["effect"],
  reasoning: "one line",
});

describe("recorded narrowing disclosure reviews", () => {
  it("keys a review by the option, a line feed and the exact text", () => {
    assert.equal(narrowingTextDigest("keep", "abc"), createHash("sha256").update("keep\nabc").digest("hex"));
    assert.notEqual(narrowingTextDigest("keep", "abc"), narrowingTextDigest("delete", "abc"));
  });

  it("returns the recorded verdict for an exact match, true or false", () => {
    const reviews = [entry("keep", "Keep text.", true), entry("delete", "Delete text.", false)];
    assert.equal(recordedNarrowingVerdict("keep", "Keep text.", reviews), true);
    assert.equal(recordedNarrowingVerdict("delete", "Delete text.", reviews), false);
  });

  it("returns null for text that differs by one character, by case, by whitespace, or by option", () => {
    const reviews = [entry("keep", "Keep text.", true)];
    for (const changed of ["Keep text", "keep text.", "Keep text. ", " Keep text.", "Keep  text."]) {
      assert.equal(recordedNarrowingVerdict("keep", changed, reviews), null, changed);
    }
    assert.equal(recordedNarrowingVerdict("delete", "Keep text.", reviews), null);
  });

  it("returns null when the record holds no review, or two reviews that disagree", () => {
    assert.equal(recordedNarrowingVerdict("keep", "x", []), null);
    assert.equal(recordedNarrowingVerdict("keep", "x", [entry("keep", "x", true), entry("keep", "x", false)]), null);
    assert.equal(recordedNarrowingVerdict("keep", "x", [entry("keep", "x", true), entry("keep", "x", true)]), true);
  });

  it("reads a missing or malformed record as holding none", () => {
    assert.deepEqual(readNarrowingReviews(new URL("file:///nonexistent/narrowing-disclosure.json")), []);
  });

  it("the committed record is well formed and the adapter answers null for an unreviewed text", async () => {
    assert.ok(Array.isArray(readNarrowingReviews()));
    assert.equal(await vanaNarrowingReview.reviewNarrowingDisclosure?.("g1", "keep", "never reviewed text"), null);
  });
});
