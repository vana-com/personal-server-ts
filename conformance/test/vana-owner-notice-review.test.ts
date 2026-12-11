// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ownerNoticeTextDigest,
  readOwnerNoticeReviews,
  recordedOwnerNoticeVerdict,
  type OwnerNoticeReview,
  vanaOwnerNoticeReview,
} from "../src/vana-owner-notice-review.ts";

const text = "The app must delete its copy. It learns of this when it asks the server.";
const entry = (renderedText: string, verdict: boolean, reviewer = "independent reader"): OwnerNoticeReview => ({
  textSha256: ownerNoticeTextDigest(renderedText),
  verdict,
  reviewer,
  reviewedAt: "2026-12-11T00:00:00Z",
  itemsQuoted: {},
  reasoning: "test",
});

test("a recorded review answers only for the exact text", () => {
  const reviews = [entry(text, true)];
  assert.equal(recordedOwnerNoticeVerdict(text, reviews), true);
  assert.equal(recordedOwnerNoticeVerdict(`${text} `, reviews), null);
  assert.equal(recordedOwnerNoticeVerdict(text.toLowerCase(), reviews), null);
});

test("a recorded rejection answers false", () => {
  assert.equal(recordedOwnerNoticeVerdict(text, [entry(text, false)]), false);
});

test("a record that disagrees with itself answers null", () => {
  assert.equal(recordedOwnerNoticeVerdict(text, [entry(text, true), entry(text, false)]), null);
});

test("the shipped record holds no unattributed verdict, and the kit target answers null for a text it does not hold", async () => {
  for (const review of readOwnerNoticeReviews()) assert.notEqual(review.reviewer, "");
  assert.equal(await vanaOwnerNoticeReview.reviewOwnerDeleteNotice("grant_x", "words nobody reviewed"), null);
});
