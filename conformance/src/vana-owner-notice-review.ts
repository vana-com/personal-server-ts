// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

// The suite asks the target for an INDEPENDENT review of the exact words the owner's delete choice showed
// (LifecycleErasureEvidence.reviewOwnerDeleteNotice, Core 1652): its own check looks for Core's wording and leaves
// other wording Not run. The kit must not judge its own capture, so it holds no check of its own. It holds a record
// of reviews made by a different reader and looks a review up by the exact text: sha256(renderedText), with no
// normalisation. A text the record does not hold, even one changed by a single character, answers null, so the case
// stays Not run instead of inheriting an old verdict. This module only reads the record; the verdicts are written by
// the reviewer's side, never by the kit.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export interface OwnerNoticeReview {
  readonly textSha256: string;
  readonly verdict: boolean;
  readonly reviewer: string;
  readonly reviewedAt: string;
  /** Core 1652's required statements, each with the sentence the reviewer found for it, or MISSING. */
  readonly itemsQuoted: Readonly<Record<string, string>>;
  readonly reasoning: string;
}

export const OWNER_NOTICE_REVIEWS_FILE = new URL("../reviews/owner-delete-notice.json", import.meta.url);

/** The digest a review is keyed by: the owner-visible text exactly as the case reads it. */
export function ownerNoticeTextDigest(renderedText: string): string {
  return createHash("sha256").update(renderedText, "utf8").digest("hex");
}

/** The recorded reviews, or none when the record is absent or not in the expected shape. */
export function readOwnerNoticeReviews(file: URL = OWNER_NOTICE_REVIEWS_FILE): readonly OwnerNoticeReview[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return [];
  }
  const entries = (parsed as { entries?: unknown } | null)?.entries;
  if (!Array.isArray(entries)) return [];
  return entries.filter(
    (entry): entry is OwnerNoticeReview =>
      typeof entry === "object" && entry !== null &&
      typeof (entry as OwnerNoticeReview).textSha256 === "string" &&
      typeof (entry as OwnerNoticeReview).verdict === "boolean" &&
      typeof (entry as OwnerNoticeReview).reviewer === "string" && (entry as OwnerNoticeReview).reviewer !== ""
  );
}

/**
 * The recorded verdict for exactly this text; null when none is recorded, or when the record disagrees with itself
 * (two entries for one digest with different verdicts), because then no review stands.
 */
export function recordedOwnerNoticeVerdict(
  renderedText: string,
  reviews: readonly OwnerNoticeReview[] = readOwnerNoticeReviews()
): boolean | null {
  const digest = ownerNoticeTextDigest(renderedText);
  const verdicts = new Set(reviews.filter((r) => r.textSha256 === digest).map((r) => r.verdict));
  return verdicts.size === 1 ? [...verdicts][0] ?? null : null;
}

/** The reading the suite accepts: the verdict, the digest of the exact text read, and the independent reader. */
export interface OwnerNoticeReading {
  readonly verdict: boolean;
  readonly textSha256: string;
  readonly reviewer: string;
}

/**
 * The recorded reading for exactly this text, with the reader named, or null when none stands (no entry, or entries that
 * disagree). The suite checks the digest and that the reader is not the kit author; the kit never supplies a bare verdict.
 */
export function recordedOwnerNoticeReading(
  renderedText: string,
  reviews: readonly OwnerNoticeReview[] = readOwnerNoticeReviews()
): OwnerNoticeReading | null {
  const verdict = recordedOwnerNoticeVerdict(renderedText, reviews);
  if (verdict === null) return null;
  const textSha256 = ownerNoticeTextDigest(renderedText);
  const reviewer = reviews.find((r) => r.textSha256 === textSha256)?.reviewer;
  return reviewer ? { verdict, textSha256, reviewer } : null;
}

export const vanaOwnerNoticeReview = {
  reviewOwnerDeleteNotice: (_grantId: string, renderedText: string): Promise<OwnerNoticeReading | null> =>
    Promise.resolve(recordedOwnerNoticeReading(renderedText)),
} as const;
