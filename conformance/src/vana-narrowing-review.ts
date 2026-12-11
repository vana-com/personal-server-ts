// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

// The suite asks the target for an INDEPENDENT review of the exact words the owner was shown before confirming a
// narrowing, option "keep" or "delete" (AuthorizationFamily.reviewNarrowingDisclosure, Core 1530). The kit must not judge
// its own capture, so it holds no check of its own. It holds a record of reviews made by a different reader and looks a
// review up by the exact text: sha256(option + "\n" + renderedText), with no normalisation. A text the record does not
// hold, even one changed by a single character, answers null, so the case stays Not run instead of inheriting an old
// verdict. Each entry names the option, the digest, the verdict, the reviewer, when it was reviewed, the Core 1530
// effects the reviewer quoted, and one line of reasoning. This module only reads the record; the verdicts are written by
// the reviewer's side, never by the kit.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { AuthorizationFamily } from "@pdpp/conformance-suite";

export type NarrowingOption = "keep" | "delete";

export interface NarrowingReview {
  readonly option: NarrowingOption;
  readonly textSha256: string;
  readonly verdict: boolean;
  readonly reviewer: string;
  readonly reviewedAt: string;
  readonly effectsQuoted: readonly string[];
  readonly reasoning: string;
}

export const NARROWING_REVIEWS_FILE = new URL("../reviews/narrowing-disclosure.json", import.meta.url);

/** The digest a review is keyed by: the option, a line feed, then the owner-visible text exactly as captured. */
export function narrowingTextDigest(option: NarrowingOption, renderedText: string): string {
  return createHash("sha256").update(`${option}\n${renderedText}`, "utf8").digest("hex");
}

/** The recorded reviews, or none when the record is absent or not in the expected shape. */
export function readNarrowingReviews(file: URL = NARROWING_REVIEWS_FILE): readonly NarrowingReview[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return [];
  }
  const entries = (parsed as { entries?: unknown } | null)?.entries;
  if (!Array.isArray(entries)) return [];
  return entries.filter(
    (entry): entry is NarrowingReview =>
      typeof entry === "object" && entry !== null &&
      ((entry as NarrowingReview).option === "keep" || (entry as NarrowingReview).option === "delete") &&
      typeof (entry as NarrowingReview).textSha256 === "string" &&
      typeof (entry as NarrowingReview).verdict === "boolean" &&
      typeof (entry as NarrowingReview).reviewer === "string" && (entry as NarrowingReview).reviewer !== ""
  );
}

/**
 * The recorded verdict for exactly this text and option; null when none is recorded, or when the record disagrees with
 * itself (two entries for one digest with different verdicts), because then no review stands.
 */
export function recordedNarrowingVerdict(
  option: NarrowingOption,
  renderedText: string,
  reviews: readonly NarrowingReview[] = readNarrowingReviews()
): boolean | null {
  const digest = narrowingTextDigest(option, renderedText);
  const verdicts = new Set(reviews.filter((r) => r.option === option && r.textSha256 === digest).map((r) => r.verdict));
  return verdicts.size === 1 ? [...verdicts][0] ?? null : null;
}

export const vanaNarrowingReview: Pick<AuthorizationFamily, "reviewNarrowingDisclosure"> = {
  reviewNarrowingDisclosure: (_grantId, option, renderedText) =>
    Promise.resolve(recordedNarrowingVerdict(option, renderedText)),
};
