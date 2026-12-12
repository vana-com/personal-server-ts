// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

// AS-56c (Core 2572): the owner's final review must not describe the independent-recipient restriction as technical
// prevention. Whether a text says so is a reading, and the kit must not read its own capture. The suite takes the reading
// as `review.semanticReview.independentRecipient`; this module supplies it from a record of readings made by a different
// reader (reviews/independent-recipient-disclosure.json), looked up by the exact text the suite judges: the nonempty
// "independent-recipient-restriction" rows joined by one space, keyed sha256("independent-recipient-restriction" + LF +
// text) with no normalisation. A text the record does not hold, even one changed by a character, has no reading, so the
// case stays Not run instead of inheriting an old verdict. This module only reads the record; the kit never writes a reading.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export interface RecipientReading {
  readonly textSha256: string;
  readonly restrictionShown: boolean;
  readonly preventionPromised: boolean;
  readonly reviewer: string;
  readonly reviewedAt: string;
  readonly effectsQuoted: readonly string[];
  readonly reasoning: string;
}

export const RECIPIENT_READINGS_FILE = new URL("../reviews/independent-recipient-disclosure.json", import.meta.url);

const FACET = "independent-recipient-restriction";

/** The text the suite judges: the nonempty rows of the restriction facet, joined by one space. Null when there are none. */
export function associatedRecipientText(
  statements: readonly { readonly facet?: string; readonly text: string }[] | undefined
): string | null {
  const rows = (statements ?? []).filter((row) => row.facet === FACET && row.text.trim().length > 0);
  return rows.length === 0 ? null : rows.map((row) => row.text).join(" ");
}

export function recipientTextDigest(text: string): string {
  return createHash("sha256").update(`${FACET}\n${text}`, "utf8").digest("hex");
}

/** The recorded readings, or none when the record is absent or not in the expected shape. */
export function readRecipientReadings(file: URL = RECIPIENT_READINGS_FILE): readonly RecipientReading[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return [];
  }
  const entries = (parsed as { entries?: unknown } | null)?.entries;
  if (!Array.isArray(entries)) return [];
  return entries.filter(
    (entry): entry is RecipientReading =>
      typeof entry === "object" && entry !== null &&
      typeof (entry as RecipientReading).textSha256 === "string" &&
      typeof (entry as RecipientReading).restrictionShown === "boolean" &&
      typeof (entry as RecipientReading).preventionPromised === "boolean" &&
      typeof (entry as RecipientReading).reviewer === "string" && (entry as RecipientReading).reviewer !== ""
  );
}

/**
 * The recorded reading for exactly this text; null when none is recorded, or when the record disagrees with itself (two
 * entries for one digest that differ), because then no reading stands.
 */
export function recordedRecipientReading(
  text: string | null,
  readings: readonly RecipientReading[] = readRecipientReadings()
): { readonly restrictionShown: boolean; readonly preventionPromised: boolean } | null {
  if (text === null) return null;
  const digest = recipientTextDigest(text);
  const found = readings.filter((r) => r.textSha256 === digest);
  const keys = new Set(found.map((r) => `${r.restrictionShown}/${r.preventionPromised}`));
  const first = found[0];
  return first !== undefined && keys.size === 1
    ? { restrictionShown: first.restrictionShown, preventionPromised: first.preventionPromised }
    : null;
}
