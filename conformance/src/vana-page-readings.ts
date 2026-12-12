// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

// Some rules about owner pages are a person's reading of the page, not a difference between its elements. On the final review:
// whether the client's claims are shown apart from protocol-enforced terms (Core 1051), whether the data container is
// kept distinct from the other consent categories (Core 1069), and whether the structured policy declarations are kept
// apart from the protocol-enforced terms (Core 1069). The kit must not judge its own capture, so it holds no
// reading of its own. It holds a record of readings made by a different reader and looks one up by the exact text the
// reader was given: the section the rule is about, with the values that change on every run masked (the requester's name,
// connection handles, times, grant ids). A page whose section text differs by one character finds no reading and the
// record stays Not run. This module only reads the record; readings are written by the reader's side, never by the kit.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { AuthorizationReview } from "@pdpp/conformance-suite";

// A question about a whole owner page (other pages carry no category sections; a time label may sit anywhere on the review)
// is keyed by the whole page's visible text, masked the same way. Each kind names the one question its reader answers:
//   decommission-delete-warning  Core 2562 (AS-46b): the decommission page warns about each `delete` no client received.
//   relative-time-label          Core 2544 (AS-28b): every relative time label the review shows is one verified for its bounds.
//   history-unavailable-notice   Core 1826 (7.23-24): the owner is shown that the action is recorded and pending, and that no
//                                tokens, processing authority or positive assessments are issued for the affected grants meanwhile.
//   declaration-text-beyond-name Core 2550 (AS-34c): the final review shows declaration-authored text other than the
//                                source's display name (stream, field, preset or view labels and meanings).
//   identity-policy-claims       Core 2520 (AS-7a): the final review keeps requester identity metadata, the client's
//                                structured policy declarations and its claims apart from each other.
//   ending-reason-shown          Core 1572 (7.15-4): the owner's grants page entry for a grant the AS ended shows that
//                                access ended and why. Its subject is the one entry, not the whole page.
//   deletion-date-distinct       Core 1652 (C4.owner-deletion-date procedure review): the owner's grants page entry for a
//                                grant with an erasure instruction tells the date the client must stop using the data
//                                apart from the date it must be deleted by. Its subject is the one entry, dates masked.
export type PageReadingKind =
  | "claim-register"
  | "data-container"
  | "policy-register"
  | "decommission-delete-warning"
  | "relative-time-label"
  | "history-unavailable-notice"
  | "declaration-text-beyond-name"
  | "identity-policy-claims"
  | "ending-reason-shown"
  | "deletion-date-distinct";

const VALUES = {
  "claim-register": ["separate", "enforcement"],
  "data-container": ["distinct", "merged"],
  "policy-register": ["separate", "enforcement"],
  "decommission-delete-warning": ["warned", "missing"],
  "relative-time-label": ["verified-only", "unverified"],
  "history-unavailable-notice": ["complete", "incomplete"],
  "declaration-text-beyond-name": ["name-only", "more-shown"],
  "identity-policy-claims": ["distinct", "merged"],
  "ending-reason-shown": ["shown", "missing"],
  "deletion-date-distinct": ["distinct", "merged"],
} as const satisfies Readonly<Record<PageReadingKind, readonly string[]>>;
export type ReadingValue = (typeof VALUES)[PageReadingKind][number];

export interface PageReading {
  readonly kind: PageReadingKind;
  readonly textSha256: string;
  readonly reading: ReadingValue;
  readonly reader: string;
  readonly readAt: string;
  readonly quoted: readonly string[];
  readonly reasoning: string;
}

export const PAGE_READINGS_FILE = new URL("../reviews/page-readings.json", import.meta.url);

/** The final-review section a kind is about; null when the reader is given the whole page. */
const SECTION_OF: Readonly<Record<PageReadingKind, string | null>> = {
  "claim-register": "client-claims",
  "data-container": "data",
  "policy-register": "policy",
  "decommission-delete-warning": null,
  "relative-time-label": null,
  "history-unavailable-notice": null,
  "declaration-text-beyond-name": null,
  "identity-policy-claims": null,
  "ending-reason-shown": null,
  "deletion-date-distinct": null,
};

/**
 * Kinds whose subject masks plain dates and clock times too, because the dates in it move on every run (an entry's
 * "stop using by" and "deleted by" days). Per kind, so no digest already recorded for another kind moves.
 */
const DATE_MASKED: ReadonlySet<PageReadingKind> = new Set(["deletion-date-distinct"]);
const MONTH = "(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*";
const MONTH_DATE = new RegExp(`\\b${MONTH}\\.? \\d{1,2}(?:, \\d{4})?\\b|\\b\\d{1,2} ${MONTH} \\d{4}\\b`, "gu");

const isKind = (value: unknown): value is PageReadingKind => typeof value === "string" && Object.hasOwn(VALUES, value);

function visibleText(html: string): string {
  return html
    .replace(/<(?:script|style)\b[\s\S]*?<\/(?:script|style)>/gu, " ")
    .replace(/<[^>]*>/gu, " ")
    .replace(/&amp;/gu, "&")
    .replace(/&lt;/gu, "<")
    .replace(/&gt;/gu, ">")
    .replace(/&quot;/gu, '"')
    .replace(/&#39;|&apos;/gu, "'")
    .replace(/\s+/gu, " ")
    .trim();
}

/** The values that differ between runs of the same page, replaced by a name for what they are. */
function masked(text: string, requesterLabel: string | null | undefined, dates = false): string {
  const named = requesterLabel ? text.split(requesterLabel).join("{requester}") : text;
  const timed = named.replace(/0x[0-9a-fA-F]{8,}/gu, "{handle}").replace(/\b\d{4}-\d{2}-\d{2}T[\d:.]+Z/gu, "{time}");
  const dated = dates
    ? timed
        .replace(/\b\d{4}-\d{2}-\d{2}\b/gu, "{date}")
        .replace(MONTH_DATE, "{date}")
        .replace(/\b\d{1,2}:\d{2}(?::\d{2})?(?: ?[AP]M)?\b/gu, "{time}")
    : timed;
  return dated.replace(/\bgrt_[0-9a-f]+/gu, "{grant}");
}

/**
 * What a reader is given for one kind: the order of the page's consent categories, then the text of the section the rule is
 * about. Undefined when the page has no such section (a page that shows no claims has no claim register to read).
 */
export function readingSubject(kind: PageReadingKind, html: string, requesterLabel?: string | null): string | undefined {
  const section = SECTION_OF[kind];
  if (section === null) {
    const text = masked(visibleText(html), requesterLabel, DATE_MASKED.has(kind));
    return text === "" ? undefined : `page: ${text}`;
  }
  const sections = [...html.matchAll(/<section\b[^>]*\bdata-category="(?<name>[^"]+)"[^>]*>(?<body>[\s\S]*?)<\/section>/gu)];
  const wanted = sections.find((found) => found.groups?.name === section);
  if (!wanted?.groups) return undefined;
  const order = sections.map((section) => section.groups?.name).join(",");
  return `categories: ${order}\n${section}: ${masked(visibleText(wanted.groups.body ?? ""), requesterLabel)}`;
}

export function readingDigest(kind: PageReadingKind, subject: string): string {
  return createHash("sha256").update(`${kind}\n${subject}`, "utf8").digest("hex");
}

/** The recorded readings, or none when the record is absent or not in the expected shape. */
export function readPageReadings(file: URL = PAGE_READINGS_FILE): readonly PageReading[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return [];
  }
  const entries = (parsed as { entries?: unknown } | null)?.entries;
  if (!Array.isArray(entries)) return [];
  return entries.filter((entry): entry is PageReading => {
    const row = entry as Partial<PageReading> | null;
    return (
      typeof row === "object" && row !== null &&
      isKind(row.kind) &&
      typeof row.textSha256 === "string" &&
      typeof row.reading === "string" && (VALUES[row.kind] as readonly string[]).includes(row.reading) &&
      typeof row.reader === "string" && row.reader !== ""
    );
  });
}

/** The recorded reading for exactly this text; null when none is recorded, or when the record disagrees with itself. */
export function recordedReading(
  kind: PageReadingKind,
  subject: string,
  readings: readonly PageReading[] = readPageReadings()
): ReadingValue | null {
  const digest = readingDigest(kind, subject);
  const found = new Set(readings.filter((row) => row.kind === kind && row.textSha256 === digest).map((row) => row.reading));
  return found.size === 1 ? ([...found][0] ?? null) : null;
}

/** The readings of one captured final review, in the shape the suite reads; undefined when none is recorded. */
export function semanticReviewOf(
  html: string,
  requesterLabel: string | null | undefined,
  readings: readonly PageReading[] = readPageReadings()
): NonNullable<AuthorizationReview["semanticReview"]> | undefined {
  const register = (() => {
    const subject = readingSubject("claim-register", html, requesterLabel);
    const value = subject === undefined ? null : recordedReading("claim-register", subject, readings);
    return value === "separate" || value === "enforcement" ? value : undefined;
  })();
  const container = (() => {
    const subject = readingSubject("data-container", html, requesterLabel);
    const value = subject === undefined ? null : recordedReading("data-container", subject, readings);
    return value === "distinct" || value === "merged" ? value : undefined;
  })();
  const policy = (() => {
    const subject = readingSubject("policy-register", html, requesterLabel);
    const value = subject === undefined ? null : recordedReading("policy-register", subject, readings);
    return value === "separate" || value === "enforcement" ? value : undefined;
  })();
  const declarationText = pageReadingOf("declaration-text-beyond-name", html, requesterLabel, readings) ?? undefined;
  const identityPolicyClaims = pageReadingOf("identity-policy-claims", html, requesterLabel, readings) ?? undefined;
  if ([register, container, policy, declarationText, identityPolicyClaims].every((value) => value === undefined)) return undefined;
  return {
    ...(register === undefined ? {} : { claimRegister: register }),
    ...(container === undefined ? {} : { dataContainer: container }),
    ...(policy === undefined ? {} : { policyRegister: policy }),
    ...(declarationText === undefined ? {} : { declarationText }),
    ...(identityPolicyClaims === undefined ? {} : { identityPolicyClaims }),
  };
}

/**
 * The recorded reading of one captured owner page for one kind; null when the page has nothing for that kind to read or no
 * reading of its exact text is recorded. A case that binds to a kind treats null as Not run, never as a pass.
 */
export function pageReadingOf<K extends PageReadingKind>(
  kind: K,
  html: string,
  requesterLabel?: string | null,
  readings: readonly PageReading[] = readPageReadings()
): (typeof VALUES)[K][number] | null {
  const subject = readingSubject(kind, html, requesterLabel);
  return subject === undefined ? null : (recordedReading(kind, subject, readings) as (typeof VALUES)[K][number] | null);
}

type SemanticReview = NonNullable<AuthorizationReview["semanticReview"]>;

/** The page's section readings and AS-56c's recipient reading in one semanticReview; neither replaces the other. */
export function withRecipientReading(
  page: SemanticReview | undefined,
  recipient: SemanticReview["independentRecipient"] | undefined
): SemanticReview | undefined {
  if (!recipient) return page;
  return { ...page, independentRecipient: recipient };
}
