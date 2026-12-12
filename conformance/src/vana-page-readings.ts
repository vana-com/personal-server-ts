// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

// Two rules about the final owner review are a person's reading of the page, not a difference between its elements:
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

export type PageReadingKind = "claim-register" | "data-container" | "policy-register";
type ReadingValue = "separate" | "enforcement" | "distinct" | "merged";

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

const SECTION_OF: Readonly<Record<PageReadingKind, string>> = {
  "claim-register": "client-claims",
  "data-container": "data",
  "policy-register": "policy",
};

const VALUES: Readonly<Record<PageReadingKind, readonly ReadingValue[]>> = {
  "claim-register": ["separate", "enforcement"],
  "data-container": ["distinct", "merged"],
  "policy-register": ["separate", "enforcement"],
};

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
function masked(text: string, requesterLabel: string | null | undefined): string {
  const named = requesterLabel ? text.split(requesterLabel).join("{requester}") : text;
  return named
    .replace(/0x[0-9a-fA-F]{8,}/gu, "{handle}")
    .replace(/\b\d{4}-\d{2}-\d{2}T[\d:.]+Z/gu, "{time}")
    .replace(/\bgrt_[0-9a-f]+/gu, "{grant}");
}

/**
 * What a reader is given for one kind: the order of the page's consent categories, then the text of the section the rule is
 * about. Undefined when the page has no such section (a page that shows no claims has no claim register to read).
 */
export function readingSubject(kind: PageReadingKind, html: string, requesterLabel?: string | null): string | undefined {
  const sections = [...html.matchAll(/<section\b[^>]*\bdata-category="(?<name>[^"]+)"[^>]*>(?<body>[\s\S]*?)<\/section>/gu)];
  const wanted = sections.find((section) => section.groups?.name === SECTION_OF[kind]);
  if (!wanted?.groups) return undefined;
  const order = sections.map((section) => section.groups?.name).join(",");
  return `categories: ${order}\n${SECTION_OF[kind]}: ${masked(visibleText(wanted.groups.body ?? ""), requesterLabel)}`;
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
      (row.kind === "claim-register" || row.kind === "data-container" || row.kind === "policy-register") &&
      typeof row.textSha256 === "string" &&
      typeof row.reading === "string" && VALUES[row.kind].includes(row.reading) &&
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
  if (register === undefined && container === undefined && policy === undefined) return undefined;
  return {
    ...(register === undefined ? {} : { claimRegister: register }),
    ...(container === undefined ? {} : { dataContainer: container }),
    ...(policy === undefined ? {} : { policyRegister: policy }),
  };
}
