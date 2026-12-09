// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// What the owner's consent page says, read from the page. Pure functions over text the page rendered: no browser,
// no network. src/vana-ps-page.ts drives the browser and hands these functions the page's text.

import type { AuthorizationReviewTerms, DisclosureStatement } from "@pdpp/conformance-suite";

type DisclosureFacet = NonNullable<DisclosureStatement["facet"]>;

/** The owner's page reads these members of the review the server sent; everything it reads is plain text. */
export interface PageObservation {
  /** The page's own text for the access mode ("Ongoing access ...", "One-time access"), if shown. */
  readonly accessMode: string | null;
  /** The text the page shows for when access ends (an instant), or null when the page shows none. */
  readonly accessEnds: string | null;
  /** The first line under the stream summary, visible before any disclosure is opened. */
  readonly firstViewHeldDataLine: string | null;
  /** Each statement in the "After access ends" list, in page order. */
  readonly heldDataStatements: readonly string[];
  /** The `lang` of the document. */
  readonly language: string | null;
  /** The "Sharing with others" paragraph. */
  readonly onwardDisclosure: string | null;
  /** The purpose line, without the purpose code chip, and the chip. */
  readonly purpose: { readonly code: string | null; readonly text: string | null };
  readonly requesterName: string | null;
  /**
   * The source's name as the page shows it: its text, the `lang` the page gives it (the language the server chose for
   * the declaration's name) and whether its direction is isolated (`dir`). Null when the page shows no source name.
   */
  readonly sourceName: {
    readonly direction: string | null;
    readonly language: string | null;
    readonly text: string;
  } | null;
  /** The explanation the page gives for each stream's time bound, by stream. */
  readonly timeExplanations: Readonly<Record<string, string>>;
  /** The trust badge: its state and its text. */
  readonly trust: { readonly state: string | null; readonly text: string | null };
}

/**
 * The facet each rendered sentence states, read by what it says. A sentence that matches none has no facet. The
 * patterns are the wording Core's held-data and onward-disclosure duties call for (Core 6.R1286-1 to 6.R1299-1, AS-56),
 * one per facet, so a page that drops or rewords a duty leaves that facet unstated and the case reads it.
 */
const FACET_PATTERNS: readonly (readonly [DisclosureFacet, RegExp])[] = [
  ["keep-use-for-purpose", /\bmay keep using the data it received for the approved purpose, unless you ask for deletion/iu],
  ["retention-limit-bounds", /\bmay keep each record for at most\b.*\bthen must (?:delete|anonymi[sz]e)\b/iu],
  ["no-retention-limit", /\bstates no retention limit\b.*\bmay keep the data until\b/iu],
  ["owner-can-decline-unlimited", /\bcan decline a grant that states no retention limit\b/iu],
  ["deletion-any-time", /\bask for deletion at any time\b/iu],
  ["learns-on-answer", /\blearns of a deletion request\b.*\bonly when it next gets an answer\b/iu],
  ["attempt-not-answer", /\b(?:try|attempt) is not an answer\b/iu],
  ["not-running-does-not-check", /\bnot running does not check\b/iu],
  ["outage-keeps-indefinitely", /\bserver stops answering for good\b.*\bmay keep using the data\b/iu],
  ["erasure-scope", /\bA deletion covers all data\b/iu],
  ["offered-deletion-instruction", /\bIf the app offers deletion\b/iu],
  ["independent-recipient-restriction", /\bdoes not allow the app to give your data to an independent recipient\b/iu],
  ["processor-acting-for-client", /\bonly process the data for the (?:app|client)\b.*\bnot independent recipients\b/iu],
];

/** The sentences of a paragraph, each as the page wrote it. */
function sentences(paragraph: string): string[] {
  return paragraph
    .split(/(?<=[.!?])\s+(?=[A-Z])/u)
    .map((sentence) => sentence.trim())
    .filter(Boolean);
}

export function facetOf(sentence: string): DisclosureFacet | undefined {
  return FACET_PATTERNS.find(([, pattern]) => pattern.test(sentence))?.[0];
}

/** The statements the page rendered, each with the facet it states and the page's language. */
export function disclosureStatements(observed: PageObservation): DisclosureStatement[] {
  const language = observed.language;
  const rows = [
    ...observed.heldDataStatements,
    ...(observed.onwardDisclosure ? sentences(observed.onwardDisclosure) : []),
  ];
  return rows.map((text) => {
    const facet = facetOf(text);
    return { ...(facet ? { facet } : {}), language, text };
  });
}

/** "Ongoing access" is a continuous grant and "One-time access" a single-use one; any other text is not read. */
export function accessModeOf(text: string | null): "continuous" | "single_use" | null {
  if (text === null) {
    return null;
  }
  if (/^\s*ongoing access\b/iu.test(text)) {
    return "continuous";
  }
  if (/^\s*one-time access\b/iu.test(text)) {
    return "single_use";
  }
  return null;
}

/** The instant the page shows for the end of access, exactly as the page wrote it; null when it shows none. */
export function accessEndsAt(text: string | null): string | null {
  const match = text === null ? null : /(?<instant>\d{4}-\d{2}-\d{2}T[0-9:.]+Z)/u.exec(text);
  return match?.groups?.instant ?? null;
}

/**
 * The review terms the owner's page shows, laid over the terms the server's review model carries. A member the page
 * shows is read from the page; a member it does not show stays what the model said. Where the two differ, the
 * difference is returned so it is reported, not hidden.
 */
export function termsFromPage(
  model: AuthorizationReviewTerms,
  observed: PageObservation
): { readonly terms: AuthorizationReviewTerms; readonly differences: readonly string[] } {
  const differences: string[] = [];
  const mode = accessModeOf(observed.accessMode);
  if (mode !== null && mode !== model.accessMode) {
    differences.push(`access mode: page "${mode}", review model "${model.accessMode}"`);
  }
  const requesterLabel = observed.requesterName ?? undefined;
  if (requesterLabel !== undefined && model.requesterLabel !== undefined && requesterLabel !== model.requesterLabel) {
    differences.push(`requester: page "${requesterLabel}", review model "${String(model.requesterLabel)}"`);
  }
  const accessEnds = accessEndsAt(observed.accessEnds);
  if (accessEnds !== null && model.expiresAt !== undefined && accessEnds !== model.expiresAt) {
    differences.push(`expiry: page "${accessEnds}", review model "${String(model.expiresAt)}"`);
  }
  const purposeText = observed.purpose.text;
  if (purposeText !== null && model.purposeDescription !== undefined && purposeText !== model.purposeDescription) {
    differences.push(`purpose: page "${purposeText}", review model "${model.purposeDescription}"`);
  }
  const statements = disclosureStatements(observed);
  const timeTexts = Object.values(observed.timeExplanations);
  return {
    differences,
    terms: {
      ...model,
      accessMode: mode ?? model.accessMode,
      ...(requesterLabel === undefined ? {} : { requesterLabel }),
      // The trust badge: only a state other than "unverified" is a positive indicator.
      ...(observed.trust.state === null
        ? {}
        : { positiveTrustIndicator: observed.trust.state === "unverified" ? null : observed.trust.text }),
      // The declaration's name as the page shows it, with the language the page marks it with. Without a `lang` the page
      // did not say which version it shows, so no label is claimed.
      ...(observed.sourceName?.language
        ? {
            declarationLabel: {
              member: "display.name",
              language: observed.sourceName.language,
              text: observed.sourceName.text,
            },
          }
        : {}),
      ...(observed.purpose.code === null ? {} : { purposeCode: observed.purpose.code }),
      ...(purposeText === null ? {} : { purposeDescription: purposeText }),
      ...(accessEnds === null ? {} : { expiresAt: accessEnds }),
      // A page that renders no statement shows none: an empty list is an observed absence, not an unread page.
      disclosureStatements: statements,
      // A limit the page states shows the retention terms; no limit statement is a witnessed absence.
      ...(model.retention === undefined && statements.some(({ facet }) => facet === "no-retention-limit")
        ? { retention: null }
        : {}),
      ...(observed.language ? { timeExplanationLanguage: observed.language } : {}),
      // Absent after the disclosure is open is an observed absence.
      timeExplanation: timeTexts.length > 0 ? timeTexts.join(" ") : null,
    },
  };
}
