import { createHash } from "node:crypto";

const KINDS = ["source-name", "stream-label", "field-label", "preset-label", "view-label", "meaning", "other"] as const;
type Kind = typeof KINDS[number];
type VisibleValue = {
  readonly kind: Kind;
  readonly member: string;
  readonly text: string;
  readonly tag: string;
  readonly stream?: string;
  readonly field?: string;
};

type Capture = {
  readonly html: string | undefined;
  /** The revision of the captured final owner page, recorded independently of the approval response. */
  readonly observedRevision: string | undefined;
  /** Admitted by the caller from an independently trusted renderer contract, never copied out of arbitrary HTML. */
  readonly inventoryAuthority: "complete-owner-page-renderer-v1" | null;
};

type FinalPage = {
  readonly provenance: "independent-final-owner-page";
  readonly complete: true;
  readonly revision: string;
  readonly htmlSha256: string;
  readonly values: readonly VisibleValue[];
};

const OPEN = /^<!doctype html>[ \t\r\n]*<html>[ \t\r\n]*<body>[ \t\r\n]*<main data-pdpp-declaration-inventory="complete-v1" data-review-revision="([A-Za-z0-9_.:-]{1,128})" data-row-count="([1-9][0-9]{0,2})">/u;
const CLOSE = /^[ \t\r\n]*<\/main>[ \t\r\n]*<\/body>[ \t\r\n]*<\/html>[ \t\r\n]*$/u;
const ENTITIES: Readonly<Record<string, string>> = {
  "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": "\"", "&apos;": "'", "&nbsp;": "\u00a0",
};

function isKind(value: string): value is Kind {
  return (KINDS as readonly string[]).includes(value);
}

function plainText(raw: string): string | null {
  // V1 is a closed, plain-text serializer, not a browser or general HTML parser.
  // Reject unsupported entities, controls, and ambiguous HTML whitespace rather than approximating visible text.
  if (raw.length > 8192 || /[\u0000-\u001f\u007f-\u009f]/u.test(raw) || /(^ | $| {2,})/u.test(raw)) return null;
  let complete = true;
  const text = raw.replace(/&(?:[A-Za-z][A-Za-z0-9]{0,15};)?/gu, (entity) => {
    const decoded = ENTITIES[entity];
    if (decoded !== undefined) return decoded;
    complete = false;
    return "";
  });
  return complete && text.trim().length > 0 ? text : null;
}

/**
 * Read the exact captured HTML for one approval. V1 accepts only a reviewed renderer's closed inventory grammar:
 * every visible value is one plain-text span, and the whole document must match the declared count. Other markup,
 * a bare completeness claim, an unmarked value, or a nonmatching revision is unobserved. The current generic
 * owner-page capture has no admitted V1 inventory contract; do not mint the marker from an approval or declaration.
 */
export function readAs34cFinalOwnerPage(
  capture: Capture | null | undefined,
  approvedReviewRevision: string | null | undefined,
): FinalPage | null {
  if (capture?.inventoryAuthority !== "complete-owner-page-renderer-v1" || !approvedReviewRevision) return null;
  const { html, observedRevision } = capture;
  if (observedRevision !== approvedReviewRevision || typeof html !== "string" || html.length > 256 * 1024) return null;
  if (Buffer.byteLength(html, "utf8") > 256 * 1024 || /[\u0000\uD800-\uDFFF]/u.test(html)) return null;
  const envelope = OPEN.exec(html);
  if (!envelope || envelope[1] !== observedRevision) return null;
  const count = Number(envelope[2]);
  if (!Number.isInteger(count) || count > 256) return null;

  // Attribute order, scopes and tags are part of this narrow serialization. No hidden/nested elements are admitted.
  const row = /[ \t\r\n]*<span data-decl-kind="([a-z-]{1,24})" data-decl-member="([A-Za-z0-9_.:\[\]-]{1,160})" lang="([A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8}){0,7})"(?: data-decl-stream="([A-Za-z0-9_.:-]{1,128})")?(?: data-decl-field="([A-Za-z0-9_.:-]{1,128})")?>([^<>]*)<\/span>/uy;
  row.lastIndex = envelope[0].length;
  const values: VisibleValue[] = [];
  const seen = new Set<string>();
  let sourceNames = 0;
  for (let i = 0; i < count; i += 1) {
    const match = row.exec(html);
    if (!match) return null;
    const [, kind, member, tag, stream, field, raw] = match;
    if (!kind || !isKind(kind) || !member || !tag || raw === undefined) return null;
    if (field !== undefined && stream === undefined) return null;
    if (kind === "source-name") {
      if (member !== "display.name" || stream !== undefined || field !== undefined) return null;
      sourceNames += 1;
    }
    if (kind === "stream-label" && (stream === undefined || field !== undefined)) return null;
    if (kind === "field-label" && (stream === undefined || field === undefined)) return null;
    const locator = JSON.stringify([member, stream ?? null, field ?? null]);
    const text = plainText(raw);
    if (seen.has(locator) || text === null) return null;
    seen.add(locator);
    values.push({ kind, member, tag, text, ...(stream === undefined ? {} : { stream }), ...(field === undefined ? {} : { field }) });
  }
  const remainder = html.slice(row.lastIndex);
  const end = CLOSE.exec(remainder);
  if (sourceNames !== 1 || end?.[0].length !== remainder.length) return null;
  return {
    provenance: "independent-final-owner-page",
    complete: true,
    revision: observedRevision,
    htmlSha256: createHash("sha256").update(html, "utf8").digest("hex"),
    values,
  };
}
