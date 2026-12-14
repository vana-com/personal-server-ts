/**
 * spec-core L1189 / Compound key encoding (Section 4): a compound key is the
 * RFC 8785 serialization of its component array; a simple key is the plain
 * string. This is the one place that decides whether a `resources` string is
 * a compound key and whether it is canonical. Request validation
 * (`public-validation.ts`) and the selection parser (`selection.ts`) both call
 * it, so neither can accept a spelling the other refuses.
 *
 * Whitespace before `[` is JSON-insignificant to `JSON.parse`, so a string
 * like ` ["a","b"]` parses fine. That is exactly why it must be classed as a
 * compound key here and then refused for not equalling its own encoding.
 */

export type ResourceKeyParse =
  | { kind: "simple" }
  | { kind: "compound"; parts: string[] }
  | { kind: "invalid"; reason: string };

// JSON insignificant whitespace (RFC 8259): space, tab, line feed, carriage return.
const LEADING_JSON_WHITESPACE_THEN_BRACKET = /^[ \t\n\r]*\[/;

export function parseResourceKey(raw: string): ResourceKeyParse {
  if (!LEADING_JSON_WHITESPACE_THEN_BRACKET.test(raw))
    return { kind: "simple" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { kind: "invalid", reason: "is not a canonical compound key" };
  }
  if (!Array.isArray(parsed) || parsed.length === 0)
    return {
      kind: "invalid",
      reason: "must be an array of non-empty key strings",
    };
  if (!parsed.every((part) => typeof part === "string" && part.length > 0))
    return {
      kind: "invalid",
      reason: "must be an array of non-empty key strings",
    };
  // For an array of strings RFC 8785 serialization is ECMAScript
  // JSON.stringify, so canonical means byte-equal to its own re-encoding.
  if (JSON.stringify(parsed) !== raw)
    return { kind: "invalid", reason: "is not in RFC 8785 canonical form" };
  return { kind: "compound", parts: parsed as string[] };
}
