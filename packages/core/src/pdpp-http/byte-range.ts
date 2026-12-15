/**
 * Byte-range selection for a direct blob response (RFC 9110 §14).
 *
 * Only a single `bytes` range is served. Everything else the RFC lets a
 * server ignore is ignored, so the caller answers the whole representation:
 * a range unit other than `bytes` (§14.2: "MUST ignore a Range header field
 * that contains a range unit it does not understand"), an invalid
 * ranges-specifier, and a set of several ranges (§14.2: "MAY ignore or
 * reject" a Range field; multipart is not built).
 */
export type ByteRangeDecision =
  | { kind: "whole" }
  | { kind: "partial"; first: number; last: number }
  | { kind: "unsatisfiable" };

const INT_RANGE = /^(\d+)-(\d*)$/;
const SUFFIX_RANGE = /^-(\d+)$/;

/**
 * Decides what a GET answers for `Range` and `If-Range` over a
 * representation of `size` bytes whose strong validator is `etag` (a quoted
 * entity-tag, or undefined when the route sends none).
 */
export function selectByteRange(
  range: string | undefined,
  ifRange: string | undefined,
  size: number,
  etag: string | undefined,
): ByteRangeDecision {
  if (range === undefined) return { kind: "whole" }; // §13.1.5: If-Range ignored without Range
  // §14.1: range unit names are case-insensitive.
  const unit = /^bytes=(.*)$/is.exec(range.trim());
  if (!unit) return { kind: "whole" };
  // §5.6.1.2: a recipient MUST parse and ignore empty list elements, so
  // "bytes=,0-1" and "bytes=0-1,," each hold one range-spec.
  const specs = unit[1]!
    .split(",")
    .map((spec) => spec.trim())
    .filter((spec) => spec !== "");
  if (specs.length !== 1) return { kind: "whole" }; // empty set invalid; several ignored
  const spec = specs[0]!;

  // §14.1.2: int-range = first-pos "-" [ last-pos ]; suffix-range = "-" suffix-length.
  let first: number;
  let last: number;
  const int = INT_RANGE.exec(spec);
  const suffix = SUFFIX_RANGE.exec(spec);
  if (int) {
    first = Number(int[1]);
    // last-pos below first-pos makes the ranges-specifier invalid.
    if (int[2] !== "" && Number(int[2]) < first) return { kind: "whole" };
    // last-pos at or past the end is the last byte (§14.1.2).
    last = int[2] === "" ? size - 1 : Math.min(Number(int[2]), size - 1);
  } else if (suffix) {
    const length = Number(suffix[1]);
    // §14.1.2: a suffix-length of zero is unsatisfiable; one longer than
    // the representation selects all of it.
    if (length === 0)
      return conditional(ifRange, etag, { kind: "unsatisfiable" });
    // A suffix of an empty representation selects no byte a 206 can carry,
    // so it is unsatisfiable, like every other range of an empty file.
    if (size === 0)
      return conditional(ifRange, etag, { kind: "unsatisfiable" });
    first = Math.max(size - length, 0);
    last = size - 1;
  } else {
    return { kind: "whole" };
  }

  // §14.1.2: a first-pos at or beyond the end is unsatisfiable.
  if (first >= size)
    return conditional(ifRange, etag, { kind: "unsatisfiable" });
  return conditional(ifRange, etag, { kind: "partial", first, last });
}

/**
 * §13.1.5: when `If-Range` is present, the range applies only if its
 * validator still matches. An entity-tag matches by strong comparison
 * (§8.8.3.2: a weak tag never matches). A date matches only a Last-Modified
 * the representation has; blobs carry none, so a date never matches.
 */
function conditional(
  ifRange: string | undefined,
  etag: string | undefined,
  decision: ByteRangeDecision,
): ByteRangeDecision {
  if (ifRange === undefined) return decision;
  return etag !== undefined && ifRange.trim() === etag
    ? decision
    : { kind: "whole" };
}
