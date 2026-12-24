/**
 * The one place that reads a grant's end date and a configured grant
 * lifetime. An end that is present but is not a valid instant must never be
 * read as "no end": every comparison with NaN is false, so a damaged end
 * would let access run forever. Here it is `invalid`, and every caller
 * treats `invalid` as ended or refused.
 */

/** Longest configured lifetime: 100 years, so now + lifetime stays a valid instant. */
export const MAX_GRANT_LIFETIME_SECONDS = 100 * 365 * 24 * 60 * 60;

/**
 * No access is issued or approved with less than this left on the grant:
 * a token response reports whole seconds, and 0 would be a lie.
 */
export const MIN_ACCESS_REMAINING_MS = 1000;

export type GrantEnd =
  { kind: "none" } | { kind: "at"; ms: number } | { kind: "invalid" };

/** Full date-time with a zone, as `Date.prototype.toISOString` writes it. */
const INSTANT =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

/**
 * Absent (undefined or null) is no end. Anything else must be a full ISO
 * date-time with a zone that is a real instant; an empty string, a date
 * without a time, or garbage is `invalid`.
 */
export function parseGrantEnd(value: string | null | undefined): GrantEnd {
  if (value === undefined || value === null) return { kind: "none" };
  if (typeof value !== "string" || !INSTANT.test(value))
    return { kind: "invalid" };
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? { kind: "at", ms } : { kind: "invalid" };
}

/** True when the end has passed, or cannot be read (fail closed). */
export function grantEndHasPassed(
  value: string | null | undefined,
  nowMs: number,
): boolean {
  const end = parseGrantEnd(value);
  return end.kind === "invalid" || (end.kind === "at" && end.ms <= nowMs);
}

/** True when access may be approved or issued now: no end, or enough time left. */
export function grantEndAllowsIssuing(
  value: string | null | undefined,
  nowMs: number,
): boolean {
  const end = parseGrantEnd(value);
  if (end.kind === "none") return true;
  return end.kind === "at" && end.ms - nowMs >= MIN_ACCESS_REMAINING_MS;
}

/**
 * A configured grant lifetime in seconds: a positive integer up to
 * `MAX_GRANT_LIFETIME_SECONDS`, or null for no end. Anything else (0, NaN,
 * negative, fractional, too large, not a number) is a configuration error.
 * The server config schema uses the same bounds.
 */
export function validateGrantLifetimeSeconds(value: unknown): number | null {
  if (value === null) return null;
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > MAX_GRANT_LIFETIME_SECONDS
  )
    throw new RangeError(
      `Grant lifetime must be a positive whole number of seconds up to ${MAX_GRANT_LIFETIME_SECONDS}, or null for no end`,
    );
  return value;
}
