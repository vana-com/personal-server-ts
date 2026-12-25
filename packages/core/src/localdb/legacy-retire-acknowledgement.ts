/**
 * Stored acknowledgement values that permit a retirement pass to continue.
 * A blocked acknowledgement stays terminal even if the original live head returns.
 */
export function isResumableLegacyRetireAcknowledgement(
  value: unknown,
): value is "not-sent" | "unconfirmed" | "accepted" {
  return (
    value === "not-sent" || value === "unconfirmed" || value === "accepted"
  );
}
