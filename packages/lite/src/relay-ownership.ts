/**
 * Key-bound relay session ids and the proof that opens them.
 *
 * The id is derived from this Personal Server's key address, so the relay can
 * check the caller without a lookup: it sends a one-time nonce and accepts only
 * a signature by that key. The relay keeps the same derivation and text in
 * `src/ownership-proof.ts` (personal-server-relay); a change here has to be made
 * there too.
 */
const KEY_BOUND_ID = /^k1[0-9a-f]{40}$/;
const CHALLENGE_NONCE = /^[0-9a-f]{64}$/;

/** Whether a relay session id is one that only its server key can open. */
export function isKeyBoundRelaySessionId(sessionId: string): boolean {
  return KEY_BOUND_ID.test(sessionId);
}

export async function keyBoundRelaySessionId(address: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(
      `vana-relay-session-id:v1:${address.toLowerCase()}`,
    ),
  );
  const hex = Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return `k1${hex.slice(0, 40)}`;
}

/**
 * The text this server signs for a relay challenge, or null when the nonce is
 * not one the relay makes. The host is this server's own public one, never
 * taken from the message, so a proof is good for one relay and one session.
 */
export function relayOwnershipProofMessage(
  publicHost: string,
  nonce: unknown,
): string | null {
  if (typeof nonce !== "string" || !CHALLENGE_NONCE.test(nonce)) return null;
  return `Vana Personal Server relay session v1\nhost: ${publicHost}\nnonce: ${nonce}`;
}
