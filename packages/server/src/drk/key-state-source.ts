/**
 * The owner's wallet-signed key_state as the gateway serves it (DRK Minimum
 * spec 4.6): `GET /v1/key-state/{owner}`, public, answering
 * `{ success, keyState, signature, rootVer }` or 404 when the owner has none.
 *
 * This module only fetches. The stanza service parses the record and verifies
 * the owner's signature itself, so nothing here is trusted.
 */

import type { Hex } from "viem";

/** The record and the owner's EIP-712 signature, unverified. */
export interface FetchedKeyState {
  keyState: unknown;
  signature: Hex;
}

/** Fetches an owner's key_state; null when the gateway holds none. */
export type FetchKeyState = (
  owner: `0x${string}`,
) => Promise<FetchedKeyState | null>;

/**
 * The gateway could not be asked or did not answer usably. Retryable.
 * `retryAfter` is the gateway's `Retry-After` on a rate limit (429), when it
 * sent a valid one (delay-seconds or an HTTP date).
 */
export class KeyStateUnavailable extends Error {
  override readonly name = "KeyStateUnavailable";
  readonly retryAfter?: string;
  constructor(
    message: string,
    options?: ErrorOptions & { retryAfter?: string },
  ) {
    super(message, options);
    if (options?.retryAfter !== undefined) this.retryAfter = options.retryAfter;
  }
}

/** The header value when it is delay-seconds or an HTTP date, else undefined. */
function validRetryAfter(value: string | null): string | undefined {
  const text = value?.trim();
  if (!text) return undefined;
  if (/^\d{1,10}$/.test(text)) return text;
  return /^[A-Za-z]{3}, \d{2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(
    text,
  ) && !Number.isNaN(Date.parse(text))
    ? text
    : undefined;
}

const TIMEOUT_MS = 10_000;

export function createGatewayKeyStateFetch(
  gatewayUrl: string,
  fetchImpl: typeof fetch = fetch,
): FetchKeyState {
  const base = gatewayUrl.replace(/\/+$/, "");
  return async (owner) => {
    let response: Response;
    try {
      response = await fetchImpl(
        `${base}/v1/key-state/${owner.toLowerCase()}`,
        {
          headers: { accept: "application/json" },
          signal: AbortSignal.timeout(TIMEOUT_MS),
        },
      );
    } catch (error) {
      throw new KeyStateUnavailable("The gateway could not be reached", {
        cause: error,
      });
    }
    if (response.status === 404) return null;
    if (!response.ok) {
      const retryAfter =
        response.status === 429
          ? validRetryAfter(response.headers.get("retry-after"))
          : undefined;
      throw new KeyStateUnavailable(
        `The gateway answered ${response.status} to the key_state read`,
        retryAfter === undefined ? undefined : { retryAfter },
      );
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch (error) {
      throw new KeyStateUnavailable("The gateway's key_state is not JSON", {
        cause: error,
      });
    }
    const { success, keyState, signature } = (body ?? {}) as Record<
      string,
      unknown
    >;
    if (success !== true || keyState === undefined) {
      throw new KeyStateUnavailable(
        "The gateway's key_state answer is malformed",
      );
    }
    return { keyState, signature: signature as Hex };
  };
}
