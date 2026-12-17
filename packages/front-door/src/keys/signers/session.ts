import { randomUUID } from "node:crypto";
import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import type { Address } from "viem";
import { userPsId } from "../identity/paths.js";
import { deriveEnclaveAccount } from "../identity/wallet.js";
import type { KeyDeriver } from "../key-deriver.js";

/** A signed read replays until it expires, so it lives one minute. */
const CLAIM_TTL_SECONDS = 60;

/**
 * The person sandbox a signing call arrived from. It comes from the channel the
 * call arrived on, never from the call's body.
 */
export interface ReadSession {
  readonly owner: Address;
  readonly chainId: number;
  readonly epoch: number;
  /**
   * Whether the session and the request the call is for are still live. Asked
   * after signing: an ended one gets no signature.
   */
  isLive(): boolean;
}

/** The origin of a configured https URL, or http on loopback; null otherwise. */
export function configuredOrigin(value: string): string | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  const loopback =
    url.protocol === "http:" &&
    ["127.0.0.1", "localhost"].includes(url.hostname);
  if ((url.protocol !== "https:" && !loopback) || url.username || url.password)
    return null;
  return url.origin;
}

/** One claim for one request, or null when it is no longer permitted. */
export async function signRead(
  keys: KeyDeriver,
  session: ReadSession,
  request: { aud: string; method: string; uri: string },
  permitted: () => boolean = () => true,
): Promise<string | null> {
  const account = await deriveEnclaveAccount(
    keys,
    userPsId(session.chainId, session.owner),
    session.epoch,
  );
  const iat = Math.floor(Date.now() / 1000);
  const authorization = await buildWeb3SignedHeader({
    signMessage: account.signMessage,
    ...request,
    iat,
    exp: iat + CLAIM_TTL_SECONDS,
    nonce: randomUUID(),
  });
  // Derivation and signing are asynchronous: never release a claim for a
  // session that ended, or a permission that was withdrawn, meanwhile.
  return session.isLive() && permitted() ? authorization : null;
}
