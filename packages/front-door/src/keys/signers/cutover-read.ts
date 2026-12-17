import type { KeyDeriver } from "../key-deriver.js";
import { configuredOrigin, signRead, type ReadSession } from "./session.js";

export class CutoverReadRefused extends Error {}

export interface CutoverReadSignerOptions {
  keys: KeyDeriver;
  /** The audience is its origin: https, or http on loopback. */
  gatewayUrl: string;
}

/**
 * Signs one request: GET the switch status of the session's owner, at the
 * configured Gateway. The caller picks nothing, so the claim can open nothing
 * else.
 */
export async function signCutoverRead(
  options: CutoverReadSignerOptions,
  session: ReadSession,
): Promise<{ authorization: string }> {
  const aud = configuredOrigin(options.gatewayUrl);
  if (aud === null) throw new CutoverReadRefused("Invalid configured origin");
  const authorization = await signRead(options.keys, session, {
    aud,
    method: "GET",
    uri: `/v1/data/stream-cutover/status?ownerAddress=${session.owner.toLowerCase()}`,
  });
  if (authorization === null) throw new CutoverReadRefused("Session changed");
  return { authorization };
}
