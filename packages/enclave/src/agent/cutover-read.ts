import { randomUUID } from "node:crypto";
import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import { isAddress } from "viem";
import type { AgentServerOptions } from "./http.js";
import { userPsId } from "../identity/paths.js";
import { deriveEnclaveAccount } from "../identity/wallet.js";

export class CutoverReadRefused extends Error {}

const BODY_KEYS = new Set(["owner", "chainId"]);
const CLAIM_TTL_SECONDS = 60;

function gatewayOrigin(value: string): string {
  const url = new URL(value);
  if (
    (url.protocol !== "https:" &&
      !(
        url.protocol === "http:" &&
        ["127.0.0.1", "localhost"].includes(url.hostname)
      )) ||
    url.username ||
    url.password
  )
    throw new CutoverReadRefused("Invalid configured origin");
  return url.origin;
}

/**
 * Signs one request for the sandbox holding `token`: GET the switch status of
 * the owner it was placed for, at the node's configured Gateway. The caller
 * names only the owner and chain, which must be the placement's own. It picks
 * no audience, method or path, so the claim can open nothing else.
 */
export async function signCutoverRead(
  options: AgentServerOptions,
  token: string,
  value: unknown,
): Promise<{ authorization: string }> {
  const jobs = options.jobs;
  if (
    !jobs?.additions ||
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value)
  )
    throw new CutoverReadRefused("Switch status reads unavailable");
  const body = value as Record<string, unknown>;
  const lookup = jobs.lookupSandbox(token);
  if (
    lookup.kind !== "active" ||
    Object.keys(body).some((key) => !BODY_KEYS.has(key)) ||
    typeof body.owner !== "string" ||
    !isAddress(body.owner) ||
    body.chainId !== jobs.chainId ||
    userPsId(jobs.chainId, body.owner) !== lookup.identity.userPsId
  )
    throw new CutoverReadRefused("Read refused");
  const aud = gatewayOrigin(jobs.additions.gatewayUrl);
  const account = await deriveEnclaveAccount(
    options.client,
    lookup.identity.userPsId,
    lookup.identity.epoch,
  );
  const iat = Math.floor(Date.now() / 1000);
  const authorization = await buildWeb3SignedHeader({
    signMessage: account.signMessage,
    aud,
    method: "GET",
    uri: `/v1/data/stream-cutover/status?ownerAddress=${body.owner.toLowerCase()}`,
    iat,
    exp: iat + CLAIM_TTL_SECONDS,
    nonce: randomUUID(),
  });
  // Never release a claim for a placement that changed while signing.
  const fresh = jobs.lookupSandbox(token);
  if (
    fresh.kind !== "active" ||
    fresh.key !== lookup.key ||
    fresh.generation !== lookup.generation ||
    fresh.identity.userPsId !== lookup.identity.userPsId ||
    fresh.identity.epoch !== lookup.identity.epoch
  )
    throw new CutoverReadRefused("Placement changed");
  return { authorization };
}
