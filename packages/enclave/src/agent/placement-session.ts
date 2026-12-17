import { isAddress } from "viem";
import type { ReadSession } from "@opendatalabs/personal-server-ts-front-door/keys/signers/session";
import { userPsId } from "../identity/paths.js";
import type { AgentJobsControl } from "./http.js";

/**
 * The session of the sandbox holding `token`, and the rest of the body. Null
 * for an unknown or rotated token (403, not the 401 of job-result signing), and
 * for a body that names another owner or chain than the placement's own. The
 * session throws `changed()` when the placement changed while signing.
 */
export function placementSession(
  jobs: AgentJobsControl,
  token: string,
  value: object,
  changed: () => Error,
): { session: ReadSession; rest: Record<string, unknown> } | null {
  const { owner, chainId, ...rest } = value as Record<string, unknown>;
  const lookup = jobs.lookupSandbox(token);
  if (
    lookup.kind !== "active" ||
    typeof owner !== "string" ||
    !isAddress(owner) ||
    chainId !== jobs.chainId ||
    userPsId(jobs.chainId, owner) !== lookup.identity.userPsId
  )
    return null;
  const isLive = () => {
    const fresh = jobs.lookupSandbox(token);
    if (
      fresh.kind !== "active" ||
      fresh.key !== lookup.key ||
      fresh.generation !== lookup.generation ||
      fresh.identity.userPsId !== lookup.identity.userPsId ||
      fresh.identity.epoch !== lookup.identity.epoch
    )
      throw changed();
    return true;
  };
  return {
    session: {
      owner,
      chainId: jobs.chainId,
      epoch: lookup.identity.epoch,
      isLive,
    },
    rest,
  };
}

export function isJsonObject(value: unknown): value is object {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
