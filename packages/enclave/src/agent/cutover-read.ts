import {
  CutoverReadRefused,
  signCutoverRead as signSessionRead,
} from "@opendatalabs/personal-server-ts-front-door/keys/signers/cutover-read";
import type { AgentServerOptions } from "./http.js";
import { isJsonObject, placementSession } from "./placement-session.js";

export { CutoverReadRefused };

/** Signs the switch status read of the owner the sandbox holding `token` was placed for. */
export async function signCutoverRead(
  options: AgentServerOptions,
  token: string,
  value: unknown,
): Promise<{ authorization: string }> {
  const { client, jobs } = options;
  if (!jobs?.additions || !isJsonObject(value))
    throw new CutoverReadRefused("Switch status reads unavailable");
  const placed = placementSession(
    jobs,
    token,
    value,
    () => new CutoverReadRefused("Placement changed"),
  );
  if (!placed || Object.keys(placed.rest).length > 0)
    throw new CutoverReadRefused("Read refused");
  return signSessionRead(
    { keys: client, gatewayUrl: jobs.additions.gatewayUrl },
    placed.session,
  );
}
