import {
  signStorageRead as signSessionRead,
  StorageReadRefused,
} from "@opendatalabs/personal-server-ts-front-door/keys/signers/storage-reads";
import type { AgentServerOptions } from "./http.js";
import { isJsonObject, placementSession } from "./placement-session.js";

export { StorageReadRefused };

/**
 * Signs one blob GET or HEAD for the sandbox holding `token`, with the key of
 * the identity it was placed for. This fleet does not limit it to some scopes.
 */
export async function signStorageRead(
  options: AgentServerOptions,
  token: string,
  value: unknown,
): Promise<{ authorization: string }> {
  const { client, jobs } = options;
  if (!jobs || !isJsonObject(value))
    throw new StorageReadRefused("Storage reads unavailable");
  const placed = placementSession(
    jobs,
    token,
    value,
    () => new StorageReadRefused("Placement changed"),
  );
  if (!placed) throw new StorageReadRefused("Read refused");
  return signSessionRead(
    { keys: client, storageUrl: jobs.storageApiUrl, allowsScope: () => true },
    placed.session,
    placed.rest,
  );
}
