import {
  assertCustodyCiphertext,
  type CiphertextReference,
} from "../stream-sync/lifetime-custody.js";
import type { LocalSyncDeps } from "./deps.js";

export function logCustody(
  deps: Pick<LocalSyncDeps, "replication">,
  logScope: string,
) {
  const custody = deps.replication?.custody;
  if (!custody) return undefined;
  return custody(custodyLifetime(logScope));
}

export function custodyLifetime(logScope: string): string {
  const suffix = ".~log";
  if (!logScope.endsWith(suffix))
    throw new Error("Replication custody requires a log scope");
  return logScope.slice(0, -suffix.length);
}

export async function readCustodyObject(
  deps: Pick<LocalSyncDeps, "replication">,
  scope: string,
  reference: CiphertextReference,
  signal?: AbortSignal,
) {
  const custody = logCustody(deps, scope);
  if (!custody) throw new Error("Replication lifetime custody is unavailable");
  const bytes = await custody.get(reference, signal);
  if (bytes) assertCustodyCiphertext(reference, bytes);
  return bytes;
}
