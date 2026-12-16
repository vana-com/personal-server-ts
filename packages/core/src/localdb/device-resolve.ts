import type { LocalSyncDeps } from "./deps.js";
import { applyConnection } from "./device-apply.js";
import { publishLog } from "./log-publish.js";
import { registeredReadPosition } from "./registered-read.js";
import {
  createResolverWith,
  type LocalResolver,
  type LocalResolverParts,
} from "./resolve.js";

/** A device's resolver: a read applies the log, and a paid read may publish. */
export function createLocalResolver(
  deps: LocalSyncDeps,
  parts: LocalResolverParts,
): LocalResolver {
  return createResolverWith(
    {
      apply: (connectionId) => applyConnection(deps, connectionId),
      ensureRegistered: (connectionId, streams, signal) =>
        ensureRegisteredRead(deps, connectionId, streams, signal),
    },
    deps,
    parts,
  );
}

/** Try the existing publisher once; the caller reselects its body afterwards. */
export async function ensureRegisteredRead(
  deps: LocalSyncDeps,
  connectionId: string,
  streams: readonly string[],
  signal?: AbortSignal,
): Promise<boolean> {
  if (signal?.aborted) return false;
  if ((await registeredReadPosition(deps, connectionId, streams)) !== null)
    return true;
  try {
    signal?.throwIfAborted();
    // publishLog owns its queue slots. A request ending stops its wait, not
    // the shared publication's registration/reconciliation obligation.
    const publication = publishLog(deps, connectionId);
    if (!signal) await publication;
    else {
      let abort: () => void = () => {};
      try {
        await Promise.race([
          publication,
          new Promise<never>((_, reject) => {
            abort = () => reject(signal.reason);
            signal.addEventListener("abort", abort, { once: true });
            if (signal.aborted) abort();
          }),
        ]);
      } finally {
        signal.removeEventListener("abort", abort);
      }
    }
  } catch (error) {
    deps.logger.warn(
      { error: String(error) },
      "paid read publication did not complete",
    );
  }
  return (
    !signal?.aborted &&
    (await registeredReadPosition(deps, connectionId, streams)) !== null
  );
}
