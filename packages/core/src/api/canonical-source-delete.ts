/**
 * Deletes a source an unswitched account's connector took over. The connector
 * delete (`DELETE /v1/owner/connectors/:id`) calls it instead of answering
 * `NOT_SWITCHED` when the source's rows are served by a connection.
 *
 * The unit is the source, not one scope: the connector id names the scope set
 * its bindings read (`sourceOf`). Every connector
 * whose scopes overlap the source and took it over is reset, so a delete named
 * `oura` resets `oura-browser`. A reset erases the whole connection,
 * so every bound scope of those connectors goes. For each, the legacy file is
 * deleted in the durable order (gateway tombstone, storage blobs, local copy).
 * Then each connection of the connector that holds rows is reset: its rows
 * are erased and its next generation starts, but its id stays registered, so
 * the source can be collected again (`deleteConnection` would retire the id).
 *
 * Failure: a failed step (gateway tombstone, storage or local copy) or a
 * result that is not durable (local copy only) stops the run before any reset, and the
 * 502 names the scopes already deleted; a retry finds the source still taken
 * over and finishes. Ownership is decided inside the first scope's hold of the
 * legacy write seal, so a connector that took the source over while this
 * waited is not missed, and the reset runs in a hold of its own that refuses
 * once the account has switched.
 */

import type { Logger } from "../logger/index.js";
import type { LegacyScopeViewPort } from "../storage/legacy-scope-view.js";
import { scopesByConnector } from "../storage/legacy-scope-view.js";
import type { LegacyWriteSeal } from "../storage/legacy-write-seal.js";
import {
  deleteScope as deleteScopeLocally,
  type DeleteScopeResult,
} from "../sync/workers/delete.js";
import { DeleteTombstoneFailedError } from "../errors/catalog.js";

type DeleteScopeDeps = Parameters<typeof deleteScopeLocally>[0];

export interface CanonicalSourceDeleteDeps {
  storage: DeleteScopeDeps["storage"];
  /** The seal every legacy write of this host goes through. */
  seal: LegacyWriteSeal;
  serverOwner?: string;
  logger: Logger;
  legacyScopeView: LegacyScopeViewPort;
  /** The record store's `resetConnection`: erases rows, keeps the id. */
  resetConnection: (instance: string) => void;
  /** Remote deletion lives in the sync manager; absent = local copy only. */
  syncManager?: {
    deleteScope?(
      scope: string,
      within?: LegacyWriteSeal["commit"],
    ): Promise<DeleteScopeResult>;
  } | null;
  /** Called once per scope after its delete; must not throw. */
  audit?(scope: string): Promise<void>;
}

/**
 * The source a connector id names, and the connectors that may hold it.
 * A bound connector key names the scopes its bindings read (the legacy
 * `oura` binds `oura.*`, the same scopes `oura-browser` binds). The
 * candidates are every bound connector whose scopes overlap the source;
 * their scopes join the delete so a reset never erases rows whose scope
 * file stays. A connector outside the source is never a candidate.
 */
function sourceOf(id: string): { scopes: string[]; candidates: string[] } {
  const byConnector = scopesByConnector();
  const named = byConnector.get(id) ?? [];
  const source = new Set(named);
  const candidates = [...byConnector]
    .filter(([, owned]) => owned.some((scope) => source.has(scope)))
    .map(([key]) => key);
  const scopes = new Set(named);
  for (const key of candidates) {
    for (const scope of byConnector.get(key) ?? []) scopes.add(scope);
  }
  return { scopes: [...scopes].sort(), candidates };
}

/** Thrown inside the first hold when no connection serves the source. */
class NotTakenOver extends Error {}

/**
 * The per-scope results, or `null` when no connector took the source over
 * (nothing was changed; the caller refuses as before). Throws
 * `DeleteTombstoneFailedError` on a failed tombstone and
 * `LegacyWriteRefusedError` when the account is not unswitched.
 */
export async function deleteCanonicalSource(
  deps: CanonicalSourceDeleteDeps,
  connector: string,
): Promise<DeleteScopeResult[] | null> {
  const view = deps.legacyScopeView;
  const { seal } = deps;
  const { scopes, candidates } = sourceOf(connector);
  if (!view.connectionsOf || scopes.length === 0) return null;
  const connectionsOf = view.connectionsOf.bind(view);

  const deleteDurably = (
    scope: string,
    within: LegacyWriteSeal["commit"],
  ): Promise<DeleteScopeResult> =>
    deps.syncManager?.deleteScope
      ? deps.syncManager.deleteScope(scope, within)
      : within((hold) =>
          deleteScopeLocally(
            {
              storage: deps.storage,
              serverOwner: deps.serverOwner,
              deleteData: null,
              logger: deps.logger,
            },
            scope,
            { hold },
          ),
        );

  const deleted: DeleteScopeResult[] = [];
  try {
    for (const scope of scopes) {
      const within: LegacyWriteSeal["commit"] =
        deleted.length > 0
          ? seal.commit.bind(seal)
          : (write) =>
              seal.commit((hold) => {
                // This connector's own connections must hold the source: a
                // scope another connector owns (`oura-browser` owns the
                // shared `oura.*` scopes) is not this connector's to delete,
                // because the reset below erases only this connector's rows.
                if (
                  !scopes.some((owned) => view.ownsScope(owned)) ||
                  !candidates.some((key) => view.connectorTookOver?.(key))
                ) {
                  throw new NotTakenOver();
                }
                return write(hold);
              });
      const result = await deleteDurably(scope, within);
      const failedStep = (["gateway", "storage", "local"] as const).find(
        (step) => result.steps[step].status === "failed",
      );
      if (failedStep) {
        const done = deleted.map((entry) => entry.scope);
        throw new DeleteTombstoneFailedError(
          { scope, result, deleted: done },
          done.length === 0 && failedStep === "gateway"
            ? undefined
            : `The ${failedStep} step of ${scope} failed; ${
                done.length === 0
                  ? "no other scope was deleted"
                  : `${done.join(", ")} already deleted`
              } and nothing was reset. Retry to finish.`,
        );
      }
      // A local-only delete (no gateway delete port, or no tombstone landed)
      // leaves a remote copy that sync brings back, so nothing is reset and
      // the source is not reported deleted until a retry gets a durable one.
      if (!result.durable) {
        const done = deleted.map((entry) => entry.scope);
        throw new DeleteTombstoneFailedError(
          { scope, result, deleted: done },
          `The gateway tombstone of ${scope} did not land (${
            result.steps.gateway.reason ?? "not durable"
          }); only the local copy was deleted and nothing was reset. Retry to finish.`,
        );
      }
      deleted.push(result);
      await deps.audit?.(scope);
    }
  } catch (err) {
    if (err instanceof NotTakenOver) return null;
    throw err;
  }

  // Reset what serves the source now, in a hold that refuses a switched
  // account. Rows that arrived during the deletes go too. Every connection is
  // tried; the first failure is rethrown (the files are gone, and the retry
  // resets what still holds rows).
  await seal.commit(() => {
    const serving = [...new Set(candidates.flatMap(connectionsOf))];
    let failure: unknown = null;
    for (const instance of serving) {
      try {
        deps.resetConnection(instance);
      } catch (err) {
        failure ??= err;
      }
    }
    deps.logger.info(
      {
        connector,
        scopes: deleted.length,
        resetConnections: serving.length,
        failed: failure !== null,
      },
      "Deleted a taken-over source and reset its connections",
    );
    if (failure !== null) throw failure;
  });
  return deleted;
}
