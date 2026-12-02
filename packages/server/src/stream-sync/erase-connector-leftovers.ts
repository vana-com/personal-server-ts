/**
 * What a connection delete erases of one connector from this device, beyond
 * its stream-sync state: locally stored scopes the verified resolver assigns
 * to the connector and the `pdpp_records` rows of its live connections. This
 * callback uses the sync manager's durable delete path, which orders the
 * gateway tombstone, blob removal, and local deletion under its seal and
 * per-scope lock.
 *
 * The final raw-storage read confirms no owned scope remained after those
 * deletes completed. It is a post-delete snapshot; a later writer can add a
 * scope after the manager releases that scope's lock.
 *
 * The verified connector manifest identifies canonical source bindings.
 * A source-id suffix is the compatibility fallback for an older connector
 * without retained declarations.
 */

import { legacyScopesOfConnector } from "@opendatalabs/personal-server-ts-core/legacy-projection";
import {
  createStreamScopeResolver,
  manifestSourceStreams,
} from "@opendatalabs/personal-server-ts-core/stream-sync-read";
import type { DataStoragePort } from "@opendatalabs/personal-server-ts-core/ports";
import type { SyncManager } from "@opendatalabs/personal-server-ts-core/sync";

export interface PdppRecordsForErase {
  /** The PDPP source ids this server knows. */
  readonly sourceIds: Iterable<string>;
  readonly store: {
    listConnections(sourceId: string): readonly { readonly instance: string }[];
    deleteConnection(instance: string): unknown;
  };
}

function sourceKeyOf(sourceId: string): string | null {
  try {
    const segments = new URL(sourceId).pathname
      .split("/")
      .filter((segment) => segment.length > 0);
    return segments[segments.length - 1] ?? null;
  } catch {
    return null;
  }
}

function storedScopeNames(
  storage: Pick<DataStoragePort, "listScopes">,
): string[] {
  const scopes = new Set<string>();
  for (let offset = 0; ; offset += 200) {
    const page = storage.listScopes({ limit: 200, offset });
    for (const { scope } of page.scopes) scopes.add(scope);
    if (page.scopes.length < 200) return [...scopes];
  }
}

export async function eraseConnectorLeftovers(
  connector: string,
  deps: {
    readonly storage: Pick<DataStoragePort, "listScopes" | "listVersions">;
    readonly syncManager?: Pick<SyncManager, "deleteScope">;
    readonly pdpp?: PdppRecordsForErase;
    /** Documents retained by the host's manifest verification authority. */
    readonly manifests?: Iterable<string>;
  },
): Promise<void> {
  const streamScopes = createStreamScopeResolver(
    [...(deps.manifests ?? [])].flatMap(
      (document) => manifestSourceStreams(document) ?? [],
    ),
  );
  const storedScopes = storedScopeNames(deps.storage).filter((scope) =>
    streamScopes.ownsScopeName(connector, scope),
  );
  const scopes = new Set([
    ...legacyScopesOfConnector(connector, streamScopes),
    ...storedScopes,
  ]);
  if (scopes.size > 0 && !deps.syncManager) {
    throw new Error(
      "Sync manager is unavailable for durable connector deletion",
    );
  }
  const declaredSources = streamScopes.sourceIdsDeclaredByConnector(connector);
  for (const scope of scopes) {
    const result = await deps.syncManager!.deleteScope(scope);
    if (
      !result.durable ||
      result.pendingBlobDeletion ||
      (result.steps.gateway.status !== "ok" &&
        !(
          result.steps.gateway.status === "skipped" &&
          result.steps.gateway.reason === "not-registered"
        )) ||
      result.steps.storage.status !== "ok" ||
      result.steps.local.status !== "ok"
    ) {
      throw new Error(`Durable deletion of ${scope} did not complete`);
    }
  }
  const remainingStoredScopes = storedScopeNames(deps.storage);
  const remaining = new Set([
    ...remainingStoredScopes.filter((scope) =>
      streamScopes.ownsScopeName(connector, scope),
    ),
    ...[...scopes].filter(
      (scope) =>
        deps.storage.listVersions(scope, { limit: 1, offset: 0 }).length > 0,
    ),
  ]);
  if (remaining.size > 0) {
    throw new Error(
      `Connector ${connector} still has stored scopes after deletion: ${[...remaining].join(", ")}`,
    );
  }
  const shared = remainingStoredScopes.filter((scope) => {
    const claimers = streamScopes.claimersForLegacyScope(scope);
    return claimers.size > 1 && claimers.has(connector);
  });
  if (shared.length > 0) {
    throw new Error(
      `Connector ${connector} has shared stored scopes that remain after connector deletion: ${shared.join(", ")}`,
    );
  }
  if (!deps.pdpp) return;
  for (const sourceId of deps.pdpp.sourceIds) {
    if (
      declaredSources.length > 0
        ? !declaredSources.includes(sourceId)
        : sourceKeyOf(sourceId) !== connector
    )
      continue;
    for (const binding of deps.pdpp.store.listConnections(sourceId)) {
      deps.pdpp.store.deleteConnection(binding.instance);
    }
  }
}
