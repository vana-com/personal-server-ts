/**
 * What a connection delete erases of one connector from this device, beyond
 * its stream-sync state: locally stored scopes the verified resolver assigns
 * to the connector and the `pdpp_records` rows of its live connections. This
 * callback removes local residue only. `legacyDelete` owns gateway tombstones
 * and blob deletion. The local read and deletes run under `seal.remove`, the
 * linearization point against legacy writers; this callback does not claim
 * gateway or storage finality.
 *
 * A PDPP source key is the last path segment of its id (the rule the
 * declaration registry uses). `listConnections` already hides
 * deleted connections, and `deleteConnection` is idempotent.
 */

import {
  eraseLegacyScopesOf,
  legacyScopesOfConnector,
} from "@opendatalabs/personal-server-ts-core/legacy-projection";
import {
  createStreamScopeResolver,
  manifestSourceStreams,
} from "@opendatalabs/personal-server-ts-core/stream-sync-read";
import type { DataStoragePort } from "@opendatalabs/personal-server-ts-core/ports";
import type { LegacyWriteSeal } from "@opendatalabs/personal-server-ts-core/storage/legacy-write-seal";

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

function ownedStoredScopes(
  connector: string,
  storage: Pick<DataStoragePort, "listScopes">,
  resolver: ReturnType<typeof createStreamScopeResolver>,
): string[] {
  const owned = new Set<string>();
  for (let offset = 0; ; offset += 200) {
    const page = storage.listScopes({ limit: 200, offset });
    for (const { scope } of page.scopes) {
      if (resolver.ownsScopeName(connector, scope)) owned.add(scope);
    }
    if (page.scopes.length < 200) return [...owned];
  }
}

export async function eraseConnectorLeftovers(
  connector: string,
  deps: {
    readonly storage: Pick<
      DataStoragePort,
      "deleteScope" | "listScopes" | "listVersions"
    >;
    readonly seal: LegacyWriteSeal;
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
  await deps.seal.remove(async () => {
    const storedScopes = ownedStoredScopes(
      connector,
      deps.storage,
      streamScopes,
    );
    const scopes = new Set([
      ...legacyScopesOfConnector(connector, streamScopes),
      ...storedScopes,
    ]);
    await eraseLegacyScopesOf(
      connector,
      deps.storage,
      streamScopes,
      storedScopes,
    );
    const remaining = new Set([
      ...ownedStoredScopes(connector, deps.storage, streamScopes),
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
  });
  if (!deps.pdpp) return;
  for (const sourceId of deps.pdpp.sourceIds) {
    if (sourceKeyOf(sourceId) !== connector) continue;
    for (const binding of deps.pdpp.store.listConnections(sourceId)) {
      deps.pdpp.store.deleteConnection(binding.instance);
    }
  }
}
