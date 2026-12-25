import type { OwnedAccountStorageMode } from "@opendatalabs/personal-server-ts-core/api";
import type { LocalSync } from "@opendatalabs/personal-server-ts-core/localdb";

/**
 * What the owner's stream-sync database holds, whichever device collected it.
 * On a switched account that database is the only store, so a connector it
 * holds is readable here whether or not this device has a method for it.
 *
 * A snapshot, because the readers that consult it are synchronous: `refresh`
 * re-reads the database and the routes await it before each owner mint or read.
 */
export interface StreamSyncHeldSources {
  refresh(): Promise<void>;
  /** Connectors with an active, undeleted connection; empty unless switched. */
  connectors(): readonly string[];
  /** The streams of `connector` that read as present. */
  streamsOf(connector: string): readonly string[];
}

export function createStreamSyncHeldSources(deps: {
  mode: OwnedAccountStorageMode;
  localSync?: () => Promise<LocalSync>;
}): StreamSyncHeldSources {
  let held: ReadonlyMap<string, readonly string[]> = new Map();
  let inFlight: Promise<void> | undefined;

  async function read(): Promise<ReadonlyMap<string, readonly string[]>> {
    if (!deps.localSync || deps.mode.read() !== "switched") return new Map();
    const { declarations } = await deps.localSync();
    const connectors = await declarations.connectors();
    return new Map(
      await Promise.all(
        connectors.map(
          async (connector) =>
            [connector, await declarations.streamsOf(connector)] as const,
        ),
      ),
    );
  }

  return {
    // Overlapping callers share one read. An unreadable database holds
    // nothing: a source is never readable on the strength of a stale answer.
    refresh() {
      inFlight ??= read()
        .catch(() => new Map<string, readonly string[]>())
        .then((next) => {
          held = next;
        })
        .finally(() => {
          inFlight = undefined;
        });
      return inFlight;
    },
    connectors: () => [...held.keys()],
    streamsOf: (connector) => held.get(connector) ?? [],
  };
}
