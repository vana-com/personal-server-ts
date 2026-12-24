import { isReservedSystemConnector } from "../policy/reserved-scopes.js";
import {
  AmbiguousRegistryReplyError,
  RegistryOverloadError,
  RegistryReadRefusedError,
  RegistryRefusedError,
  RegistryUnavailableError,
} from "../stream-sync/ports.js";
import { StorageDeferredError } from "../stream-sync/storage-retry.js";
import type { CycleReport } from "./cycle.js";
import type { LocalSyncDeps } from "./deps.js";
import { readPublicationWork } from "./publication-work.js";
import { hasDeleteIntent, type PublishResult } from "./publish.js";

/**
 * Why a source's data did not reach storage. Fixed words only: a client may
 * show or log them, so they never carry an error's text.
 *
 * - `unavailable`: the registry or storage did not answer. A later cycle can
 *   pass by itself, so this can be a short loss of the network.
 * - `refused`: the registry said no.
 * - `update_required`: this build cannot read the connection's log.
 * - `failed`: anything else; the server's log has the error.
 */
export type FailedUploadReason =
  "unavailable" | "refused" | "update_required" | "failed";

/** A source with data that a cycle did not upload. */
export interface FailedUpload {
  readonly connector: string;
  readonly reason: FailedUploadReason;
}

/** The kinds a caught error names; undefined for any other (`failed`). */
export function failureKind(
  cause: unknown,
): "unavailable" | "refused" | undefined {
  if (
    cause instanceof RegistryUnavailableError ||
    cause instanceof AmbiguousRegistryReplyError ||
    cause instanceof RegistryOverloadError ||
    cause instanceof StorageDeferredError
  )
    return "unavailable";
  return cause instanceof RegistryRefusedError ||
    cause instanceof RegistryReadRefusedError
    ? "refused"
    : undefined;
}

type Entry = CycleReport["connections"][number];

/** Null when the pass went through or only waits for a condition (`deferred`). */
function reasonOf(entry: Entry): FailedUploadReason | null {
  if (entry.status === "update_required") return "update_required";
  if (entry.error !== null) return entry.failure ?? "failed";
  // A stream can be tried twice in one cycle: the last try stands.
  const last = new Map<string, PublishResult["outcome"]>(
    entry.published.map(({ stream, outcome }) => [stream, outcome]),
  );
  const outcomes = [...last.values()];
  if (outcomes.includes("refused")) return "refused";
  return outcomes.includes("backoff") ? "unavailable" : null;
}

/**
 * The sources of a cycle's report that still hold data to upload because their
 * pass failed. A pass that failed after everything was uploaded (its download
 * stopped, say) is not here, nor is a source that is being deleted.
 */
export async function failedUploads(
  deps: LocalSyncDeps,
  report: CycleReport,
): Promise<readonly FailedUpload[]> {
  const failed = new Map<string, FailedUploadReason>();
  for (const entry of report.connections) {
    const reason = reasonOf(entry);
    if (reason === null) continue;
    const [connection] = await deps.db.query<{ connector: string }>(
      "SELECT connector FROM connections WHERE connection_id=? AND control_state IN ('absent','active')",
      [entry.connectionId],
    );
    if (
      !connection ||
      isReservedSystemConnector(connection.connector) ||
      (await hasDeleteIntent(deps, connection.connector))
    )
      continue;
    const work = await readPublicationWork(deps.db, entry.connectionId);
    if (!work.some((item) => item.hadChanges || item.runIds.length > 0))
      continue;
    // One source can have several connections. A reason that does not pass by
    // itself says more than `unavailable`.
    const known = failed.get(connection.connector);
    if (known === undefined || known === "unavailable")
      failed.set(connection.connector, reason);
  }
  return [...failed].map(([connector, reason]) => ({ connector, reason }));
}
