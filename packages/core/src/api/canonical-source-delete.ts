/**
 * Deletes a source an unswitched account's connector took over. The connector
 * delete (`DELETE /v1/owner/connectors/:id`) calls it instead of answering
 * `NOT_SWITCHED` when the source's rows are served by a connection.
 *
 * The unit is the source, not one scope: the verified scope resolver names
 * both the connector-key and source-key scopes the connector owns. Every connector
 * whose scopes overlap the source and took it over is considered, so a delete
 * named `oura` can reset `oura-browser`'s Oura connection. A reset erases the
 * whole connection, so only a connection bound to the selected source can reset.
 * For each selected scope, the legacy file is deleted in the durable order
 * (gateway tombstone, storage blobs, local copy). Then each serving connection
 * bound to that source is reset: its rows
 * are erased and its next generation starts, but its id stays registered, so
 * the source can be collected again (`deleteConnection` would retire the id).
 *
 * The intent pins ownership before the first tombstone. Every writer checks
 * that intent where its write commits. Existing writers drain before the
 * manager runs any scope deletion. Canonical resets and clearing the intent
 * commit together, so a restart can replay the same scopes safely.
 *
 * Failure: a failed step (gateway tombstone, storage or local copy) or a
 * result that is not durable (local copy only) stops the run before any reset, and the
 * 502 names the scopes already deleted; a retry finds the source still taken
 * over and finishes. Anything that throws after a scope completed (the sync
 * manager's additions cleanup) still counts that scope as deleted, audits it
 * and is reported in the same 502. A new intent is admitted only while the
 * legacy write seal allows the request. An intent already admitted can finish
 * its removals after the Account switches.
 */

import { parseDataScopeContract } from "../contracts/data.js";
import type { Logger } from "../logger/index.js";
import type { LegacyScopeViewPort } from "../storage/legacy-scope-view.js";
import { scopesByConnector } from "../storage/legacy-scope-view.js";
import type { LegacyWriteSeal } from "../storage/legacy-write-seal.js";
import {
  deleteScope as deleteScopeLocally,
  DeleteCleanupFailedError,
  type DeleteScopeResult,
} from "../sync/workers/delete.js";
import {
  DeleteTombstoneFailedError,
  ProtocolError,
  SourceDeleteContendedError,
} from "../errors/catalog.js";
import { LegacyWriteRefusedError } from "./legacy-write-gate.js";
import type {
  SourceDeleteIntent,
  SourceDeleteJournal,
} from "../localdb/source-delete-admission.js";
import type { StreamScopeResolver } from "../stream-sync-read/scope-resolution.js";

type DeleteScopeDeps = Parameters<typeof deleteScopeLocally>[0];

function readStoredScopeNames(
  storage: Pick<DeleteScopeDeps["storage"], "listScopes">,
): string[] {
  const scopes: string[] = [];
  for (let offset = 0; ; offset += 200) {
    const page = storage.listScopes({ limit: 200, offset });
    scopes.push(...page.scopes.map(({ scope }) => scope));
    if (page.scopes.length < 200) return scopes;
  }
}

export interface CanonicalSourceDeleteDeps {
  storage: DeleteScopeDeps["storage"];
  /** The seal every legacy write of this host goes through. */
  seal: LegacyWriteSeal;
  serverOwner?: string;
  logger: Logger;
  legacyScopeView: LegacyScopeViewPort;
  /** Verified manifest ownership used by the stream-sync scope resolver. */
  streamScopes?: Pick<
    StreamScopeResolver,
    | "wholeSourceDeleteScopeNamesFor"
    | "wholeSourceDeleteSourceIdsFor"
    | "connectorNames"
    | "sourceIdsForStream"
  >;
  /** The record store's `resetConnection`: erases rows, keeps the id. */
  resetConnection: (instance: string) => void;
  /** Canonical bindings and the source journal share the same SQLite transaction. */
  sourceDelete?: {
    journal: SourceDeleteJournal;
    newId(): string;
    listConnections(sourceId: string): readonly { instance: string }[];
    binding(instance: string): {
      method: string | null;
      generation: number;
      empty?: boolean;
    };
    heldStreams(instance: string): readonly string[];
    backfill(instance: string, sourceId: string): void;
  };
  /** Remote deletion lives in the sync manager; absent = local copy only. */
  syncManager?: {
    deleteScope?(
      scope: string,
      within?: LegacyWriteSeal["commit"],
    ): Promise<DeleteScopeResult>;
  } | null;
  /** Called once per scope deletion (see `auditedDeletions`); must not throw. */
  audit?(scope: string): Promise<void>;
  /**
   * What this host already audited, as `scope@tombstone version`. A retry or a
   * sibling connector's follow-up delete (`oura`, then `oura-browser`) finds
   * the scope already tombstoned at the same version and writes no second
   * entry. Lives as long as the host, not the request.
   */
  auditedDeletions: Set<string>;
}

/**
 * The source a connector id names, and the connectors that may hold it.
 * A connector's declared source and streams name its owned scopes. The
 * candidates are every connector whose resolved scopes overlap the source;
 * only scopes inside the selected source join the delete, even when a candidate
 * declares other sources. A connector outside the source is never a candidate.
 */
function sourceOf(
  id: string,
  streamScopes?: Pick<
    StreamScopeResolver,
    | "wholeSourceDeleteScopeNamesFor"
    | "wholeSourceDeleteSourceIdsFor"
    | "connectorNames"
  >,
  storedScopes: readonly string[] = [],
): { scopes: string[]; candidates: string[] } {
  const byConnector = streamScopes
    ? new Map<string, string[]>()
    : scopesByConnector();
  if (streamScopes) {
    const storedKeys = storedScopes.flatMap((scope) => {
      const separator = scope.indexOf(".");
      return separator > 0 ? [scope.slice(0, separator)] : [];
    });
    const knownConnectors = new Set([
      id,
      ...streamScopes.connectorNames(),
      ...storedKeys,
    ]);
    for (const connector of knownConnectors) {
      const owned = new Set([
        ...streamScopes.wholeSourceDeleteScopeNamesFor(connector),
      ]);
      if (owned.size > 0) byConnector.set(connector, [...owned]);
    }
  }
  const named = byConnector.get(id) ?? [];
  const source = new Set(named);
  const candidates = [...byConnector]
    .filter(([, owned]) => owned.some((scope) => source.has(scope)))
    .map(([key]) => key);
  const scopes = new Set(named);
  for (const key of candidates) {
    for (const scope of byConnector.get(key) ?? [])
      if (source.has(scope)) scopes.add(scope);
  }
  return { scopes: [...scopes].sort(), candidates };
}

/** Thrown inside the first hold when no connection serves the source. */
class NotTakenOver extends Error {}

/** A connection cannot be reset when its source binding is missing or mixed. */
export class SourceDeleteMixedConnectionError extends ProtocolError {
  constructor(instance: string) {
    super(
      409,
      "SOURCE_BINDING_REPAIR_REQUIRED",
      `Cannot delete data for connection ${instance}. Repair its source binding with verified declarations for every held stream, then retry.`,
      { instance },
    );
    this.name = "SourceDeleteMixedConnectionError";
  }
}

/** Delete rounds before a source that keeps gaining legacy files is given up on. */
const MAX_ROUNDS = 3;

/**
 * The per-scope results, or `null` when no connector took the source over
 * (nothing was changed; the caller refuses as before). Throws
 * `DeleteTombstoneFailedError` on a failed or incomplete delete,
 * `SourceDeleteContendedError` when writers keep re-adding files and
 * `LegacyWriteRefusedError` when the account is not unswitched.
 */
export async function deleteCanonicalSource(
  deps: CanonicalSourceDeleteDeps,
  connector: string,
  resumed?: SourceDeleteIntent,
): Promise<DeleteScopeResult[] | null> {
  const view = deps.legacyScopeView;
  const { seal } = deps;
  const storedScopes = readStoredScopeNames(deps.storage);
  const ownership = sourceOf(connector, deps.streamScopes, storedScopes);
  const selected = deps.streamScopes?.wholeSourceDeleteSourceIdsFor(connector);
  const protocol = deps.sourceDelete;
  const journal = protocol?.journal;
  const active =
    resumed ??
    journal
      ?.pending()
      .find(
        (intent) =>
          intent.connector === connector ||
          (selected?.length === intent.sourceIds.length &&
            intent.sourceIds.every((sourceId) => selected.includes(sourceId))),
      );
  const { scopes, candidates } = active ?? ownership;
  const source = new Set(scopes);
  const sourceIds = active?.sourceIds ?? selected;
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

  const deleted = new Map<string, DeleteScopeResult>();
  const doneNames = () => [...deleted.keys()];
  let serving: string[] | null = null;

  const sourceConnections = (): string[] => {
    const backfills = new Map<string, string>();
    if (!sourceIds) return [...new Set(candidates.flatMap(connectionsOf))];
    const instances = new Set(
      candidates.flatMap((key) => {
        const bindings = view.connectionsWithSourceOf?.(key);
        if (!bindings) {
          const instances = connectionsOf(key);
          if (instances.length > 0)
            throw new SourceDeleteMixedConnectionError(instances[0]!);
          return [];
        }
        const byInstance = new Map<string, Set<string | null>>();
        for (const binding of bindings) {
          const sources = byInstance.get(binding.instance) ?? new Set();
          sources.add(binding.sourceId);
          byInstance.set(binding.instance, sources);
        }
        return [...byInstance].flatMap(([instance, sources]) => {
          if (sources.size !== 1)
            throw new SourceDeleteMixedConnectionError(instance);
          const [sourceId] = sources;
          if (sourceId !== null)
            return sourceId !== undefined && sourceIds.includes(sourceId)
              ? [instance]
              : [];
          const method = protocol?.binding(instance).method;
          const held = protocol?.heldStreams(instance) ?? [];
          const proved = held.map((stream) =>
            method
              ? (deps.streamScopes?.sourceIdsForStream(method, stream) ?? [])
              : [],
          );
          const inferred = proved[0]?.[0];
          if (
            !inferred ||
            !sourceIds.includes(inferred) ||
            proved.some((ids) => ids.length !== 1 || ids[0] !== inferred)
          )
            throw new SourceDeleteMixedConnectionError(instance);
          backfills.set(instance, inferred);
          return [instance];
        });
      }),
    );
    if (protocol) {
      // The registered source is authoritative even for connections whose
      // method has no compatibility view. Invalidate generation-one empty
      // connections too, so stale work cannot use their pre-delete binding.
      for (const sourceId of sourceIds)
        for (const { instance } of protocol.listConnections(sourceId)) {
          const binding = protocol.binding(instance);
          if (!binding.empty || binding.generation === 1)
            instances.add(instance);
        }
      for (const [instance, sourceId] of backfills)
        protocol.backfill(instance, sourceId);
    }
    return [...instances];
  };

  /** One scope completed: remember it and audit it once per deletion. */
  const complete = async (result: DeleteScopeResult) => {
    deleted.set(result.scope, result);
    const key = `${result.scope}@${result.steps.gateway.version ?? "none"}`;
    if (deps.auditedDeletions.has(key)) return;
    deps.auditedDeletions.add(key);
    await deps.audit?.(result.scope);
  };

  const hasLegacyVersions = (scope: string) =>
    deps.storage.listVersions(scope, { limit: 1, offset: 0 }).length > 0;

  const run = async (intent?: SourceDeleteIntent) => {
    if (intent) serving = [...intent.instances];
    let toDelete = scopes;
    for (let round = 1; ; round++) {
      for (const scope of toDelete) {
        const within: LegacyWriteSeal["commit"] = intent
          ? (seal.commitRemoval ?? seal.commit).bind(seal)
          : round > 1 || deleted.size > 0
            ? seal.commit.bind(seal)
            : (write) =>
                seal.commit((hold) => {
                  // Ownership is the overlap rule of `sourceOf`: some scope of
                  // the source is served by connections, and some connector
                  // whose scopes overlap it took it over. A sibling that owns
                  // the shared scopes does not refuse the delete: `oura` and
                  // `oura-browser` bind the same `oura.*` scopes, so a delete
                  // named `oura` is the right call when `oura-browser` holds
                  // the rows, and the reset below resets every such candidate
                  // (`oura-browser` too), because erasing the files while its
                  // rows stayed would let them show again. A connector with
                  // no overlap is never a candidate.
                  if (
                    !scopes.some((owned) => view.ownsScope(owned)) ||
                    !candidates.some((key) => view.connectorTookOver?.(key))
                  ) {
                    throw new NotTakenOver();
                  }
                  // Validate every binding before the first tombstone. A reset
                  // clears all rows for an instance, so ambiguous bindings fail closed.
                  serving ??= sourceConnections();
                  return write(hold);
                });
        let result: DeleteScopeResult;
        try {
          result = await deleteDurably(scope, within);
        } catch (err) {
          if (err instanceof DeleteCleanupFailedError) {
            // The delete finished; only the cleanup after it failed.
            await complete(err.result);
            throw new DeleteTombstoneFailedError(
              {
                scope,
                result: err.result,
                deleted: doneNames(),
                cause: err.message,
              },
              `${scope} was deleted, but cleaning up after it failed (${err.message}); ${doneNames().join(", ")} deleted and nothing was reset. Retry to finish.`,
            );
          }
          if (
            doneNames().length > 0 &&
            !(err instanceof NotTakenOver) &&
            !(err instanceof LegacyWriteRefusedError) &&
            !(err instanceof DeleteTombstoneFailedError)
          ) {
            throw new DeleteTombstoneFailedError(
              { scope, deleted: doneNames(), cause: String(err) },
              `Deleting ${scope} failed (${err instanceof Error ? err.message : String(err)}); ${doneNames().join(", ")} already deleted and nothing was reset. Retry to finish.`,
            );
          }
          throw err;
        }
        const failedStep = (["gateway", "storage", "local"] as const).find(
          (step) => result.steps[step].status === "failed",
        );
        if (failedStep) {
          const done = doneNames();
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
        // A local-only delete (no gateway delete port, or no tombstone
        // landed) leaves a remote copy that sync brings back, so nothing is
        // reset and the source is not reported deleted until a retry gets a
        // durable one.
        if (!result.durable) {
          throw new DeleteTombstoneFailedError(
            { scope, result, deleted: doneNames() },
            `The gateway tombstone of ${scope} did not land (${
              result.steps.gateway.reason ?? "not durable"
            }); only the local copy was deleted and nothing was reset. Retry to finish.`,
          );
        }
        if (intent && parseDataScopeContract(scope).ok) {
          // Erase unindexed files and prepared imports too. The version
          // worker only erases versions covered by the tombstone.
          await within((hold) => deps.storage.deleteScope(scope, hold));
        }
        await complete(result);
      }

      // One hold: re-read every scope, and only when none gained a legacy
      // version reset what serves the source (rows that arrived during the
      // deletes go too). Every connection is tried; the first failure is
      // rethrown (the files are gone, and the retry resets what still holds
      // rows).
      const verifyAndReset = () => {
        const streamScopes = deps.streamScopes;
        const latestStoredScopes = streamScopes
          ? readStoredScopeNames(deps.storage).filter((scope) =>
              source.has(scope),
            )
          : [];
        const verifyScopes = new Set([...scopes, ...latestStoredScopes]);
        const regained = [...verifyScopes].filter(hasLegacyVersions);
        if (regained.length > 0) return regained;
        const connectionsToReset = serving ?? [];
        if (intent && journal) {
          journal.complete(intent, () => {
            for (const instance of connectionsToReset)
              deps.resetConnection(instance);
          });
          return [];
        }
        let failure: unknown = null;
        for (const instance of connectionsToReset) {
          try {
            deps.resetConnection(instance);
          } catch (err) {
            failure ??= err;
          }
        }
        deps.logger.info(
          {
            connector,
            scopes: deleted.size,
            resetConnections: connectionsToReset.length,
            failed: failure !== null,
          },
          "Deleted a taken-over source and reset its connections",
        );
        if (failure !== null) throw failure;
        return [];
      };
      const stale = intent
        ? await seal.remove(verifyAndReset)
        : await seal.commit(verifyAndReset);
      if (stale.length === 0) break;
      if (round >= MAX_ROUNDS) {
        throw new SourceDeleteContendedError({ scopes: stale });
      }
      toDelete = stale;
    }
    return scopes.map((scope) => deleted.get(scope)!);
  };

  try {
    if (!journal || !protocol) return await run();
    const intent =
      active ??
      (await seal.commit(() =>
        journal.prepare(() => {
          if (
            !scopes.some((scope) => view.ownsScope(scope)) ||
            !candidates.some((key) => view.connectorTookOver?.(key))
          )
            return null;
          if (!sourceIds?.length) return null;
          if (sourceIds.length !== 1)
            throw new ProtocolError(
              409,
              "SOURCE_DELETE_AMBIGUOUS",
              "Select one source to delete.",
              { connector, sourceIds },
            );
          const overlapping = journal
            .pending()
            .find(
              (pending) =>
                pending.sourceIds.some((sourceId) =>
                  sourceIds.includes(sourceId),
                ) || pending.scopes.some((scope) => source.has(scope)),
            );
          if (overlapping) throw new SourceDeleteContendedError({ scopes });
          return {
            id: protocol.newId(),
            connector,
            sourceIds,
            scopes,
            candidates,
            instances: sourceConnections(),
          };
        }),
      ));
    if (!intent) return null;
    return (await journal.run(intent, () => run(intent))) ?? [];
  } catch (err) {
    if (err instanceof NotTakenOver) return null;
    throw err;
  }
}
