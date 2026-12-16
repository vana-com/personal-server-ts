/**
 * MCP reads on a server that loads scopes per request, from files or from
 * streams. A scope that could not be loaded must be named to the person, never
 * answered as "no data".
 */
import {
  failedLoad,
  isScopePattern,
  scopeLoadMessage,
  scopePatternCovers,
  scopeSourceName,
  type ScopeLoad,
} from "../sync/scope-load.js";
import { McpDataReadError, type McpDataReadClient } from "./read-client.js";

type UnavailableLoad = Extract<ScopeLoad, { state: "failed" | "deleted" }>;

/** A read of a scope that was not loaded. Carries what to tell the person. */
export class McpScopeUnavailableError extends McpDataReadError {
  constructor(
    readonly scope: string,
    status: number,
    message: string,
    readonly retryable: boolean,
  ) {
    super(status, { error: { errorCode: "SCOPE_UNAVAILABLE", message } });
  }
}

function unavailableError(
  scope: string,
  load: UnavailableLoad,
): McpScopeUnavailableError {
  return new McpScopeUnavailableError(
    scope,
    load.state === "deleted" ? 410 : 503,
    scopeLoadMessage(load),
    load.state === "failed" && load.retryable,
  );
}

/** "ChatGPT couldn't be loaded, so these results don't include it." */
export function partialResultsNotice(scopes: readonly string[]): string {
  const names = [
    ...new Set(scopes.map((scope) => scopeSourceName(scope) ?? "Your data")),
  ];
  const last = names.pop()!;
  return names.length === 0
    ? `${last} couldn't be loaded, so these results don't include it.`
    : `${names.join(", ")} and ${last} couldn't be loaded, so these results don't include them.`;
}

/**
 * A source can stop being readable after its load. The refusal of that read
 * says whether to try again, and is told as any other unavailable scope.
 */
async function toldAsUnavailable<T>(
  scope: string,
  read: Promise<T>,
): Promise<T> {
  try {
    return await read;
  } catch (err) {
    const refusal =
      err instanceof McpDataReadError
        ? (
            err.body as {
              error?: { message?: unknown; details?: { retryable?: unknown } };
            } | null
          )?.error
        : undefined;
    if (
      typeof refusal?.message === "string" &&
      typeof refusal.details?.retryable === "boolean"
    )
      throw new McpScopeUnavailableError(
        scope,
        (err as McpDataReadError).status,
        refusal.message,
        refusal.details.retryable,
      );
    throw err;
  }
}

/**
 * Refuse, per scope, what `loads` says could not be loaded, and whatever it
 * does not cover: the local copy of that is as old as its last load, and may
 * since have been deleted. `reload` loads the scopes that did not fit in memory
 * together, each right before its read.
 */
export function withScopeLoads(
  client: McpDataReadClient,
  loads: readonly ScopeLoad[],
  reload?: (scope: string) => Promise<readonly ScopeLoad[]>,
): McpDataReadClient {
  const unavailable = loads.filter(
    (load): load is UnavailableLoad =>
      load.state === "failed" || load.state === "deleted",
  );
  const loaded = new Map(
    loads.flatMap((load) =>
      load.state === "loaded" ? [[load.scope, load] as const] : [],
    ),
  );
  const isCovered = (scope: string) =>
    loads.some(
      (load) =>
        scopePatternCovers(load.scope, scope) ||
        (isScopePattern(scope) && scopePatternCovers(scope, load.scope)),
    );

  const find = (scope: string) =>
    loaded.has(scope)
      ? undefined
      : (unavailable.find((load) => load.scope === scope) ??
        // A grant pattern whose listing failed hides every scope it covers.
        unavailable.find((load) => scopePatternCovers(load.scope, scope)) ??
        (isScopePattern(scope)
          ? unavailable.find((load) => scopePatternCovers(scope, load.scope))
          : undefined) ??
        (isCovered(scope)
          ? undefined
          : failedLoad(scope, "gateway_unavailable")));
  const check = (scope: string) => {
    const load = find(scope);
    if (load) throw unavailableError(scope, load);
  };

  const ready = async (scope: string) => {
    check(scope);
    if (!loaded.get(scope)?.inTurn || !reload) return;
    const [load] = await reload(scope);
    if (load?.state === "failed" || load?.state === "deleted")
      throw unavailableError(scope, load);
  };

  return {
    ...client,
    scopesUnder: (pattern) =>
      loads
        .filter(
          (load) =>
            load.state !== "absent" && scopePatternCovers(pattern, load.scope),
        )
        .map((load) => load.scope),
    async listScopes(params = {}) {
      const prefix = params.scopePrefix ?? "";
      const listing = unavailable.find(
        (load) =>
          scopePatternCovers(load.scope, `${prefix}x`) &&
          // With something loaded under it, only a part of it failed.
          ![...loaded.keys()].some((scope) =>
            scopePatternCovers(load.scope, scope),
          ),
      );
      if (listing) throw unavailableError(listing.scope, listing);
      const listed = await client.listScopes(params);
      const scopes = listed.scopes.filter((row) => isCovered(row.scope));
      const known = new Set(scopes.map((row) => row.scope));
      // Named here so that a caller tries them and learns why they are missing.
      const missing = loads.filter(
        (load) =>
          load.state !== "absent" &&
          load.scope.startsWith(prefix) &&
          !known.has(load.scope),
      );
      return {
        ...listed,
        scopes: [
          ...scopes,
          ...missing.map((load) => ({
            scope: load.scope,
            latestCollectedAt:
              (load.state === "loaded" && load.collectedAt) || "",
            versionCount: 0,
          })),
        ],
        total:
          listed.total -
          (listed.scopes.length - scopes.length) +
          missing.length,
      };
    },
    async getScopeMetadata(scope, grantId) {
      check(scope);
      const load = loaded.get(scope);
      if (load?.collectedAt !== undefined)
        return { scope, collectedAt: load.collectedAt };
      // To ask would load the source, in place of one that a read needs.
      return load?.inTurn ? { scope } : client.getScopeMetadata(scope, grantId);
    },
    async readScopeBlocks(params) {
      await ready(params.scope);
      return toldAsUnavailable(params.scope, client.readScopeBlocks(params));
    },
    async readRawScopeFile(params) {
      await ready(params.scope);
      return toldAsUnavailable(params.scope, client.readRawScopeFile(params));
    },
    ...(client.readBlockManifest && {
      async readBlockManifest(params: { scope: string; grantId: string }) {
        await ready(params.scope);
        return toldAsUnavailable(
          params.scope,
          client.readBlockManifest!(params),
        );
      },
    }),
    ...(client.searchScopeIndex && {
      async searchScopeIndex(
        params: Parameters<
          NonNullable<McpDataReadClient["searchScopeIndex"]>
        >[0],
      ) {
        // The bounded read that follows a missing index names the failure.
        if (find(params.scope)) return { status: "missing" as const };
        return client.searchScopeIndex!(params);
      },
    }),
  };
}
