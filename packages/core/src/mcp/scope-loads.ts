/**
 * MCP reads on a server that loads scopes per request, from files or from
 * streams. A scope that could not be loaded must be named to the person, never
 * answered as "no data".
 */
import {
  compareNames,
  failedLoad,
  isScopePattern,
  scopeLoadMessage,
  scopePatternCovers,
  scopeSourceName,
  takePlaces,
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
    /** Left out only for the room others took: a read of it alone works. */
    readonly isReadableAlone = false,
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
    load.state === "failed" && load.reason === "over_budget",
  );
}

/** A scope whose read got no answer, such as one that ran out of time. */
export const unansweredScope = (scope: string): McpScopeUnavailableError =>
  unavailableError(scope, failedLoad(scope, "gateway_unavailable"));

/** The source a scope belongs to, as the notices name it. */
export const sourceName = (scope: string): string =>
  scopeSourceName(scope) ?? "Your data";

const namesOf = (scopes: readonly string[]) => [
  ...new Set(scopes.map(sourceName)),
];

function sourceNames(scopes: readonly string[]): string {
  const names = namesOf(scopes);
  const last = names.pop()!;
  return names.length === 0 ? last : `${names.join(", ")} and ${last}`;
}

/** "ChatGPT couldn't be loaded, so these results don't include it." */
export function partialResultsNotice(scopes: readonly string[]): string {
  const them = namesOf(scopes).length === 1 ? "it" : "them";
  return `${sourceNames(scopes)} couldn't be loaded, so these results don't include ${them}.`;
}

/**
 * For scopes whose first pages were searched before a later one failed.
 * `retry` says whether trying again can help.
 */
export function partlySearchedNotice(
  scopes: readonly string[],
  retry: boolean,
): string {
  return `Only a part of ${sourceNames(scopes)} could be searched.${retry ? " Try again shortly." : ""}`;
}

/**
 * For scopes that took longer than their share of a search's time. Trying the
 * same search again would not help, but a scope searched alone gets all of the
 * time. The advice names scopes, because a source's scopes share it too.
 */
export function slowSourcesNotice(
  scopes: readonly string[],
  isSearched: (scope: string) => boolean,
): string {
  const partly = scopes.filter(isSearched);
  const left = scopes.filter((scope) => !isSearched(scope));
  return [
    ...(left.length > 0
      ? [`${sourceNames(left)} took too long to search beside the others.`]
      : []),
    ...(partly.length > 0
      ? [`Only a part of ${sourceNames(partly)} could be searched in time.`]
      : []),
    scopes.length === 1
      ? `Search ${scopes[0]} on its own to reach more of it.`
      : "Search each scope marked scope_search_timeout on its own to reach more of it.",
  ].join(" ");
}

/**
 * A read can be refused after its scope was loaded, for one because the grant
 * could not be checked. A refusal that says whether to try again is told as
 * any other unavailable scope.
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

type ListedRow = Awaited<
  ReturnType<McpDataReadClient["listScopes"]>
>["scopes"][number];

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
    scopesChangePerCall: true,
    scopesUnder: (pattern) =>
      loads
        .filter(
          (load) =>
            load.state !== "absent" && scopePatternCovers(pattern, load.scope),
        )
        .map((load) => load.scope),
    loadedForSearch(asked, maxScopes) {
      const taken = takePlaces(asked, loads, maxScopes);
      const named = new Set(taken.map(({ scope }) => scope));
      const scopes: string[] = [];
      const skipped: string[] = [];
      const missing: McpScopeUnavailableError[] = [];
      for (const load of taken)
        if (load.state === "failed" && load.reason === "over_limit")
          skipped.push(load.scope);
        else if (load.state === "failed" || load.state === "deleted")
          missing.push(unavailableError(load.scope, load));
        // A scope without data answers so itself when it is read by name.
        else if (load.state === "loaded" || !isScopePattern(load.scope))
          scopes.push(load.scope);
      // A scope is left out only for one that took its place. Left out with a
      // place free, it was loaded for other grants: an empty answer would read
      // as "no data", so it is missing and can be tried again.
      const placed = taken.filter(({ state }) => state === "loaded").length;
      if (placed < maxScopes)
        missing.push(...skipped.splice(0).map(unansweredScope));
      // Covered by the failed load of a wider pattern, or by no load at all.
      for (const scope of asked) {
        const load = named.has(scope) ? undefined : find(scope);
        const isAnswered =
          isScopePattern(scope) &&
          taken.some((other) => scopePatternCovers(scope, other.scope));
        if (load && !isAnswered) missing.push(unavailableError(scope, load));
      }
      return { scopes, skipped, unavailable: missing };
    },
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
      // The loads already say which scopes there are, each failed one too. To
      // ask the reader again could wait for a source all over.
      const rows = new Map<string, ListedRow>();
      for (const load of loads)
        if (load.state !== "absent" && load.scope.startsWith(prefix))
          rows.set(load.scope, {
            scope: load.scope,
            latestCollectedAt:
              (load.state === "loaded" && load.collectedAt) || "",
            versionCount: 0,
          });
      // A server with its own full copy loads a pattern without naming what is
      // under it. Its listing waits for nothing.
      const unnamed = [...loaded.keys()].filter(isScopePattern);
      if (unnamed.length > 0) {
        const own = await client.listScopes(params);
        for (const pattern of unnamed) rows.delete(pattern);
        for (const row of own.scopes)
          if (isCovered(row.scope)) rows.set(row.scope, row);
      }
      const offset = params.offset ?? 0;
      const limit = params.limit ?? rows.size;
      return {
        status: 200,
        // By name, so that a search can continue where it stopped.
        scopes: [...rows.values()]
          .sort((x, y) => compareNames(x.scope, y.scope))
          .slice(offset, offset + limit),
        total: rows.size,
        limit,
        offset,
      };
    },
    async getScopeMetadata(scope, grantId) {
      check(scope);
      const load = loaded.get(scope);
      if (load?.collectedAt !== undefined)
        return {
          scope,
          collectedAt: load.collectedAt,
          // Listed from the loaded source, which is what a read serves from.
          hasBlocks: true,
          ...(load.incomplete && { incomplete: true }),
        };
      // To ask would load the source, in place of one that a read needs.
      if (load?.inTurn) return { scope, unchecked: true };
      // The load has already looked. To ask again loads the source once more
      // for every such scope, and a slow answer would read as "indexing".
      if (loads.some((one) => one.scope === scope && one.state === "absent"))
        return { scope, absent: true };
      return client.getScopeMetadata(scope, grantId);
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
