/**
 * MCP reads on a server that loads scopes per request. A scope that could not
 * be loaded must be named to the person, never answered as "no data".
 */
import {
  failedLoad,
  isScopePattern,
  scopePatternCovers,
  takePlaces,
  type ScopeLoad,
  type ScopeLoadFailure,
} from "../sync/scope-load.js";
import { McpDataReadError, type McpDataReadClient } from "./read-client.js";

const UNREACHABLE = "Vana can't reach your data right now. Try again shortly.";
const MESSAGES: Record<ScopeLoadFailure, string> = {
  gateway_unavailable: UNREACHABLE,
  storage_unavailable: UNREACHABLE,
  object_missing: "Part of this source is missing from Vana's storage.",
  unreadable: "Always-on needs to be set up again in Vana.",
  key_mismatch: "Always-on needs to be set up again in Vana.",
  account_mode_unknown:
    "Vana is still checking your account. Try again shortly.",
  stream_sync_unavailable:
    "Always-on needs an update before it can read this source.",
  over_limit: "This source was left out of this search.",
};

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
  return load.state === "deleted"
    ? new McpScopeUnavailableError(
        scope,
        410,
        "This source was disconnected.",
        false,
      )
    : new McpScopeUnavailableError(
        scope,
        503,
        MESSAGES[load.reason],
        load.retryable,
      );
}

/** A scope whose read got no answer, such as one that ran out of time. */
export const unansweredScope = (scope: string): McpScopeUnavailableError =>
  new McpScopeUnavailableError(scope, 503, UNREACHABLE, true);

const SOURCE_NAMES: Record<string, string> = {
  chatgpt: "ChatGPT",
  github: "GitHub",
  linkedin: "LinkedIn",
  youtube: "YouTube",
  icloud: "iCloud",
};

/** The source a scope belongs to, as the notices name it. */
export function sourceName(scope: string): string {
  const source = scope.replace(/^pdpp\./, "").split(".")[0]!;
  if (source === "*") return "Your data";
  return (
    SOURCE_NAMES[source] ?? source.charAt(0).toUpperCase() + source.slice(1)
  );
}

function sourceNames(scopes: readonly string[]): string {
  const names = [...new Set(scopes.map(sourceName))];
  const last = names.pop()!;
  return names.length === 0 ? last : `${names.join(", ")} and ${last}`;
}

/** "ChatGPT couldn't be loaded, so these results don't include it." */
export function partialResultsNotice(scopes: readonly string[]): string {
  const them = new Set(scopes.map(sourceName)).size === 1 ? "it" : "them";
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

/**
 * Refuse, per scope, what `loads` says could not be loaded, and whatever it
 * does not cover: the local copy of that is as old as its last load, and may
 * since have been deleted.
 */
export function withScopeLoads(
  client: McpDataReadClient,
  loads: readonly ScopeLoad[],
): McpDataReadClient {
  const unavailable = loads.filter(
    (load): load is UnavailableLoad =>
      load.state === "failed" || load.state === "deleted",
  );
  const isCovered = (scope: string) =>
    loads.some(
      (load) =>
        scopePatternCovers(load.scope, scope) ||
        (isScopePattern(scope) && scopePatternCovers(scope, load.scope)),
    );

  const find = (scope: string) =>
    unavailable.find((load) => load.scope === scope) ??
    // A grant pattern whose listing failed hides every scope it covers.
    unavailable.find((load) => scopePatternCovers(load.scope, scope)) ??
    (isScopePattern(scope)
      ? unavailable.find((load) => scopePatternCovers(scope, load.scope))
      : undefined) ??
    (isCovered(scope) ? undefined : failedLoad(scope, "gateway_unavailable"));
  const check = (scope: string) => {
    const load = find(scope);
    if (load) throw unavailableError(scope, load);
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
          isScopePattern(load.scope) &&
          (scopePatternCovers(load.scope, `${prefix}x`) || prefix === ""),
      );
      if (listing) throw unavailableError(listing.scope, listing);
      const listed = await toldAsUnavailable(
        `${prefix}*`,
        client.listScopes(params),
      );
      const scopes = listed.scopes.filter((row) => isCovered(row.scope));
      const known = new Set(scopes.map((row) => row.scope));
      // Named here so that a caller tries them and learns why they are missing.
      const missing = unavailable.filter(
        (load) => load.scope.startsWith(prefix) && !known.has(load.scope),
      );
      return {
        ...listed,
        scopes: [
          ...scopes,
          ...missing.map((load) => ({
            scope: load.scope,
            latestCollectedAt: "",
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
      return client.getScopeMetadata(scope, grantId);
    },
    async readScopeBlocks(params) {
      check(params.scope);
      return toldAsUnavailable(params.scope, client.readScopeBlocks(params));
    },
    async readRawScopeFile(params) {
      check(params.scope);
      return toldAsUnavailable(params.scope, client.readRawScopeFile(params));
    },
    ...(client.readBlockManifest && {
      async readBlockManifest(params: { scope: string; grantId: string }) {
        check(params.scope);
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
