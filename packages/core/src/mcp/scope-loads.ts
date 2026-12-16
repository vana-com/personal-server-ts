/**
 * MCP reads on a server that loads scopes per request. A scope that could not
 * be loaded must be named to the person, never answered as "no data".
 */
import {
  failedLoad,
  isScopePattern,
  scopePatternCovers,
  type ScopeLoad,
  type ScopeLoadFailure,
} from "../sync/scope-load.js";
import { McpDataReadError, type McpDataReadClient } from "./read-client.js";

const UNREACHABLE = "Vana can't reach your data right now. Try again shortly.";
const MESSAGES: Record<ScopeLoadFailure, string> = {
  gateway_unavailable: UNREACHABLE,
  storage_unavailable: UNREACHABLE,
  object_missing: UNREACHABLE,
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
  readonly retryable: boolean;

  constructor(
    readonly scope: string,
    load: UnavailableLoad,
  ) {
    const message =
      load.state === "deleted"
        ? "This source was disconnected."
        : MESSAGES[load.reason];
    super(load.state === "deleted" ? 410 : 503, {
      error: { errorCode: "SCOPE_UNAVAILABLE", message },
    });
    this.retryable = load.state === "failed" && load.retryable;
  }
}

const SOURCE_NAMES: Record<string, string> = {
  chatgpt: "ChatGPT",
  github: "GitHub",
  linkedin: "LinkedIn",
  youtube: "YouTube",
  icloud: "iCloud",
};

function sourceName(scope: string): string {
  const source = scope.split(".")[0]!;
  if (source === "*") return "Your data";
  return (
    SOURCE_NAMES[source] ?? source.charAt(0).toUpperCase() + source.slice(1)
  );
}

/** "ChatGPT couldn't be loaded, so these results don't include it." */
export function partialResultsNotice(scopes: readonly string[]): string {
  const names = [...new Set(scopes.map(sourceName))];
  const last = names.pop()!;
  return names.length === 0
    ? `${last} couldn't be loaded, so these results don't include it.`
    : `${names.join(", ")} and ${last} couldn't be loaded, so these results don't include them.`;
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
    if (load) throw new McpScopeUnavailableError(scope, load);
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
          isScopePattern(load.scope) &&
          (scopePatternCovers(load.scope, `${prefix}x`) || prefix === ""),
      );
      if (listing) throw new McpScopeUnavailableError(listing.scope, listing);
      const listed = await client.listScopes(params);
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
      return client.readScopeBlocks(params);
    },
    async readRawScopeFile(params) {
      check(params.scope);
      return client.readRawScopeFile(params);
    },
    ...(client.readBlockManifest && {
      async readBlockManifest(params: { scope: string; grantId: string }) {
        check(params.scope);
        return client.readBlockManifest!(params);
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
