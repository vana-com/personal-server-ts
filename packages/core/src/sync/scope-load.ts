/**
 * What happened when a server that holds no full copy loaded one scope for a
 * read. Only `loaded` and `absent` say anything about the data. A reader must
 * name a `failed` scope and never report it as empty.
 *
 * The state and reason names are the ones the hosted stream reader uses
 * (`localdb/hosted-reader.ts`), so one host can report both kinds of source.
 */
import type { IndexEntry } from "../storage/index/types.js";

export type ScopeLoadFailure =
  /** The Gateway did not answer, or the server's registration is not known. */
  | "gateway_unavailable"
  | "storage_unavailable"
  /** The registry names a file that storage does not hold. */
  | "object_missing"
  /** The file does not decrypt or parse. */
  | "unreadable"
  /** The server was not given the key the file names. */
  | "key_mismatch"
  | "account_mode_unknown"
  /** The account reads streams, and this server has no stream reader. */
  | "stream_sync_unavailable"
  /** The call asked for no more scopes than it got. Nothing is wrong with it. */
  | "over_limit";

export type ScopeLoad =
  | {
      readonly scope: string;
      readonly state: "loaded";
      /**
       * Set by a server whose local files are only a cache: the local file
       * that is the registry's current version. No other file may be read.
       */
      readonly file?: IndexEntry;
    }
  /** The registry was asked and has no file for the scope. */
  | { readonly scope: string; readonly state: "absent" }
  | { readonly scope: string; readonly state: "deleted" }
  | {
      readonly scope: string;
      readonly state: "failed";
      readonly reason: ScopeLoadFailure;
      readonly retryable: boolean;
    };

export type FailedScopeLoad = Extract<ScopeLoad, { state: "failed" }>;

export function failedLoad(
  scope: string,
  reason: ScopeLoadFailure,
): FailedScopeLoad {
  return {
    scope,
    state: "failed",
    reason,
    retryable:
      reason === "gateway_unavailable" ||
      reason === "storage_unavailable" ||
      reason === "account_mode_unknown",
  };
}

/** A grant may name every scope under a source (`chatgpt.*`), or all (`*`). */
export function isScopePattern(scope: string): boolean {
  return scope === "*" || scope.endsWith(".*");
}

export function scopePatternCovers(pattern: string, scope: string): boolean {
  return (
    pattern === "*" ||
    pattern === scope ||
    (pattern.endsWith(".*") && scope.startsWith(pattern.slice(0, -1)))
  );
}

/**
 * The one rule for a search of at most `limit` scopes: it takes the first that
 * loaded, in the order asked and by name within a pattern. What has no data to
 * search (failed, deleted, absent, or a pattern over nothing) takes no place
 * and keeps its own state. Loaded scopes beyond the limit are `over_limit`.
 */
export function takePlaces(
  asked: readonly string[],
  loads: readonly ScopeLoad[],
  limit: number,
): ScopeLoad[] {
  const taken = new Map<string, ScopeLoad>();
  let left = limit;
  // A scope that a name and a later pattern both loaded takes one place.
  const once = loads.filter(
    (load, i) => loads.findIndex(({ scope }) => scope === load.scope) === i,
  );
  for (const entry of asked) {
    const found = once
      .filter(
        ({ scope }) => !taken.has(scope) && scopePatternCovers(entry, scope),
      )
      .sort((x, y) => (x.scope < y.scope ? -1 : 1));
    for (const load of found) {
      const isOver = load.state === "loaded" && left === 0;
      taken.set(
        load.scope,
        isOver ? failedLoad(load.scope, "over_limit") : load,
      );
      if (load.state === "loaded" && !isOver) left -= 1;
    }
  }
  return [...taken.values()];
}

/** How many scopes may fail beyond the limit before no more are tried. */
const MAX_FAILED_PLACES = 20;

/**
 * Load for `takePlaces`, and no more than it needs: as many scopes as places
 * are left, then the next ones instead of those that had nothing to search. An
 * outage ends it: what was not tried by then is `over_limit` too.
 */
export async function loadPlaces(
  asked: readonly string[],
  limit: number,
  loadSome: (scopes: string[]) => Promise<readonly ScopeLoad[]>,
): Promise<ScopeLoad[]> {
  const found: ScopeLoad[] = [];
  let taken: ScopeLoad[] = [];
  let next = 0;
  let left = limit;
  let failed = 0;
  while (
    next < asked.length &&
    left > 0 &&
    failed < limit + MAX_FAILED_PLACES
  ) {
    const some = asked.slice(next, next + left);
    next += some.length;
    found.push(...(await loadSome(some)));
    failed = found.filter(({ state }) => state === "failed").length;
    taken = takePlaces(asked.slice(0, next), found, limit);
    left = limit - taken.filter(({ state }) => state === "loaded").length;
  }
  const known = new Set(taken.map(({ scope }) => scope));
  return [
    ...taken,
    ...asked
      .slice(next)
      .filter((scope) => !known.has(scope))
      .map((scope) => failedLoad(scope, "over_limit")),
  ];
}
