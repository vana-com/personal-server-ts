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
  // The rest are about one stream source.
  /** Not loaded within one read's wait. The load goes on. */
  | "loading"
  | "too_large"
  /** What was asked for does not fit in memory together. */
  | "over_budget"
  /** A listed hash was evicted and the current snapshot does not cover it. */
  | "history_unavailable"
  /** The source is in a format this server does not know. */
  | "update_required"
  /** The data decrypts and is not what its log says it is. */
  | "invalid_data"
  /** No source of this server goes by the name, so nobody looked for data. */
  | "unknown_name"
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
      /** Set when the load already knows it, so a listing need not ask. */
      readonly collectedAt?: string;
      /** The last import of the scope did not finish: some of it may be missing. */
      readonly incomplete?: true;
      /**
       * Set when the scopes of one request do not fit in memory together: load
       * the scope again, by itself, right before it is read.
       */
      readonly inTurn?: true;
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

/** The same order on every server, whatever its locale. */
export const compareNames = (x: string, y: string) =>
  x < y ? -1 : x > y ? 1 : 0;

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
      reason === "history_unavailable" ||
      reason === "account_mode_unknown" ||
      reason === "loading",
  };
}

/** Names of sources that title case gets wrong. */
const SOURCE_NAMES: Readonly<Record<string, string>> = {
  chatgpt: "ChatGPT",
  doordash: "DoorDash",
  github: "GitHub",
  groupme: "GroupMe",
  heb: "H-E-B",
  icloud: "iCloud",
  icloud_notes: "iCloud Notes",
  imessage: "iMessage",
  linkedin: "LinkedIn",
  tiktok: "TikTok",
  usaa: "USAA",
  whatsapp: "WhatsApp",
  whatsapp_web: "WhatsApp",
  whoop: "WHOOP",
  ynab: "YNAB",
  youtube: "YouTube",
};

/** The source a scope or pattern reads from, as a person knows it. */
export function scopeSourceName(scope: string): string | null {
  const source = scope.replace(/^pdpp\./, "").split(".")[0]!;
  if (source === "*") return null;
  return (
    SOURCE_NAMES[source] ??
    source
      .split(/[_-]/)
      .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
      .join(" ")
  );
}

/** What to tell a person about a scope that has no answer. */
export function scopeLoadMessage(
  load: Extract<ScopeLoad, { state: "failed" | "deleted" }>,
): string {
  if (load.state === "deleted") return "This source was disconnected.";
  const name = scopeSourceName(load.scope);
  const data = name === null ? "data" : `${name} data`;
  switch (load.reason) {
    case "object_missing":
      // Missing for good, unless a rewrite of the source is still settling.
      if (!load.retryable)
        return "Part of this source is missing from Vana's storage.";
      return "Vana can't reach your data right now. Try again shortly.";
    case "gateway_unavailable":
    case "storage_unavailable":
      return "Vana can't reach your data right now. Try again shortly.";
    case "unreadable":
    case "key_mismatch":
      return "Always-on needs to be set up again in Vana.";
    case "account_mode_unknown":
      return "Vana is still checking your account. Try again shortly.";
    case "stream_sync_unavailable":
    case "update_required":
      return "Always-on needs an update before it can read this source.";
    case "unknown_name":
      return "Always-on has no source under this name. Ask for a name such as pdpp.github.profile.";
    case "over_limit":
      return "This source was left out of this search.";
    case "loading":
      return `Your ${data} is still loading. Try again in a few seconds.`;
    case "too_large":
      return `Your ${data} is too large for always-on right now. Open Vana on your computer to use it.`;
    case "history_unavailable":
      return `Vana can't verify the history of your ${data} right now. Try again later.`;
    case "over_budget":
      return "That is too much data for always-on to read at once. Ask about one source at a time.";
    case "invalid_data":
      return `Always-on can't read your ${data}. Open Vana on your computer to use it.`;
  }
}

/** "ChatGPT" or "ChatGPT, Spotify and your data", each source once. */
export function namedSources(scopes: readonly string[]): string {
  const names = [
    ...new Set(scopes.map((scope) => scopeSourceName(scope) ?? "your data")),
  ];
  const last = names.pop()!;
  return names.length === 0 ? last : `${names.join(", ")} and ${last}`;
}

/** What to tell the person about scopes whose last import did not finish. */
export function incompleteNotice(scopes: readonly string[]): string {
  return `The last import of ${namedSources(scopes)} didn't finish, so some of it may be missing.`;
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
  // A scope that a name and a later pattern both loaded takes one place, and
  // keeps the state of its latest load: a later batch saw newer data.
  const once = [...new Map(loads.map((load) => [load.scope, load])).values()];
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
