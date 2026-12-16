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
