import {
  isBodyPieceBlobName,
  isLogStream,
  isSegmentBlobName,
  isSnapshotPartBlobName,
  parseBlobName,
  parseScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import {
  LEGACY_SCOPE_BINDINGS,
  legacyAliasScopes,
} from "../legacy-projection/index.js";
import { isWriteScopeEntry } from "./data-write.js";
import { isReservedSystemConnector, isSystemScope } from "./reserved-scopes.js";
import { sourceStreams } from "../stream-sync-read/declarations/source-streams.generated.js";
import { scopePatternCovers } from "../sync/scope-load.js";
import {
  createGrantedSources,
  type SourceNames,
} from "../localdb/granted-sources.js";

/** The names a hosted server's reader goes by. */
export const HOSTED_SOURCE_NAMES: SourceNames = {
  streamScopeDeclarations: sourceStreams,
  aliasScopes: () => LEGACY_SCOPE_BINDINGS.keys(),
  aliasTargets: legacyAliasScopes,
};

const grantedSources = createGrantedSources(HOSTED_SOURCE_NAMES);

export interface HostedReadAccess {
  /**
   * The stored sources the grants name, by connector; "all" for a grant to
   * everything. Never this server's own records (`vana-system-*`).
   */
  readonly sources: ReadonlySet<string> | "all";
  /** The scopes, and patterns of scopes, whose old files the grants name. */
  readonly files: readonly string[];
  /**
   * Whether the request may enumerate or load positions for this connector.
   */
  mayReadSource(connector: string): boolean;
  /**
   * Whether the request may read this storage path: the path alone, as a
   * signature covers it, without an origin or a query.
   */
  mayReadPath(path: string): boolean;
}

const MAX_PATH_LENGTH = 2048;
/** An old file is named by its registry version. */
const FILE_VERSION = /^[1-9][0-9]{0,77}$/;

/**
 * The two parts of a stored object's name, or null for a path the storage
 * adapter does not write: each part is exactly `encodeURIComponent` of its
 * value, so there is one spelling of each path and none with a dot segment or
 * an encoded separator.
 */
function objectOf(path: string, prefix: string): [string, string] | null {
  if (path.length > MAX_PATH_LENGTH || !path.startsWith(prefix)) return null;
  const parts = path.slice(prefix.length).split("/");
  if (parts.length !== 2) return null;
  const values: string[] = [];
  for (const part of parts) {
    let value: string;
    try {
      value = decodeURIComponent(part);
    } catch {
      return null;
    }
    if (
      value === "" ||
      value === "." ||
      value === ".." ||
      /[\\/]/.test(value) ||
      encodeURIComponent(value) !== part
    )
      return null;
    values.push(value);
  }
  return [values[0]!, values[1]!];
}

/**
 * What a request may read from storage, from the grants just checked for it.
 * Sources are found by the rule the reader loads them by. A granted source is
 * open as a whole, whichever of its streams the grant names: one log holds
 * them all, and the reader filters what it answers.
 */
export function createHostedReadAccess(options: {
  readonly owner: string;
  readonly chainId: number;
  readonly grants: readonly { readonly scopes: readonly string[] }[];
}): HostedReadAccess {
  const { owner, chainId, grants } = options;
  const files = [
    ...new Set(
      grants
        .flatMap(({ scopes }) => scopes)
        .filter((scope) => !isSystemScope(scope) && !isWriteScopeEntry(scope)),
    ),
  ];
  const named = grantedSources.connectorsFor(files);
  const sources =
    named === "all"
      ? named
      : new Set(named.filter((name) => !isReservedSystemConnector(name)));
  const prefix = `/v1/chains/${chainId}/blobs/${owner.toLowerCase()}/`;

  const mayReadSource = (connector: string) =>
    !isReservedSystemConnector(connector) &&
    (sources === "all" || sources.has(connector));
  return {
    mayReadSource,
    sources,
    files,
    mayReadPath(path) {
      const object = objectOf(path, prefix);
      if (!object) return false;
      const [scope, name] = object;
      const stored = parseScope(scope);
      if (stored) {
        const { connector } = stored;
        if (!mayReadSource(connector)) return false;
        return stored.kind === "control"
          ? parseBlobName(name) !== null
          : isLogStream(stored.stream) &&
              (isSegmentBlobName(name) ||
                isSnapshotPartBlobName(name) ||
                isBodyPieceBlobName(name));
      }
      return (
        !isSystemScope(scope) &&
        FILE_VERSION.test(name) &&
        files.some((entry) => scopePatternCovers(entry, scope))
      );
    },
  };
}
