import { sourceKeyFromId } from "../stream-sync-read/routing.js";
import {
  createStreamScopeResolver,
  type SourceStreamDeclaration,
} from "../stream-sync-read/scope-resolution.js";
import { targetsForScope } from "./read-selection.js";
import type { AliasScopes, AliasTargets } from "./resolve.js";

/** The names a reader knows its sources by. */
export interface SourceNames {
  readonly streamScopeDeclarations: readonly SourceStreamDeclaration[];
  readonly aliasScopes: AliasScopes;
  readonly aliasTargets: AliasTargets;
}

/**
 * The rule that says which stored sources a grant names. The reader loads by
 * it and `createHostedReadAccess` allows by it, so the two cannot disagree.
 */
export function createGrantedSources(names: SourceNames) {
  const scopes = createStreamScopeResolver(names.streamScopeDeclarations);
  const aliasNames = new Set(names.aliasScopes());
  const sourceKeys = new Map<string, string>();
  for (const { connector, sourceId } of names.streamScopeDeclarations) {
    const key = sourceKeyFromId(sourceId);
    if (key !== null) sourceKeys.set(connector, key);
  }

  /** The connectors whose streams one scope is read from. */
  const named = (scope: string): string[] =>
    targetsForScope(scope, aliasNames, names.aliasTargets, scopes).map(
      ({ connector }) => connector as string,
    );

  /** The connectors one grant entry names; "all" for one that names any. */
  function connectorsOf(entry: string): ReadonlySet<string> | "all" {
    if (entry === "*" || entry === "pdpp.*") return "all";
    if (!entry.endsWith(".*")) return new Set(named(entry));
    const prefix = entry.slice(0, -1);
    const connectors = new Set(
      [...aliasNames].filter((name) => name.startsWith(prefix)).flatMap(named),
    );
    const source = /^pdpp\.([^.]+)\./.exec(prefix)?.[1];
    if (source !== undefined) {
      connectors.add(source);
      for (const [connector, key] of sourceKeys)
        if (key === source) connectors.add(connector);
    }
    return connectors;
  }

  return {
    named,
    connectorsOf,
    /** The connectors a list of grant entries names. */
    connectorsFor(entries: readonly string[]): readonly string[] | "all" {
      const connectors = new Set<string>();
      for (const entry of entries) {
        const own = connectorsOf(entry);
        if (own === "all") return "all";
        for (const connector of own) connectors.add(connector);
      }
      return [...connectors];
    },
    /** Every scope of a connector's streams. */
    patternOf: (connector: string) =>
      `pdpp.${sourceKeys.get(connector) ?? connector}.*`,
  };
}
