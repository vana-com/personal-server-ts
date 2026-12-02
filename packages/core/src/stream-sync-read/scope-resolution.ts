import { parseScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { isReservedSystemConnector } from "../policy/reserved-scopes.js";
import { manifestArtifact } from "../stream-sync/artifacts.js";
import {
  connectorKey,
  connectorStreamReadName,
  logicalStreamScopeParts,
  legacyConnectorOfReadName,
  sourceKeyFromId,
  sourceStreamReadName,
  type ConnectorKey,
  type SourceKey,
} from "./routing.js";

declare const physicalScopeBrand: unique symbol;
export type ResolvedPhysicalScope = {
  readonly connector: ConnectorKey;
  readonly stream: string;
  readonly [physicalScopeBrand]: true;
};

/** The identity and exact stream names declared by a verified manifest. */
export interface SourceStreamDeclaration {
  readonly sourceId: string;
  readonly connector: string;
  readonly streams: readonly string[];
}

export function manifestSourceStreams(
  document: string,
): SourceStreamDeclaration | null {
  const artifact = manifestArtifact(document);
  if (!artifact?.sourceId) return null;
  return {
    sourceId: artifact.sourceId,
    connector: artifact.declarations.connector,
    streams: artifact.declarations.streams.map(({ name }) => name),
  };
}

function physical(
  connector: ConnectorKey,
  stream: string,
): ResolvedPhysicalScope {
  return { connector, stream } as ResolvedPhysicalScope;
}

export function createStreamScopeResolver(
  declarations: Iterable<SourceStreamDeclaration>,
) {
  const connectorsBySource = new Map<
    SourceKey,
    Map<string, Set<ConnectorKey>>
  >();
  const sourcesByConnector = new Map<
    ConnectorKey,
    Map<string, Set<SourceKey>>
  >();

  for (const declaration of declarations) {
    const source = sourceKeyFromId(declaration.sourceId);
    const connector = connectorKey(declaration.connector);
    if (
      source === null ||
      connector === null ||
      isReservedSystemConnector(connector)
    )
      continue;

    const connectorsByStream = connectorsBySource.get(source) ?? new Map();
    connectorsBySource.set(source, connectorsByStream);
    const sourcesByStream = sourcesByConnector.get(connector) ?? new Map();
    sourcesByConnector.set(connector, sourcesByStream);
    for (const stream of declaration.streams) {
      const connectors = connectorsByStream.get(stream) ?? new Set();
      connectors.add(connector);
      connectorsByStream.set(stream, connectors);
      const sources = sourcesByStream.get(stream) ?? new Set();
      sources.add(source);
      sourcesByStream.set(stream, sources);
    }
  }

  /** A logical name addresses its native connector first, then its verified aliases. */
  const resolve = (name: string): readonly ResolvedPhysicalScope[] | null => {
    const stored = parseScope(name);
    if (stored?.kind === "stream" && stored.ns === "") {
      const connector = connectorKey(stored.connector);
      return connector === null ? [] : [physical(connector, stored.stream)];
    }
    const scope = logicalStreamScopeParts(name);
    if (!scope) return null;
    const connectors = new Set<ConnectorKey>();
    const connector = legacyConnectorOfReadName(name);
    if (connector !== null) connectors.add(connector);
    for (const alias of connectorsBySource
      .get(scope.source)
      ?.get(scope.stream) ?? [])
      connectors.add(alias);
    return [...connectors].map((key) => physical(key, scope.stream));
  };

  /** Verified claimers for a stored legacy spelling: connector-id or source-key prefix. */
  const claimersForLegacyScope = (scopeName: string): ReadonlySet<string> => {
    const separator = scopeName.indexOf(".");
    if (separator <= 0) return new Set();
    const prefix = scopeName.slice(0, separator);
    const stream = scopeName.slice(separator + 1);
    const claimers = new Set<string>();
    const connector = connectorKey(prefix);
    if (connector !== null && sourcesByConnector.get(connector)?.has(stream))
      claimers.add(connector);
    const source = sourceKeyFromId(
      `https://registry.pdpp.dev/sources/${prefix}`,
    );
    if (source !== null) {
      for (const claimer of connectorsBySource.get(source)?.get(stream) ?? [])
        claimers.add(claimer);
    }
    return claimers;
  };

  const candidateLegacyScopes = (connectorName: string): Set<string> => {
    const connector = connectorKey(connectorName);
    const candidates = new Set<string>();
    if (connector === null) return candidates;
    for (const [stream, sources] of sourcesByConnector.get(connector) ?? []) {
      candidates.add(`${connector}.${stream}`);
      for (const source of sources) candidates.add(`${source}.${stream}`);
    }
    return candidates;
  };

  const selectedSources = (name: string): ReadonlySet<SourceKey> => {
    const source = sourceKeyFromId(`https://registry.pdpp.dev/sources/${name}`);
    if (source !== null && connectorsBySource.has(source))
      return new Set([source]);
    const connector = connectorKey(name);
    const sources = new Set<SourceKey>();
    if (connector !== null)
      for (const declared of sourcesByConnector.get(connector)?.values() ?? [])
        for (const source of declared) sources.add(source);
    return sources;
  };

  function wholeSourcePlan(connectorName: string) {
    const selected = selectedSources(connectorName);
    const candidates = new Map<string, Set<string>>();
    for (const source of selected) {
      for (const [stream, sourceMembers] of connectorsBySource.get(source) ??
        []) {
        for (const name of [
          `${source}.${stream}`,
          ...[...sourceMembers].map((key) => `${key}.${stream}`),
        ]) {
          const members = candidates.get(name) ?? new Set<string>();
          for (const member of sourceMembers) members.add(member);
          candidates.set(name, members);
        }
      }
    }
    const safe = [...candidates]
      .filter(([scope, sourceMembers]) => {
        const claimers = claimersForLegacyScope(scope);
        const dot = scope.indexOf(".");
        const prefix = connectorKey(scope.slice(0, dot));
        const stream = scope.slice(dot + 1);
        const connectorSources =
          prefix && sourcesByConnector.get(prefix)?.get(stream);
        return (
          [...(connectorSources || [])].every((source) =>
            selected.has(source),
          ) &&
          claimers.size > 0 &&
          [...claimers].every((claimer) => sourceMembers.has(claimer))
        );
      })
      .map(([scope]) => scope);
    const safeSet = new Set(safe);
    return {
      scopes: safe,
      ambiguous: [...candidates.keys()].filter((scope) => !safeSet.has(scope)),
    };
  }

  return {
    resolve,
    claimersForLegacyScope,

    namesFor(connector: ConnectorKey, stream: string): readonly string[] {
      const names = new Set([connectorStreamReadName(connector, stream)]);
      const sources = sourcesByConnector.get(connector)?.get(stream);
      for (const source of sources ?? [])
        names.add(sourceStreamReadName(source, stream));
      return [...names];
    },

    /** Stored legacy scope spellings owned by a connector, from its verified declarations. */
    scopeNamesFor(connectorName: string): readonly string[] {
      const connector = connectorKey(connectorName);
      if (connector === null) return [];
      const names = new Set<string>();
      for (const [stream, sources] of sourcesByConnector.get(connector) ?? []) {
        names.add(`${connector}.${stream}`);
        for (const source of sources) names.add(`${source}.${stream}`);
      }
      return [...names];
    },

    /** Destructive connector attribution; ambiguous source-key names are excluded. */
    connectorDeleteScopeNamesFor(connectorName: string): readonly string[] {
      return [...candidateLegacyScopes(connectorName)].filter((scope) => {
        const claimers = claimersForLegacyScope(scope);
        return claimers.size === 1 && claimers.has(connectorName);
      });
    },

    /** Destructive whole-source attribution includes every verified sibling. */
    wholeSourceDeleteScopeNamesFor(connectorName: string): readonly string[] {
      return wholeSourcePlan(connectorName).scopes;
    },
    wholeSourceDeleteAmbiguousScopesFor(
      connectorName: string,
    ): readonly string[] {
      return wholeSourcePlan(connectorName).ambiguous;
    },
    sourceIdsDeclaredByConnector(connectorName: string): readonly string[] {
      const connector = connectorKey(connectorName);
      if (connector === null) return [];
      return [
        ...new Set(
          [...(sourcesByConnector.get(connector)?.values() ?? [])].flatMap(
            (sources) =>
              [...sources].map(
                (source) => `https://registry.pdpp.dev/sources/${source}`,
              ),
          ),
        ),
      ];
    },

    /** Source IDs represented by a connector's verified whole-source scopes. */
    wholeSourceDeleteSourceIdsFor(connectorName: string): readonly string[] {
      return [...selectedSources(connectorName)].map(
        (source) => `https://registry.pdpp.dev/sources/${source}`,
      );
    },

    /** A held stream is attributable only when one verified source declares it for this method. */
    sourceIdsForStream(method: string, stream: string): readonly string[] {
      const connector = connectorKey(method);
      if (connector === null) return [];
      return [...(sourcesByConnector.get(connector)?.get(stream) ?? [])].map(
        (source) => `https://registry.pdpp.dev/sources/${source}`,
      );
    },

    /** Whether a stored legacy name resolves to this connector under the same ownership rules. */
    ownsScopeName(connectorName: string, scopeName: string): boolean {
      const claimers = claimersForLegacyScope(scopeName);
      return claimers.size === 1 && claimers.has(connectorName);
    },

    /** Every connector represented by the verified declarations. */
    connectorNames(): readonly string[] {
      return [...sourcesByConnector.keys()];
    },
  };
}

export type StreamScopeResolver = ReturnType<typeof createStreamScopeResolver>;
