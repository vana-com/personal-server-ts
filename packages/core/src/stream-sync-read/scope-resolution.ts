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

  return {
    resolve,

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
      const connector = connectorKey(connectorName);
      if (connector === null) return [];
      const names = new Set<string>();
      for (const [stream, sources] of sourcesByConnector.get(connector) ?? []) {
        for (const source of sources) {
          const declarers = connectorsBySource.get(source)?.get(stream);
          if (String(source) !== String(connector))
            names.add(`${connector}.${stream}`);
          if (declarers?.size === 1) names.add(`${source}.${stream}`);
        }
      }
      return [...names];
    },

    /** Destructive whole-source attribution includes every verified sibling. */
    wholeSourceDeleteScopeNamesFor(connectorName: string): readonly string[] {
      const connector = connectorKey(connectorName);
      if (connector === null) return [];
      const names = new Set<string>();
      for (const [stream, sources] of sourcesByConnector.get(connector) ?? []) {
        for (const source of sources) {
          names.add(`${source}.${stream}`);
          for (const declarer of connectorsBySource.get(source)?.get(stream) ??
            [])
            names.add(`${declarer}.${stream}`);
        }
      }
      return [...names];
    },

    /** Whether a stored legacy name resolves to this connector under the same ownership rules. */
    ownsScopeName(connectorName: string, scopeName: string): boolean {
      const connector = connectorKey(connectorName);
      if (connector === null) return false;
      const names = new Set<string>();
      for (const [stream, sources] of sourcesByConnector.get(connector) ?? []) {
        for (const source of sources) {
          const declarers = connectorsBySource.get(source)?.get(stream);
          if (String(source) !== String(connector))
            names.add(`${connector}.${stream}`);
          if (declarers?.size === 1) names.add(`${source}.${stream}`);
        }
      }
      return names.has(scopeName);
    },

    /** Every connector represented by the verified declarations. */
    connectorNames(): readonly string[] {
      return [...sourcesByConnector.keys()];
    },
  };
}

export type StreamScopeResolver = ReturnType<typeof createStreamScopeResolver>;
