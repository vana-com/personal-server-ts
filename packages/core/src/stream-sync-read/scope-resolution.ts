import { parseScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { isReservedSystemConnector } from "../policy/reserved-scopes.js";
import { manifestArtifact } from "../stream-sync/artifacts.js";
import {
  connectorKey,
  connectorStreamReadName,
  logicalStreamScopeParts,
  legacyConnectorOfReadName,
  sourceKeyFromId,
  streamReadScope,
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

  function resolvePublic(
    name: string,
  ): readonly ResolvedPhysicalScope[] | null {
    const scope = logicalStreamScopeParts(name);
    if (!scope) return null;
    const declared = connectorsBySource.get(scope.source)?.get(scope.stream);
    if (!declared) return null;
    return (
      [...declared]
        // Conflicting verified versions leave no unambiguous source for this stream.
        .filter(
          (connector) =>
            sourcesByConnector.get(connector)?.get(scope.stream)?.size === 1,
        )
        .map((connector) => physical(connector, scope.stream))
    );
  }

  return {
    resolvePublic,
    /** Connector-key fallback is reserved for the owner's inventory and inspection. */
    resolve(
      name: string,
      publicOnly = false,
    ): readonly ResolvedPhysicalScope[] | null {
      if (publicOnly) {
        const logical = streamReadScope(name);
        return logical ? (resolvePublic(logical) ?? []) : null;
      }
      const stored = parseScope(name);
      if (stored?.kind === "stream" && stored.ns === "") {
        const connector = connectorKey(stored.connector);
        return connector === null ? [] : [physical(connector, stored.stream)];
      }
      const scope = logicalStreamScopeParts(name);
      if (!scope) return null;
      const declared = resolvePublic(name);
      if (declared !== null) return declared;
      // Older owner and grant clients also use the connector-key read name.
      // Interpret the original wire name explicitly as such for compatibility.
      const connector = legacyConnectorOfReadName(name);
      if (connector === null) return [];
      // When the spelling is shared by a public source and a connector for a
      // different source, the public name must never grant that connector's data.
      if (
        connectorsBySource.has(scope.source) &&
        sourcesByConnector.get(connector)?.has(scope.stream)
      )
        return [];
      return [physical(connector, scope.stream)];
    },

    namesFor(connector: ConnectorKey, stream: string): readonly string[] {
      const direct = connectorStreamReadName(connector, stream);
      const sources = sourcesByConnector.get(connector)?.get(stream);
      const source = sources?.size === 1 ? [...sources][0] : undefined;
      const scoped = source && sourceStreamReadName(source, stream);
      return scoped && scoped !== direct ? [direct, scoped] : [direct];
    },
  };
}

export type StreamScopeResolver = ReturnType<typeof createStreamScopeResolver>;
