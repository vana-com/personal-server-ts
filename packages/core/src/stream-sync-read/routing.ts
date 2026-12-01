/**
 * Physical stream-sync names (`pdpp.<c>~<ns>`, `pdpp.<c>~<ns>.<s>`) are
 * internal registry and storage names, never SDK scopes. The vana-sdk
 * `ScopeSchema` and `scopeToPathSegments` reject `~`, so every code path that
 * reaches them routes these names away first with this predicate, as
 * `isReplicaScope` is routed.
 */

import {
  parseScope,
  SCOPE_PREFIX,
} from "@opendatalabs/personal-server-ts-stream-sync";

/**
 * True for a physical stream-sync name, and for any other name with `~`: no
 * SDK scope can hold one, so it must not reach the SDK either.
 */
export function isPhysicalScope(name: string): boolean {
  return name.includes("~") || parseScope(name) !== null;
}

declare const sourceKeyBrand: unique symbol;
declare const connectorKeyBrand: unique symbol;

export type SourceKey = string & { readonly [sourceKeyBrand]: true };
export type ConnectorKey = string & { readonly [connectorKeyBrand]: true };

const KEY = /^[^.~\\/\s\p{Cc}]+$/u;
const LOGICAL_STREAM_SCOPE = /^pdpp\.([^.~]+)\.([^~]+)$/;

export function connectorKey(
  name: string & { readonly [sourceKeyBrand]?: never },
): ConnectorKey | null {
  return KEY.test(name) ? (name as ConnectorKey) : null;
}

/** Public source IDs are registry URIs such as https://registry.pdpp.dev/sources/example. */
export function sourceKeyFromId(id: string): SourceKey | null {
  let url: URL;
  try {
    url = new URL(id);
  } catch {
    return null;
  }
  const key = /^\/sources\/([^/]+)$/.exec(url.pathname)?.[1];
  return url.origin === "https://registry.pdpp.dev" && key && KEY.test(key)
    ? (key as SourceKey)
    : null;
}

function streamReadName(key: SourceKey | ConnectorKey, stream: string): string {
  return `${SCOPE_PREFIX}${key}.${stream}`;
}

export const connectorStreamReadName = (
  key: ConnectorKey,
  stream: string,
): string => streamReadName(key, stream);
export const sourceStreamReadName = (key: SourceKey, stream: string): string =>
  streamReadName(key, stream);

/** Decode an old connector-key read name at the compatibility boundary. */
export function legacyConnectorOfReadName(name: string): ConnectorKey | null {
  const wireKey = LOGICAL_STREAM_SCOPE.exec(name)?.[1];
  return wireKey === undefined ? null : connectorKey(wireKey);
}

export function logicalStreamScopeParts(
  name: string,
): { source: SourceKey; stream: string } | null {
  if (/[\\/\s\p{Cc}]/u.test(name)) return null;
  const match = LOGICAL_STREAM_SCOPE.exec(name);
  return match ? { source: match[1]! as SourceKey, stream: match[2]! } : null;
}

/**
 * The logical read name a data route serves for `name`, or `null` when `name`
 * is not a stream-sync stream name.
 *
 * Accepts the logical name itself and the identity-less physical stream scope
 * `pdpp.<c>~.<s>` (R23: every name is identity-less), which maps to the
 * logical name. A physical scope with a namespace, and a control scope, stay
 * internal names (ruling Q7) and answer `null`.
 */
export function streamReadScope(name: string): string | null {
  // A route parameter never carries a path separator, whitespace or a control
  // character, whatever the name rule allows.
  if (/[\\/\s\p{Cc}]/u.test(name)) return null;
  const parsed = parseScope(name);
  if (parsed) {
    if (parsed.kind !== "stream" || parsed.ns !== "") return null;
    const key = connectorKey(parsed.connector);
    if (key === null) return null;
    const logical = connectorStreamReadName(key, parsed.stream);
    return LOGICAL_STREAM_SCOPE.test(logical) ? logical : null;
  }
  return LOGICAL_STREAM_SCOPE.test(name) ? name : null;
}
