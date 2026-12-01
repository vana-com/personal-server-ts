/**
 * This device's legacy scope files of one connector, for a connection delete.
 *
 * A legacy scope (data set) belongs to a connector through the legacy bindings
 * table: each binding names its PDPP source, whose last path segment is the
 * connector key. The table is the only mapping; no connector id is written
 * here. A scope with no binding is not attributed, so it is not erased.
 */

import { LEGACY_SCOPE_BINDINGS, legacyBindingsForProfile } from "./index.js";
import type { DataStoragePort } from "../ports/index.js";
import type { StreamScopeResolver } from "../stream-sync-read/scope-resolution.js";

/** Connector-specific destructive scope names under verified declarations. */
export function legacyScopesOfConnector(
  connector: string,
  streamScopes?: Pick<StreamScopeResolver, "connectorDeleteScopeNamesFor">,
): string[] {
  if (streamScopes)
    return [...streamScopes.connectorDeleteScopeNamesFor(connector)];
  const scopes = new Set(legacyBindingsForProfile(connector).keys());
  for (const [scope, binding] of LEGACY_SCOPE_BINDINGS) {
    if (binding.pdppSource.endsWith(`/${connector}`)) scopes.add(scope);
  }
  return [...scopes];
}

/** The streams of `connector` that its legacy `scope` reads (the binding's fields). */
export function legacyStreamsOfScope(
  connector: string,
  scope: string,
): string[] {
  const binding =
    legacyBindingsForProfile(connector).get(scope) ??
    LEGACY_SCOPE_BINDINGS.get(scope);
  return binding ? Object.keys(binding.fieldsRead) : [];
}

/**
 * Removes this device's local copies of the connector's legacy scope files.
 * `deleteScope` is local only and idempotent: a scope with no files is a
 * no-op.
 */
export async function eraseLegacyScopesOf(
  connector: string,
  storage: Pick<DataStoragePort, "deleteScope">,
  streamScopes?: Pick<StreamScopeResolver, "connectorDeleteScopeNamesFor">,
  storedScopes: Iterable<string> = [],
): Promise<void> {
  const scopes = new Set([
    ...legacyScopesOfConnector(connector, streamScopes),
    ...storedScopes,
  ]);
  for (const scope of scopes) {
    await storage.deleteScope(scope);
  }
}
