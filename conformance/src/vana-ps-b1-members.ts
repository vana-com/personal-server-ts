// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Adapter members for the declaration-trust cases that need the accepted protected-resource identifier.

/**
 * The protected-resource identifier the server publishes in its resource metadata (RFC 9728 `resource`), read over
 * the ordinary well-known route. A provider-native declaration control names this identifier as its `source.id`.
 * Undefined when the server publishes none, so the case reports the missing control and nothing is invented here.
 */
export async function acceptedProtectedResourceId(baseUrl: string, http: typeof fetch = fetch): Promise<string | undefined> {
  const response = await http(`${baseUrl}/.well-known/oauth-protected-resource`).catch(() => undefined);
  if (!response?.ok) {
    return undefined;
  }
  const body = (await response.json().catch(() => undefined)) as { resource?: unknown } | undefined;
  return typeof body?.resource === "string" && body.resource.length > 0 ? body.resource : undefined;
}
