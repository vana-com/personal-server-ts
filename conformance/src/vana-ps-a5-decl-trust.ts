// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

// The accepted protected-resource identifier for the provider_native declaration control
// (`AS-16/provider-native-source-id-mismatch-refused`).
//
// The suite reads `adapter.providerNativeResourceId` synchronously, so the value is read once from the
// product during setup. It is the `resource` member of the server's protected-resource metadata, read over
// its ordinary public route (RFC 9728, GET /.well-known/oauth-protected-resource). It is never derived from
// the kit's configured base URL: a server behind a tunnel names its public origin there, and the AS decides
// what it accepts. When the product does not publish a string `resource`, the member stays absent and the
// case reports that input as not established, never a guess.

type Fetch = typeof fetch;

export interface ProviderNativeResource {
  /** Read the identifier from the product. Best effort: a refusal or an unreadable body leaves it absent. */
  readonly capture: () => Promise<void>;
  /** Define the suite's `providerNativeResourceId` member on the adapter, resolved when the suite reads it. */
  readonly attach: <T extends object>(target: T) => T;
}

export function vanaProviderNativeResource(baseUrl: string, http: Fetch = fetch): ProviderNativeResource {
  let resource: string | undefined;
  return {
    capture: async () => {
      const response = await http(`${baseUrl}/.well-known/oauth-protected-resource`).catch(() => undefined);
      if (!response?.ok) {
        return;
      }
      const body: unknown = await response.json().catch(() => undefined);
      const value = typeof body === "object" && body !== null ? (body as { resource?: unknown }).resource : undefined;
      resource = typeof value === "string" && value.length > 0 ? value : undefined;
    },
    attach: (target) =>
      Object.defineProperty(target, "providerNativeResourceId", {
        configurable: true,
        enumerable: true,
        get: () => resource,
      }),
  };
}
