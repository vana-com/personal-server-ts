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

const METADATA_PATH = "/.well-known/oauth-protected-resource";

export interface ProviderNativeResource {
  /**
   * Read the identifier from the product for the CURRENT setup. Best effort: any failed or unbound observation
   * leaves it absent, and clears what an earlier setup read.
   */
  readonly capture: () => Promise<void>;
  /** Define the suite's `providerNativeResourceId` member on the adapter, resolved when the suite reads it. */
  readonly attach: <T extends object>(target: T) => T;
}

/**
 * The member claims only "this is the resource identifier the assessed service advertises on its own canonical
 * metadata route". It does not claim the AS accepts it: the suite's positive control submits a declaration under
 * that identifier first and runs the negatives only when the product accepts it, so a refusal there leaves the case
 * not run, and this member never earns a pass on its own.
 *
 * The answer is credited only when it came from the assessed origin's metadata route itself: redirects are not
 * followed (a redirect can name another service's identity), the status must be a success, and the responding URL
 * must be that route.
 */
export function vanaProviderNativeResource(baseUrl: string, http: Fetch = fetch): ProviderNativeResource {
  let resource: string | undefined;
  const canonical = new URL(METADATA_PATH, baseUrl).href;
  return {
    capture: async () => {
      resource = undefined;
      const response = await http(canonical, { redirect: "manual" }).catch(() => undefined);
      if (!response || response.status < 200 || response.status > 299 || response.url !== canonical) {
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
