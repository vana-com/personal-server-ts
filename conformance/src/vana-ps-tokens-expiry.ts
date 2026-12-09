// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The tokens family on the operator's short-lived client, for the cases that wait out a grant's expiry (AS-10's
// single-use read window, AS-44c's expiry).
//
// This server gives the owner no expiry choice at approval: a grant's expiry is the operator's per-client
// `grantLifetimeSeconds`, computed by the server and stated on the issued grant. The target registers a second client
// with a short lifetime (the same one AS-8's expired-grant oracle uses). The cases ask for no expiry on this family;
// they read the expiry the server states for the grant it issued, wait until that instant has passed on the real
// clock, and judge the server's own answers on its ordinary introspection, refresh, lifecycle and read routes.
//
// The wait is real time, bounded. No clock is moved, no token or grant is written, and no answer is supplied: the
// control only lets time pass. The server runs on this host's clock, so an instant that has passed here has passed
// there; the cases add a whole second beyond the stated expiry before they ask.

import type { TokenLifecycleFamily } from "@pdpp/conformance-suite";
import { CORE_HTTP_VERSION, PDPP_VERSION_HEADER, stop } from "@pdpp/conformance-suite";

type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

/** The longest a case may wait for the product's clock to pass an expiry. Beyond it the case reads Not run. */
export const MAX_REAL_WAIT_MS = 60_000;

export interface ShortLivedClient {
  readonly baseUrl: string;
  readonly clientId: string;
  /** The lifetime the operator configured for this client; named in the case's reason when the wait is too long. */
  readonly grantLifetimeSeconds: number;
  readonly redirectUri: string;
  /** A stream the client's grant can read, with fields that stream declares. */
  readonly stream: { readonly name: string; readonly fields: readonly string[] };
}

/** Lets real time pass until `unixMillis`; refuses a wait longer than the bound rather than moving any clock. */
export function waitUntil(
  unixMillis: number,
  now: () => number = Date.now,
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
): Promise<void> {
  const wait = unixMillis - now();
  if (!Number.isFinite(wait) || wait > MAX_REAL_WAIT_MS) {
    throw stop.control(
      "tokens.controls.advanceTo",
      `A wait of at most ${MAX_REAL_WAIT_MS / 1000} s for the grant to expire on the product's clock`
    );
  }
  return wait > 0 ? sleep(wait) : Promise.resolve();
}

/**
 * The family the grant-expiry cases act on: the ordinary family's owner approval, introspection and lifecycle routes,
 * with the short-lived client, its stream, and a control that waits in real time.
 */
export function shortLivedTokenFamily(
  base: TokenLifecycleFamily,
  client: ShortLivedClient,
  http: Fetch
): TokenLifecycleFamily {
  const { shortLived: _own, ...rest } = base;
  return {
    ...rest,
    client: { id: client.clientId, redirectUri: client.redirectUri, authentication: "public" },
    controls: { advanceTo: (unixMillis: number) => waitUntil(unixMillis) },
    // The client asks for this introspection itself, with its own client_id.
    introspectAsClient: async (token) => {
      const response = await http(`${client.baseUrl}/pdpp/v1/introspect`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token, client_id: client.clientId }).toString(),
      });
      return { status: response.status, body: await response.json().catch(() => undefined) };
    },
    ordinaryDetail: {
      ...base.ordinaryDetail,
      streams: [{ name: client.stream.name, fields: [...client.stream.fields] }],
    },
    read: (token) =>
      http(`${client.baseUrl}/v1/streams/${encodeURIComponent(client.stream.name)}/records?limit=1`, {
        headers: { authorization: `Bearer ${token}`, [PDPP_VERSION_HEADER]: CORE_HTTP_VERSION },
      }),
  };
}
