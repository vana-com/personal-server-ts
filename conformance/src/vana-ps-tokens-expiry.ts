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

/** The service's own time: the Date header of its answer to `probe`, in epoch milliseconds, or NaN when it gives none. */
export type ServiceClock = () => Promise<number>;

/**
 * Lets real time pass until `unixMillis`, then until the service's own answer is dated at or after it. The Date header
 * names whole seconds, so it never reads ahead of the service's time; waiting for it to reach the instant therefore
 * shows the service's clock passed the instant, not only this host's. Refuses a wait longer than the bound, and a
 * service that gives no time or does not reach the instant within the bound: the case then reads Not run.
 */
export async function waitUntil(
  unixMillis: number,
  serviceClock: ServiceClock,
  now: () => number = Date.now,
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
): Promise<void> {
  const start = now();
  const wait = unixMillis - start;
  if (!Number.isFinite(wait) || wait > MAX_REAL_WAIT_MS) {
    throw stop.control(
      "tokens.controls.advanceTo",
      `A wait of at most ${MAX_REAL_WAIT_MS / 1000} s for the grant to expire on the product's clock`
    );
  }
  if (wait > 0) {
    await sleep(wait);
  }
  for (;;) {
    const served = await serviceClock();
    if (served >= unixMillis) {
      return;
    }
    if (!Number.isFinite(served) || now() - start > MAX_REAL_WAIT_MS) {
      throw stop.control(
        "tokens.controls.advanceTo",
        "A service answer dated at or after the expiry, to show its clock passed it"
      );
    }
    await sleep(SERVICE_CLOCK_POLL_MS);
  }
}

const SERVICE_CLOCK_POLL_MS = 250;

/**
 * The family the grant-expiry cases act on. Built from named members only: the ordinary family's owner approval,
 * introspection, grant-id and metadata members, which take the client from what they are given (the authorization
 * URL carries `client_id`; introspection takes a token), and the short-lived client's own descriptor, detail, reads,
 * client introspection and wait. Nothing else of the ordinary family (its owner-ending, lifecycle or confirmation
 * members, which are bound to the ordinary client) is carried over.
 */
export function shortLivedTokenFamily(
  base: TokenLifecycleFamily,
  client: ShortLivedClient,
  http: Fetch
): TokenLifecycleFamily {
  // First answer only: a redirect is reported as the product's answer, never followed to another one.
  const first = (url: string, init: RequestInit) => http(url, { ...init, redirect: "manual" });
  const serviceClock: ServiceClock = async () => {
    const response = await first(base.metadataUrl, {}).catch(() => undefined);
    return Date.parse(response?.headers.get("Date") ?? "");
  };
  return {
    kind: base.kind,
    limits: base.limits,
    ...(base.authorizationEntry === undefined ? {} : { authorizationEntry: base.authorizationEntry }),
    approve: base.approve,
    introspect: base.introspect,
    ...(base.legacyGrantIdForSetup === undefined ? {} : { legacyGrantIdForSetup: base.legacyGrantIdForSetup }),
    metadataUrl: base.metadataUrl,
    client: { id: client.clientId, redirectUri: client.redirectUri, authentication: "public" },
    controls: { advanceTo: (unixMillis: number) => waitUntil(unixMillis, serviceClock) },
    // The client asks for this introspection itself, with its own client_id.
    introspectAsClient: async (token) => {
      const response = await first(`${client.baseUrl}/pdpp/v1/introspect`, {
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
      first(`${client.baseUrl}/v1/streams/${encodeURIComponent(client.stream.name)}/records?limit=1`, {
        headers: { authorization: `Bearer ${token}`, [PDPP_VERSION_HEADER]: CORE_HTTP_VERSION },
      }),
  };
}
