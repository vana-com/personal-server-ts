/**
 * The Gateway as the front door reads it. Every call has a time limit, follows
 * no redirect, and fails with one fixed text: an error of `fetch` names the URL.
 */

import {
  createGatewayClient,
  type GatewayClient,
} from "@opendatalabs/vana-sdk/node";

const TIMEOUT_MS = 10_000;

/** Says nothing about the person: trying again shortly can help. */
export class GatewayUnavailable extends Error {
  override readonly name = "GatewayUnavailable";
  constructor() {
    super("The Gateway did not answer");
  }
}

export interface Gateway {
  client: GatewayClient;
  clientFor(signal: AbortSignal): GatewayClient;
  /** The same limits for a caller that wants the answer itself. */
  fetch: typeof fetch;
  /** An answer of any status, or `GatewayUnavailable`. */
  get(
    path: string,
    headers?: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<GatewayAnswer>;
}
export interface GatewayAnswer {
  status: number;
  retryAfter: string | null;
  /** Undefined when it is not JSON. */
  body: unknown;
}

export function createGateway(
  baseUrl: string,
  requestFetch: typeof fetch = fetch,
): Gateway {
  const bounded: typeof fetch = async (input, init) => {
    const limit = AbortSignal.timeout(TIMEOUT_MS);
    try {
      return await requestFetch(input, {
        ...init,
        redirect: "error",
        signal: init?.signal ? AbortSignal.any([init.signal, limit]) : limit,
      });
    } catch {
      throw new GatewayUnavailable();
    }
  };
  const get: Gateway["get"] = async (path, headers, signal) => {
    const response = await bounded(new URL(path, baseUrl), { headers, signal });
    let text: string;
    try {
      text = await response.text();
    } catch {
      throw new GatewayUnavailable();
    }
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      body = undefined;
    }
    const retryAfter = response.headers.get("retry-after");
    return { status: response.status, retryAfter, body };
  };
  const read = async <T>(
    path: string,
    signal?: AbortSignal,
  ): Promise<T | null> => {
    const { status, body } = await get(path, undefined, signal);
    if (status === 404) return null;
    const data = (body as { data?: T } | undefined)?.data;
    if (status !== 200 || !data) throw new GatewayUnavailable();
    return data;
  };
  const client = createGatewayClient(baseUrl);
  const clientFor = (signal?: AbortSignal): GatewayClient => ({
    ...client,
    getBuilder: (address) =>
      read(`/v1/builders/${encodeURIComponent(address)}`, signal),
    getGrant: (id) => read(`/v1/grants/${encodeURIComponent(id)}`, signal),
  });
  return { fetch: bounded, get, client: clientFor(), clientFor };
}
