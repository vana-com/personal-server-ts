// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner page's review: what the browser received for it, and what the case's exchange log and the review model keep of it.

import { bindExchangeRecorder } from "@pdpp/conformance-suite";
import type { KeptByRequest } from "./vana-ps-page-exchanges.ts";

/** The page's read of the review of its own session (Account's consent route and its recovery form). */
export const REVIEW_PATH = /^\/api\/pdpp-(?:consent|recovery)\/[^/]+\/review$/u;

/** The request as the browser sent it; the bytes read in the route handler are filed under it. */
export interface PageRequest {
  method(): string;
  headers(): Record<string, string>;
  postData?(): string | null;
}

export interface PageResponse {
  headers(): Record<string, string>;
  json(): Promise<unknown>;
  request(): PageRequest;
  status(): number;
  text(): Promise<string>;
  url(): string;
}

/** Response bodies read in the route handler, in full, before the browser had them. */
export type CapturedBodies = WeakMap<object, string>;

/** The exchange the log keeps of a product route's response: with the body read in the route handler, else the page's own read. */
export function keepProductExchange(
  response: PageResponse,
  bodies: CapturedBodies,
  keepExchange: ReturnType<typeof bindExchangeRecorder>,
  keptFor: KeptByRequest,
): Promise<void> {
  const sent = response.request();
  const exchange = {
    method: sent.method(),
    url: response.url(),
    requestHeaderNames: Object.keys(sent.headers()),
    requestHeaders: sent.headers(),
    ...(sent.postData?.() != null && { requestBody: sent.postData?.() as string }),
    status: response.status(),
    headers: response.headers(),
  };
  // A redirect has no body to read; the exchange is still kept.
  return (bodies.has(sent) ? Promise.resolve(bodies.get(sent) as string) : response.text()).then(
    (body) => keptFor.keep(sent, keepExchange({ ...exchange, body })),
    () => keptFor.keep(sent, keepExchange(exchange)),
  );
}

/**
 * The review the page fetched, for the model. The browser can drop a reply body once the page has moved on ("No data found for
 * resource"). The review is a read the product answers the same way twice, so the same request is made again, with the owner's
 * session, and that answer is kept.
 */
export function followReview(
  response: PageResponse,
  context: { request: { get(url: string): Promise<{ json(): Promise<unknown> }> } },
  _bodies: CapturedBodies,
  keepReview: (body: unknown) => void,
): Promise<void> {
  return response.json().then(keepReview, () =>
    context.request.get(response.url()).then(
      (again) => again.json().then(keepReview, () => undefined),
      () => undefined,
    ),
  );
}

/** The route the browser's request to a context's routes goes through: what the handler may do with it. */
export interface PageRoute {
  continue(): Promise<void>;
  request(): PageRequest & { url(): string };
}

/** The owner page's request for its review passes on to the product unchanged. */
export async function handleReviewRoute(route: PageRoute, _bodies: CapturedBodies): Promise<void> {
  return route.continue();
}
