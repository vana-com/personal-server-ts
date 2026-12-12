import type { MiddlewareHandler } from "hono";

/**
 * A new `Request-Id` value. PDPP Core: "Every response includes a `Request-Id` header for debugging." The resource
 * routes set it on each reply they build; `requestIdHeader` sets it on the replies of routes that build none.
 */
export function newRequestId(): string {
  return `req_${globalThis.crypto.randomUUID()}`;
}

/**
 * Middleware that gives every response under its mount a `Request-Id`, keeping one a handler already set. Mounted on
 * `/.well-known/*`, whose discovery documents are built by plain handlers.
 */
export const requestIdHeader: MiddlewareHandler = async (c, next) => {
  await next();
  if (!c.res.headers.has("Request-Id")) {
    c.res.headers.set("Request-Id", newRequestId());
  }
};
