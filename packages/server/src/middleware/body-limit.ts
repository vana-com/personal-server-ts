import { bodyLimit } from "hono/body-limit";
import type { MiddlewareHandler } from "hono";
import { cacheRequestBodyBytes } from "@opendatalabs/personal-server-ts-core/auth";

/** 512 MiB — max body size for legacy data ingest routes */
export const DATA_INGEST_MAX_SIZE = 512 * 1024 * 1024;

/** 1 MB — default max body size for general routes */
export const DEFAULT_MAX_SIZE = 1 * 1024 * 1024;

/**
 * Creates a Hono body-limit middleware that returns 413 JSON on overflow.
 */
export function createBodyLimit(maxSize: number): MiddlewareHandler {
  const enforceLimit = bodyLimit({
    maxSize,
    onError: (c) => {
      return c.json(
        {
          error: "CONTENT_TOO_LARGE",
          message: `Request body exceeds maximum size of ${maxSize} bytes`,
        },
        413,
      );
    },
  });

  return async (c, next) => {
    const received = c.req.raw;
    try {
      return await enforceLimit(c, async () => {
        await cacheRequestBodyBytes(c.req.raw, maxSize);
        await next();
      });
    } finally {
      // The limit may have put a copy in place of the request. Both are held
      // until here: once one is collected, the signal of the copy goes silent,
      // and the work for it would not learn that the caller left.
      void [received.signal, c.req.raw.signal];
    }
  };
}
