import { randomUUID } from "node:crypto";
import type { MiddlewareHandler } from "hono";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import type { GatewayGrantResponse } from "@opendatalabs/vana-sdk/node";
import type { RequestAuth } from "./web3-auth.js";

/**
 * Logs builder data access AFTER successful response (2xx).
 * Fire-and-forget: write failures don't affect response.
 */
export function createAccessLogMiddleware(
  writer: AccessLogWriter,
): MiddlewareHandler {
  return async (c, next) => {
    await next();

    // Only log on 2xx responses
    if (c.res.status < 200 || c.res.status >= 300) {
      return;
    }

    const auth = c.get("auth") as RequestAuth | undefined;
    const grant = c.get("grant") as GatewayGrantResponse | undefined;

    if (!auth) {
      return;
    }
    const grantId =
      grant?.id ??
      (c.get("isPolicyBypass") || c.get("devBypass")
        ? "policy-bypass"
        : undefined);
    if (!grantId) return;

    const scope = c.req.param("scope") ?? "unknown";

    try {
      void writer
        .write({
          logId: randomUUID(),
          grantId,
          builder: auth.signer,
          action: "read",
          scope,
          timestamp: new Date().toISOString(),
          ipAddress:
            c.req.header("x-forwarded-for")?.trim() ||
            c.req.header("x-real-ip")?.trim() ||
            "unknown",
          userAgent: c.req.header("user-agent") ?? "unknown",
        })
        .catch(() => {
          // A failed background write cannot change the successful response.
        });
    } catch {
      // Also tolerate a writer that throws before returning a promise.
    }
  };
}
