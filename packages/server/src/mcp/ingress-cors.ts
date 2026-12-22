import type { MiddlewareHandler } from "hono";
import { cors } from "hono/cors";
import { getPath } from "hono/utils/url";

export interface IngressCorsSettings {
  /** Its origin may read every answer: the page approves and manages access. */
  approvalUrl: string;
  /** Other exact page origins that may list and revoke an owner's
   * connections, and read nothing else. Default: none. */
  connectionOrigins?: readonly string[];
}

/** The only requests a `connectionOrigins` page may read. */
const CONNECTION_REQUESTS: readonly (readonly [string, RegExp])[] = [
  ["GET", /^\/v1\/mcp\/connections$/],
  ["DELETE", /^\/v1\/mcp\/connections\/[^/]+$/],
];

/** A preflight asks about the request that would follow it. */
function askedMethod(request: Request): string {
  return request.method === "OPTIONS"
    ? (request.headers.get("access-control-request-method") ?? "")
    : request.method;
}

/** The request's own Origin if that page may read the answer, else null.
 * Origins match whole and literally: no wildcard, suffix or normalization. */
export function ingressCorsOrigin(
  settings: IngressCorsSettings,
): (request: Request) => string | null {
  const approval = new URL(settings.approvalUrl).origin;
  const connections = new Set(settings.connectionOrigins);
  return (request) => {
    const origin = request.headers.get("origin");
    if (!origin || origin === approval) return origin || null;
    if (!connections.has(origin)) return null;
    const method = askedMethod(request);
    const path = getPath(request);
    return CONNECTION_REQUESTS.some(
      ([allowed, route]) => allowed === method && route.test(path),
    )
      ? origin
      : null;
  };
}

/** CORS for every ingress route. Always answers `Vary: Origin`. */
export function ingressCors(settings: IngressCorsSettings): MiddlewareHandler {
  const approval = new URL(settings.approvalUrl).origin;
  const allowOrigin = ingressCorsOrigin(settings);
  return cors({
    origin: (_, c) => allowOrigin(c.req.raw),
    allowMethods: (origin, c) => {
      if (origin === approval) return ["GET", "POST", "DELETE", "OPTIONS"];
      return allowOrigin(c.req.raw) ? [askedMethod(c.req.raw)] : [];
    },
    allowHeaders: ["Content-Type", "Authorization", "MCP-Protocol-Version"],
    exposeHeaders: ["WWW-Authenticate"],
  });
}
