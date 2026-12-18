/**
 * Answers the front door writes itself when no sandbox gave one. A client shows
 * a tool result to the person and may try again; an HTTP error often ends as
 * "connection failed" instead. So a tool call that could not run is a result
 * that says why, with HTTP 200.
 */

import type { McpConnectionGrant } from "@opendatalabs/personal-server-ts-core/mcp";

interface Call {
  id: string | number;
  method: string;
  params?: unknown;
}

/** The requests in a message. Notifications and answers have none. */
export function callsIn(message: unknown): Call[] {
  return (Array.isArray(message) ? message : [message]).filter(
    (part): part is Call =>
      typeof part === "object" &&
      part !== null &&
      typeof part.method === "string" &&
      (typeof part.id === "string" || typeof part.id === "number"),
  );
}

export function parseError(): Response {
  return Response.json(
    {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: "Parse error" },
    },
    { status: 400 },
  );
}

export function failure(message: unknown, text: string): Response {
  if (message === undefined) return parseError();
  const answers = callsIn(message).map(({ id, method }) => ({
    jsonrpc: "2.0",
    id,
    ...(method === "tools/call"
      ? { result: { content: [{ type: "text", text }], isError: true } }
      : { error: { code: -32000, message: text } }),
  }));
  return Response.json(
    Array.isArray(message)
      ? answers
      : (answers[0] ?? {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32000, message: text },
        }),
    {
      headers: { "cache-control": "no-store" },
    },
  );
}

/**
 * The scopes that a tool call names and that only an ended grant covers. The
 * sandbox hears of live grants alone and would say "not granted", which reads
 * as if it never was.
 */
export function revokedScopes(
  message: unknown,
  live: readonly McpConnectionGrant[],
  dead: readonly McpConnectionGrant[],
): string[] {
  if (dead.length === 0) return [];
  const named = callsIn(message).flatMap(({ method, params }) => {
    const call = params as { name?: unknown; arguments?: unknown } | undefined;
    // Asking for access is how a revoked scope comes back.
    if (method !== "tools/call" || call?.name === "request_scope_access")
      return [];
    const { scope, scopes } = (call?.arguments ?? {}) as {
      scope?: unknown;
      scopes?: unknown;
    };
    return [scope, ...(Array.isArray(scopes) ? scopes : [])].filter(
      (name): name is string => typeof name === "string",
    );
  });
  const covered = (grants: readonly McpConnectionGrant[], scope: string) =>
    grants.some((grant) => grant.scopes.some((by) => covers(by, scope)));
  return [...new Set(named)].filter(
    (scope) => !covered(live, scope) && covered(dead, scope),
  );
}

/** A grant names a scope, every scope under a source (`github.*`), or all. */
function covers(pattern: string, scope: string): boolean {
  return (
    pattern === "*" ||
    pattern === scope ||
    (pattern.endsWith(".*") && scope.startsWith(pattern.slice(0, -1)))
  );
}

export function revokedScopesAnswer(
  message: unknown,
  scopes: string[],
): Response {
  const text = `Access to ${scopes.join(", ")} was revoked. Other data may still be shared: call list_granted_scopes.`;
  return failure(
    message,
    JSON.stringify({ error: "scope_revoked", scopes, message: text }),
  );
}
