/**
 * Answers the front door writes itself when no sandbox gave one. A client shows
 * a tool result to the person and may try again; an HTTP error often ends as
 * "connection failed" instead. So a tool call that could not run is a result
 * that says why, with HTTP 200.
 */

import {
  CallToolRequestSchema,
  isJSONRPCRequest,
} from "@modelcontextprotocol/sdk/types.js";
import { activityOf } from "../person/activity.js";
import type { ActivityResult } from "../contracts/index.js";
import type { CheckedGrants } from "./grants.js";
import { z } from "zod";
import {
  LOADED_SEARCH_PAGE_BYTES,
  READ_ONLY_MCP_PROFILE,
  requestedDataScopes,
  withScopeLoads,
  type McpConnectionRecord,
  type McpConnectionGrant,
} from "@opendatalabs/personal-server-ts-core/mcp";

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

/**
 * What is left once `scopeRefusal` and a scope request have been answered, for
 * a connection that shares nothing. A sandbox never gets one without grants.
 */
export function nothingSharedAnswer(message: unknown): Response {
  if (!callsIn(message).length) return new Response(null, { status: 202 });
  return failure(
    message,
    "Nothing is shared with this client yet. Use request_scope_access to ask for data.",
  );
}

// Use the sandbox's own handlers for denials, including the per-scope
// errors in an empty search. No storage or signing client exists here.
function noRead(): never {
  throw new Error("Cannot read data during admission");
}
const noData = withScopeLoads(
  {
    searchPageBytes: LOADED_SEARCH_PAGE_BYTES,
    listScopes: noRead,
    getScopeMetadata: noRead,
    readScopeBlocks: noRead,
    readRawScopeFile: noRead,
  },
  [],
);

export async function scopeRefusal(
  message: unknown,
  connection: McpConnectionRecord,
  { live, dead }: CheckedGrants,
  record: (activity: ActivityResult) => Promise<void>,
): Promise<Response | undefined> {
  // Leave malformed requests to the sandbox transport and its SDK errors.
  if (!isJSONRPCRequest(message) || message.method !== "tools/call") return;
  const call = CallToolRequestSchema.safeParse(message);
  if (!call.success) return;
  const revoked = revokedScopes(message, live, dead);
  if (revoked.length) return revokedScopesAnswer(message, revoked);
  const { params } = call.data;
  const tool = READ_ONLY_MCP_PROFILE.tools.find((t) => t.name === params.name);
  if (
    !tool ||
    tool.name === "request_scope_access" ||
    // With nothing shared, the lists are empty and need no sandbox either.
    (connection.grants.length &&
      !("scope" in tool.inputSchema || "scopes" in tool.inputSchema))
  )
    return;
  const granted = { ...connection, grants: live };
  // A mixed search still needs the sandbox for the scopes it may read.
  if (requestedDataScopes(granted, message).length) return;
  const args = z.object(tool.inputSchema).safeParse(params.arguments);
  if (
    !args.success ||
    (Array.isArray(args.data.scopes) && !args.data.scopes.length)
  )
    return;
  const result = await tool.handler(args.data, {
    connection: granted,
    readClient: noData,
  });
  const answer = { jsonrpc: "2.0", id: message.id, result };
  await record(
    activityOf({
      message,
      answer,
      granted: [],
      loads: new Map(),
      read: new Set(),
    }),
  );
  return Response.json(answer, { headers: { "cache-control": "no-store" } });
}
