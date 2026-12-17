import { READ_ONLY_MCP_PROFILE } from "@opendatalabs/personal-server-ts-core/mcp";
import {
  scopePatternCovers,
  scopeSourceName,
  type ScopeLoad,
} from "@opendatalabs/personal-server-ts-core/sync";
import type { ActivityResult } from "../contracts/index.js";

type Reason = NonNullable<ActivityResult["reason"]>;

const TOOLS = new Set(READ_ONLY_MCP_PROFILE.tools.map(({ name }) => name));
const REFUSED = new Set(["scope_not_granted", "unauthorized"]);
/** The lists a tool may answer with, in the order they are looked for. */
const LISTS = ["results", "blocks", "scopes", "sources"];

/** The tool a message calls, if this program has it. */
export function toolOf(message: unknown): string | null {
  const { method, params } = (message ?? {}) as {
    method?: unknown;
    params?: { name?: unknown };
  };
  const name = params?.name;
  return method === "tools/call" && typeof name === "string" && TOOLS.has(name)
    ? name
    : null;
}

function reasonOf(loads: Iterable<ScopeLoad>): Reason | undefined {
  const found = new Set<Reason>();
  for (const load of loads) {
    if (load.state !== "failed") continue;
    if (load.reason === "too_large" || load.reason === "over_budget")
      found.add("source_too_large");
    else if (load.reason === "loading") found.add("source_loading");
    else if (
      load.reason === "gateway_unavailable" ||
      load.reason === "storage_unavailable" ||
      load.reason === "account_mode_unknown"
    )
      found.add("gateway_down");
  }
  return (["source_too_large", "source_loading", "gateway_down"] as const).find(
    (reason) => found.has(reason),
  );
}

interface RpcAnswer {
  readonly error?: unknown;
  readonly result?: {
    readonly isError?: unknown;
    readonly content?: readonly { type?: unknown; text?: unknown }[];
  };
}

function bodyOf(answer: RpcAnswer): Record<string, unknown> {
  const first = answer.result?.content?.[0];
  if (first?.type !== "text" || typeof first.text !== "string") return {};
  try {
    const body: unknown = JSON.parse(first.text);
    return typeof body === "object" && body !== null
      ? (body as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

/**
 * What the owner's activity list may say of one answer. A source is named only
 * if a grant of the request covers it: an argument may be any text.
 */
export function activityOf(options: {
  readonly refused?: boolean;
  readonly message: unknown;
  readonly answer: unknown;
  readonly granted: readonly string[];
  readonly loads: ReadonlyMap<string, ScopeLoad>;
  readonly read: ReadonlySet<string>;
}): ActivityResult {
  const { message, loads, read, granted } = options;
  const answer = (options.answer ?? {}) as RpcAnswer;
  const body = bodyOf(answer);
  const args = (message as { params?: { arguments?: Record<string, unknown> } })
    ?.params?.arguments;
  const asked = [
    args?.scope,
    ...(Array.isArray(args?.scopes) ? args.scopes : []),
  ]
    .filter((scope): scope is string => typeof scope === "string")
    .filter((scope) =>
      granted.some((entry) => scopePatternCovers(entry, scope)),
    );
  const named = asked.length > 0 ? asked : [...read];
  const isError = answer.error !== undefined || answer.result?.isError === true;
  const isRefused =
    options.refused ||
    (typeof body.error === "string" && REFUSED.has(body.error));
  const reason = isRefused
    ? ("not_granted" as const)
    : reasonOf(loads.values());
  const list = LISTS.map((name) => body[name]).find(Array.isArray);
  return {
    tool: toolOf(message),
    sources: [
      ...new Set(named.flatMap((scope) => scopeSourceName(scope) ?? [])),
    ].sort(),
    outcome: !isError ? "ok" : isRefused ? "refused" : "failed",
    count: !isError && list ? list.length : null,
    ...(isError && reason && { reason }),
  };
}
