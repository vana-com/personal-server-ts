/**
 * MCP Streamable-HTTP server adapter. Per-request, stateless.
 *
 * Pattern adopted from `@pdpp/mcp-server`'s `handleStreamableHttpRequest`:
 * a fresh `McpServer` + `WebStandardStreamableHTTPServerTransport` per
 * inbound request. This keeps authorization checks fresh — the route
 * resolves the connection token, hands us the `McpConnectionRecord`, and we
 * build the server bound to that connection. There is NO MCP session.
 *
 * The transport supports Streamable HTTP (GET=SSE, POST=JSON-RPC,
 * DELETE=close). Claude Web's remote connector speaks this.
 */

import {
  McpServer,
  ResourceTemplate,
} from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { narrowGrants } from "./connection-api.js";
import type { McpConnectionRecord } from "./types.js";
import type { FileSearchCheck } from "./file-search-check.js";
import { McpDataReadError, type McpDataReadClient } from "./read-client.js";
import {
  GRANT_LIVENESS_TIMEOUT_MS,
  MAX_MCP_TOOL_TIMEOUT_MS,
  READ_ONLY_MCP_TOOLS,
  outdatedResult,
  resolveGrantForScope,
  SCOPE_REQUEST_GUIDANCE_TEXT,
  liveGrants,
  withTimeout,
  UNSHARED_SCOPES_INSTRUCTIONS,
  requestableScopesDescription,
  UNSHARED_SCOPES_TOOL_DESCRIPTION,
  type McpToolContext,
  type McpToolDefinition,
  type McpToolResultContent,
} from "./tools.js";
import { MCP_TOOLS } from "./memory-tools.js";
import {
  READ_FULFILLMENT_NONE,
  reportPersonalServerReadDenial,
  type HeldReadRecords,
  type PersonalServerReadReporterDeps,
} from "../api/index.js";
import type { McpActivityRecorder, McpActivityStatus } from "./activity.js";
import {
  RAW_SCOPE_RESOURCE_TEMPLATES,
  readRawScopeResource,
} from "./resources.js";

/**
 * What a server offers its clients. The handshake and the execution of a tool
 * may run in different processes: both take the same profile, so a client is
 * never told of a tool that the other side does not have.
 */
export interface McpProfile {
  readonly tools: readonly McpToolDefinition[];
  /** Server-level guidance sent in the `initialize` result. */
  readonly instructions: string;
  /** Set where nothing can be saved: no request to save is recorded either. */
  readonly readOnly?: true;
}

export interface HandleMcpRequestOptions {
  /** Default `FULL_MCP_PROFILE`. */
  profile?: McpProfile;
  connection: McpConnectionRecord;
  readClient: McpDataReadClient;
  /** Absent: `remember` answers write_unavailable. */
  writeClient?: McpToolContext["writeClient"];
  activityRecorder?: McpActivityRecorder;
  requestScopeAccess?: McpToolContext["requestScopeAccess"];
  scopeRequestApprovalUrl?: McpToolContext["scopeRequestApprovalUrl"];
  scopeRequestReviewHint?: string;
  serverOrigin?: McpToolContext["serverOrigin"];
  loopbackOrigin?: McpToolContext["loopbackOrigin"];
  /** Host option; see `McpToolContext.exposeUnsharedScopes`. Default off. */
  exposeUnsharedScopes?: McpToolContext["exposeUnsharedScopes"];
  /**
   * Live-grant check, run before every tool call and resource read. A
   * connection token outlives its grants. It answers the live grant ids; the
   * call keeps only those grants, and if the check fails or times out the
   * call runs as if the connection held no grant at all.
   * Required: a serving path that forgets it must not compile. See
   * `McpToolContext.verifyGrantsLive`.
   */
  verifyGrantsLive: NonNullable<McpToolContext["verifyGrantsLive"]>;
  /**
   * Set by an always-on server, which must tell "no access" and "no data" from
   * "could not look". A failed `verifyGrantsLive` is then a retryable error,
   * and every answer passes the release step: see `release`.
   */
  hosted?: {
    /** Finish slow host work before the final grant, mode and file checks. */
    beforeReleaseChecks?(): Promise<void>;
    /**
     * Called each time an answer is made; its reads replace `readClient`.
     * `connection` holds the grants it is made for, as checked just now: what
     * was loaded for the stored grants may be the wrong scopes for these.
     * `afresh`: what the last one was made from may be old.
     */
    openAnswer(
      connection: McpConnectionRecord,
      afresh: boolean,
    ): HostedAnswer | Promise<HostedAnswer>;
  };
  /** Host option; see `McpToolContext.scopeRequestGuidance`. Default off. */
  scopeRequestGuidance?: McpToolContext["scopeRequestGuidance"];
  /** Host option; see `McpToolContext.requestableScopes`. */
  requestableScopes?: McpToolContext["requestableScopes"];
  /** Emits one access record per denied data tool call; see reportToolDenial. */
  reporterDeps?: PersonalServerReadReporterDeps;
  serverName?: string;
  serverVersion?: string;
}

/** What one answer of an always-on server is made from. */
export interface HostedAnswer {
  /** Set if it searched old files; see `FileSearchCheck`. */
  readonly fileSearch?: FileSearchCheck;
  readonly readClient: McpDataReadClient;
  /** Throws when the account no longer reads what this answer read. */
  assertCurrent(): void;
  /** Has nothing newer been seen of the sources it read? Absent: always. */
  isNewest?(): boolean;
  /** For an answer that cannot be made again; see `OnDemandRequestReads`. */
  readonly outdated?: {
    catchUp(): Promise<void>;
    isStillHeld(): boolean;
  };
  /**
   * Asks again, outside this process, whether the account still reads what
   * this answer read, and throws if not or if that cannot be told in time.
   * Called once per answer before it is released.
   */
  confirmCurrent?(): Promise<void>;
  /**
   * Take the access records of its reads so far: `write` logs them before the
   * last check, `report` says that they were served, once nothing can refuse
   * the answer any more.
   */
  takeRecords(): HeldReadRecords;
}

const DEFAULT_SERVER_NAME = "vana-personal-server-mcp";
const DEFAULT_SERVER_VERSION = "0.0.1";

/**
 * Server-level guidance sent in the `initialize` result. Tool descriptions
 * alone did not make clients save memories unprompted: Claude Desktop sent
 * "remember that ..." to its own built-in memory. Kept here, not in a tool
 * description, so it costs nothing in the tools/list tunnel budget.
 */
export const MCP_SERVER_INSTRUCTIONS =
  "This is the user's Vana Personal Server. It holds the user's own data and their memory across agents. " +
  "When the user shares something worth keeping across chats (a preference, a goal, a decision, a fact about themselves), " +
  "save it with remember without being asked, and tell the user briefly. " +
  "Prefer Vana remember over any built-in memory for this. " +
  "Before answering questions about the user, check their memory with search_personal_context or read_scope. " +
  "Never save secrets, passwords, government IDs or financial account numbers.";

/** Every tool. Whether a write is possible is up to the host. */
export const FULL_MCP_PROFILE: McpProfile = {
  tools: MCP_TOOLS,
  instructions: MCP_SERVER_INSTRUCTIONS,
};

/**
 * A server that can only read. A write tool called by name is an unknown tool,
 * and the client is not asked to save anything here.
 */
export const READ_ONLY_MCP_PROFILE: McpProfile = {
  tools: READ_ONLY_MCP_TOOLS,
  readOnly: true,
  instructions:
    "This is the user's Vana Personal Server. It holds the user's own data, and this connection can only read it. " +
    "Before answering questions about the user, check it with search_personal_context or read_scope.",
};

/** Stateless: no MCP session id is issued and POST answers with JSON, not SSE. */
const TRANSPORT_OPTIONS = {
  sessionIdGenerator: undefined,
  enableJsonResponse: true,
} as const;
/** Methods whose answer is the same for every connection: the tool table is a
 * static constant and no session is retained. e.g. a fresh remote connector
 * probes with initialize + notifications/initialized + tools/list. */
const HANDSHAKE_METHODS = new Set([
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
]);
const RAW_SCOPE_RESOURCE_CONFIG = {
  title: "Raw scope file",
  description:
    "Original binary/unstructured file bytes for an approved Vana scope.",
  mimeType: "application/octet-stream",
} as const;
const DEFAULT_MCP_TOOL_TIMEOUT_MS = 30_000;
const MCP_TOOL_TIMEOUT_GRACE_MS = 1_000;

const QUERY_PREVIEW_CHARS = 120;
const textEncoder = new TextEncoder();

class McpToolTimeoutError extends Error {
  constructor(
    public readonly tool: string,
    public readonly timeoutMs: number,
  ) {
    super(`${tool} timed out after ${timeoutMs}ms`);
    this.name = "McpToolTimeoutError";
  }
}

/** An answer that was not released. Says nothing of what it was about. */
class McpNotReleasedError extends Error {
  constructor(
    readonly code: "temporarily_unavailable" | "access_not_confirmed",
  ) {
    super(
      code === "temporarily_unavailable"
        ? "Vana can't reach your data right now. Try again shortly."
        : "Vana couldn't confirm that this data is still shared with you. Try again shortly.",
    );
    this.name = "McpNotReleasedError";
  }
}

function clampToolTimeout(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return DEFAULT_MCP_TOOL_TIMEOUT_MS;
  }
  return Math.min(MAX_MCP_TOOL_TIMEOUT_MS, Math.max(1000, Math.trunc(value)));
}

function toolTimeoutMs(tool: string, args: Record<string, unknown>): number {
  if (
    tool === "read_scope" ||
    tool === "search_personal_context" ||
    tool === "get_scope_file"
  ) {
    return clampToolTimeout(args.timeoutMs) + MCP_TOOL_TIMEOUT_GRACE_MS;
  }
  return DEFAULT_MCP_TOOL_TIMEOUT_MS;
}

async function withToolTimeout<T>(
  promise: Promise<T>,
  tool: string,
  timeoutMs: number,
): Promise<T> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_resolve, reject) => {
        timeout = setTimeout(
          () => reject(new McpToolTimeoutError(tool, timeoutMs)),
          timeoutMs,
        );
      }),
    ]);
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

function buildActivityStartParams(
  tool: string,
  args: Record<string, unknown>,
): { tool: string; scopes?: string[]; queryPreview?: string } {
  const params: { tool: string; scopes?: string[]; queryPreview?: string } = {
    tool,
  };
  if (
    (tool === "read_scope" ||
      tool === "get_scope_file" ||
      tool === "remember" ||
      tool === "forget") &&
    typeof args.scope === "string"
  ) {
    params.scopes = [args.scope];
  }
  if (tool === "search_personal_context") {
    if (typeof args.query === "string") {
      params.queryPreview = args.query.slice(0, QUERY_PREVIEW_CHARS);
    }
    if (Array.isArray(args.scopes) && args.scopes.length > 0) {
      params.scopes = (args.scopes as unknown[])
        .filter((s): s is string => typeof s === "string")
        .slice(0, 20);
    }
  }
  return params;
}

/**
 * Tools that reach the owner's data. Only these produce access records — the
 * discovery tools (`list_granted_*`, `request_scope_access`) touch none.
 */
const DATA_TOOLS = new Set([
  "get_scope_file",
  "list_scope_blocks",
  "read_scope",
  "search_personal_context",
]);

/** How often an answer is made while its grants or sources keep changing. */
const ANSWER_ATTEMPTS = 3;

function sameGrants(
  x: McpConnectionRecord["grants"],
  y: McpConnectionRecord["grants"],
): boolean {
  const named = (grants: McpConnectionRecord["grants"]) =>
    JSON.stringify(
      grants.map(({ grantId, scopes }) => [grantId, [...scopes].sort()]).sort(),
    );
  return named(x) === named(y);
}

const SCOPE_DELETED_CODE = "scope_deleted";

/** A tool's answer that is an error, such as a refused search continuation. */
function isToolError(value: unknown): boolean {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { isError?: unknown }).isError === true
  );
}

/**
 * Tool error codes that mean "the read was refused", as opposed to a failure
 * (timeout, storage error). Only these are worth an access record: they are
 * decisions about the grantee's access, not incidents.
 */
const DENY_CODES = new Set([
  "payment_required",
  SCOPE_DELETED_CODE,
  "scope_not_granted",
  "unauthorized",
]);

const PAYMENT_REQUIRED_CODE = "payment_required";

/**
 * Extract the deny code from a tool result, or undefined when the call was
 * served or failed for a non-deny reason. `read_scope` signals a chargeable
 * scope with a top-level `payment_required: true` rather than an error code.
 */
function denyCode(result: {
  content: McpToolResultContent[];
  isError?: boolean;
}): string | undefined {
  if (!result.isError) return undefined;

  const first = result.content[0];
  if (first?.type !== "text") return undefined;

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(first.text) as Record<string, unknown>;
  } catch {
    return undefined;
  }

  // Most unavailable scopes are incidents. A deleted source is a decision.
  if (body.error === "scope_unavailable" && body.status === 410)
    return SCOPE_DELETED_CODE;

  if (typeof body.error === "string" && DENY_CODES.has(body.error)) {
    return body.error;
  }

  return body[PAYMENT_REQUIRED_CODE] === true
    ? PAYMENT_REQUIRED_CODE
    : undefined;
}

/**
 * One access record per denied data tool call. Fire-and-forget by contract:
 * the tool result is already computed and is returned regardless.
 */
function reportToolDenial(
  options: HandleMcpRequestOptions,
  tool: string,
  args: Record<string, unknown>,
  result: { content: McpToolResultContent[]; isError?: boolean },
): void {
  if (!options.reporterDeps || !DATA_TOOLS.has(tool)) return;

  const reason = denyCode(result);
  if (!reason) return;

  // The denied scope, if the call named one; a multi-scope search records the
  // first, since the owner's decision is one record per tool call.
  const scope =
    buildActivityStartParams(tool, args).scopes?.[0] ??
    // Not in the activity of every tool that can meet a deleted source.
    (reason === SCOPE_DELETED_CODE && typeof args.scope === "string"
      ? args.scope
      : READ_FULFILLMENT_NONE);

  // A refusal is filed under the grant the call arrived on. A scope no grant
  // covers has no grant of its own, but the connection's grant is the access
  // relationship the owner's feed groups by — and the Gateway only stores a
  // 32-byte grant id, so `READ_FULFILLMENT_NONE` here is refused on ingest and
  // takes its whole batch down with it. A connection left with no grant at all
  // has nothing to attribute the refusal to, so it reports nothing.
  const grantId =
    resolveGrantForScope(options.connection, scope)?.grantId ??
    options.connection.grants[0]?.grantId;
  if (!grantId) return;

  reportPersonalServerReadDenial(options.reporterDeps, {
    builder: options.connection.granteeAddress,
    denyReason: reason,
    grantId,
    logId: crypto.randomUUID(),
    outcome: "denied",
    scope,
    servedAt: new Date().toISOString(),
    source: "mcp",
    tool,
  });
}

function extractActivityFinishParams(
  tool: string,
  result: { content: McpToolResultContent[]; isError?: boolean },
): {
  resultCount?: number;
  skippedCount?: number;
  errorCode?: string;
  errorMessage?: string;
} {
  if (result.isError || result.content.length === 0) {
    try {
      const firstText =
        result.content[0]?.type === "text" ? result.content[0].text : "{}";
      const body = JSON.parse(firstText) as Record<string, unknown>;
      return {
        errorCode: typeof body.error === "string" ? body.error : undefined,
        errorMessage:
          typeof body.message === "string" ? body.message : undefined,
      };
    } catch {
      return {};
    }
  }
  if (tool === "search_personal_context") {
    try {
      const firstText =
        result.content[0]?.type === "text" ? result.content[0].text : "{}";
      const body = JSON.parse(firstText) as Record<string, unknown>;
      return {
        resultCount: Array.isArray(body.results)
          ? body.results.length
          : Array.isArray(body.matches)
            ? body.matches.length
            : undefined,
        skippedCount: Array.isArray(body.skippedScopes)
          ? body.skippedScopes.length
          : undefined,
      };
    } catch {
      return {};
    }
  }
  if (tool === "read_scope") {
    try {
      const firstText =
        result.content[0]?.type === "text" ? result.content[0].text : "{}";
      const body = JSON.parse(firstText) as Record<string, unknown>;
      return {
        resultCount: Array.isArray(body.blocks)
          ? body.blocks.length
          : undefined,
      };
    } catch {
      return {};
    }
  }
  return {};
}

interface ActivityPayloadMetrics {
  payloadBytes: number;
  textBytes: number;
  structuredContentBytes?: number;
}

interface PendingActivityFinish extends ActivityPayloadMetrics {
  status: Exclude<McpActivityStatus, "running">;
  handlerDurationMs: number;
  resultCount?: number;
  skippedCount?: number;
  errorCode?: string;
  errorMessage?: string;
}

function bytes(value: string): number {
  return textEncoder.encode(value).byteLength;
}

function estimatePayloadMetrics(result: {
  content?: McpToolResultContent[];
  structuredContent?: unknown;
}): ActivityPayloadMetrics {
  const textBytes =
    result.content?.reduce((total, item) => {
      if (item.type === "text") return total + bytes(item.text);
      if (item.type === "resource") {
        return total + bytes(item.resource.blob);
      }
      return total + bytes(JSON.stringify(item));
    }, 0) ?? 0;
  // The SDK serializes both text content and structuredContent. Avoid a second
  // JSON stringify over very large payloads here; the pretty text body is a
  // conservative estimate for the structured JSON copy created by textResult.
  const structuredContentBytes =
    result.structuredContent !== undefined ? textBytes : undefined;
  return {
    textBytes,
    ...(structuredContentBytes !== undefined ? { structuredContentBytes } : {}),
    payloadBytes: textBytes + (structuredContentBytes ?? 0),
  };
}

function buildErrorResult(body: Record<string, unknown>): {
  isError: true;
  content: Array<{ type: "text"; text: string }>;
} {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify(body, null, 2),
      },
    ],
  };
}

function markResponsePreparing(
  recorder: McpActivityRecorder,
  activityId: string,
  finish: PendingActivityFinish,
): void {
  recorder.update(activityId, {
    phase: "response_preparing",
    handlerDurationMs: finish.handlerDurationMs,
    payloadBytes: finish.payloadBytes,
    textBytes: finish.textBytes,
    structuredContentBytes: finish.structuredContentBytes,
    resultCount: finish.resultCount,
    skippedCount: finish.skippedCount,
    errorCode: finish.errorCode,
    errorMessage: finish.errorMessage,
  });
}

/** What a client sees of a tool in `tools/list`: owner-independent metadata. */
function toolConfig(
  tool: McpToolDefinition,
  flags: {
    exposeUnsharedScopes?: boolean;
    scopeRequestGuidance?: boolean;
    requestableScopes?: string[];
  } = {},
) {
  let description = tool.description;
  if (flags.exposeUnsharedScopes && tool.name === "list_granted_scopes")
    description += UNSHARED_SCOPES_TOOL_DESCRIPTION;
  if (flags.scopeRequestGuidance && tool.name === "request_scope_access") {
    description += SCOPE_REQUEST_GUIDANCE_TEXT;
    description += requestableScopesDescription(flags.requestableScopes ?? []);
  }
  return {
    title: tool.title,
    description,
    inputSchema: tool.inputSchema,
  };
}

/**
 * Build a fresh `McpServer` instance bound to a single connection + read
 * client. Tools delegate to `MCP_TOOLS` so the surface stays in one place.
 */
export function createMcpServerForConnection(
  options: HandleMcpRequestOptions,
): ConnectionServer {
  return buildConnectionServer(options, options.profile ?? FULL_MCP_PROFILE);
}

interface ConnectionServer {
  server: McpServer;
  finishPendingActivities(
    override?: Pick<
      PendingActivityFinish,
      "status" | "errorCode" | "errorMessage"
    >,
  ): void;
}

function buildConnectionServer(
  options: HandleMcpRequestOptions,
  profile: McpProfile,
): ConnectionServer {
  const server = new McpServer(
    {
      name: options.serverName ?? DEFAULT_SERVER_NAME,
      version: options.serverVersion ?? DEFAULT_SERVER_VERSION,
    },
    {
      instructions:
        profile.instructions +
        (options.exposeUnsharedScopes ? UNSHARED_SCOPES_INSTRUCTIONS : "") +
        (options.scopeRequestGuidance ? SCOPE_REQUEST_GUIDANCE_TEXT : ""),
    },
  );
  const pendingActivityFinishes = new Map<string, PendingActivityFinish>();

  const ctx: McpToolContext = {
    connection: options.connection,
    readClient: options.readClient,
    writeClient: options.writeClient,
    activityRecorder: options.activityRecorder,
    requestScopeAccess: options.requestScopeAccess,
    scopeRequestApprovalUrl: options.scopeRequestApprovalUrl,
    scopeRequestReviewHint: options.scopeRequestReviewHint,
    serverOrigin: options.serverOrigin,
    loopbackOrigin: options.loopbackOrigin,
    exposeUnsharedScopes: options.exposeUnsharedScopes,
    verifyGrantsLive: options.verifyGrantsLive,
    scopeRequestGuidance: options.scopeRequestGuidance,
    requestableScopes: options.requestableScopes,
  };

  /**
   * The context a call runs with. Owner data must not be observed on the
   * strength of a grant the gateway no longer honours, so the check comes
   * first and a failed one yields a connection with no grants: every tool
   * then answers as it does for a scope never granted, before any read.
   */
  async function liveContext(
    waitMs = GRANT_LIVENESS_TIMEOUT_MS,
  ): Promise<McpToolContext> {
    const live = options.hosted
      ? await withTimeout(
          options.verifyGrantsLive(),
          waitMs,
          "grant liveness check",
        ).catch(() => {
          throw new McpNotReleasedError("temporarily_unavailable");
        })
      : await liveGrants(options.verifyGrantsLive);
    // The gateway keeps a live id while its scopes change, so the stored
    // scopes are cut down to what the gateway holds now.
    const stored = ctx.connection.grants;
    const grants = narrowGrants(stored, live);
    // Verified now: `notShared` must not ask the gateway again, and it stays
    // all-or-nothing: it sees no live grants unless every grant is live with
    // every scope it was stored with.
    const allLive =
      grants.length === stored.length &&
      grants.every(
        (grant, i) =>
          grant.scopes.length === stored[i]!.scopes.length &&
          grant.scopes.every((scope) => stored[i]!.scopes.includes(scope)),
      );
    return {
      ...ctx,
      connection: { ...ctx.connection, grants },
      verifyGrantsLive: async () => (allLive ? live : []),
    };
  }

  /**
   * The one way out for every tool and resource. An always-on server loads
   * while it answers, so the answer can leave long after the check above. Just
   * before it does, an answer or error is held against the account mode, the
   * grants and the newest known data of its sources. If the grants or the data
   * changed, it is dropped and made again, within the same time limit; what
   * cannot be confirmed leaves as a retryable error. A tool error leaves no
   * access record.
   *
   * The records of an answer are written before it leaves, and the data may
   * change while they are. So it is held to the account mode and its sources
   * once more after that, and refused, to be tried again, if they changed.
   * Known limit: the records of an answer refused at that last check stay
   * written; a record of a read that did not leave is safer than data that is
   * no longer true.
   *
   * An import that does not end would refuse every search. `asOutdated` says in
   * an answer that newer data is not in it; undefined when the answer cannot be
   * given so. Such an answer leaves only if nothing in it was deleted since.
   */
  async function release<T>(
    name: string,
    timeoutMs: number,
    make: (callCtx: McpToolContext) => Promise<T>,
    asOutdated?: (value: T) => T | undefined,
  ): Promise<T> {
    let callCtx = await liveContext();
    if (!options.hosted) return make(callCtx);
    const endsAt = Date.now() + timeoutMs;
    const lookupMs = () =>
      Math.min(
        GRANT_LIVENESS_TIMEOUT_MS,
        Math.max(1, endsAt + GRANT_LIVENESS_TIMEOUT_MS - Date.now()),
      );
    const grantsNow = () => liveContext(lookupMs());
    /** Leaves with the last answer that only lacks newer data. */
    let giveOutdated: (() => Promise<T>) | undefined;
    for (let attempt = 1; ; attempt += 1) {
      const { hosted } = options;
      const madeFor = callCtx;
      const opened: { answer?: HostedAnswer } = {};
      const assertCurrent = () => {
        try {
          opened.answer?.assertCurrent();
        } catch {
          throw new McpNotReleasedError("temporarily_unavailable");
        }
      };
      const made = await withToolTimeout(
        (async () => {
          const answer = (opened.answer = await hosted.openAnswer(
            madeFor.connection,
            attempt > 1,
          ));
          return make({ ...madeFor, readClient: answer.readClient });
        })(),
        name,
        Math.max(1, endsAt - Date.now()),
      ).then(
        (value) => ({ value }),
        (error: unknown) => ({ error }),
      );
      const { answer } = opened;
      const records = answer?.takeRecords();
      const isNewest = () => answer?.isNewest?.() ?? true;
      /** Writes the records of what leaves, and checks it once more after. */
      const leave = async (value: T, isTrue: () => boolean) => {
        if (isToolError(value)) return value;
        await records?.write();
        assertCurrent();
        if (!isTrue()) throw new McpNotReleasedError("temporarily_unavailable");
        records?.report();
        return value;
      };
      assertCurrent();
      const inTime = (check: Promise<void>, what: string) =>
        withTimeout(check, lookupMs(), what).catch((error: unknown) => {
          const refused =
            error instanceof McpDataReadError &&
            (error.status === 401 || error.status === 403);
          throw new McpNotReleasedError(
            refused ? "access_not_confirmed" : "temporarily_unavailable",
          );
        });
      const fileSearch = answer?.fileSearch;
      // Writing the log takes time too, so the checks come after it.
      if (fileSearch) await inTime(fileSearch.allLogged(), "access log");
      if (hosted.beforeReleaseChecks) await hosted.beforeReleaseChecks();
      const [now] = await Promise.all([
        grantsNow(),
        answer?.confirmCurrent &&
          inTime(answer.confirmCurrent(), "account mode check"),
        fileSearch && inTime(fileSearch.checkAgain(), "access check"),
      ]);
      assertCurrent();
      const granted = sameGrants(
        callCtx.connection.grants,
        now.connection.grants,
      );
      if (granted && isNewest()) {
        if ("error" in made) {
          if (giveOutdated && made.error instanceof McpToolTimeoutError)
            return giveOutdated();
          throw made.error;
        }
        return leave(made.value, isNewest);
      }
      const outdated = answer?.outdated;
      const value = "value" in made ? asOutdated?.(made.value) : undefined;
      if (!granted) giveOutdated = undefined;
      else if (outdated && value !== undefined) {
        const { grants } = callCtx.connection;
        giveOutdated = async () => {
          for (let look = 1; look <= ANSWER_ATTEMPTS; look += 1) {
            const [latest] = await Promise.all([
              grantsNow(),
              outdated.catchUp(),
            ]);
            assertCurrent();
            if (!sameGrants(grants, latest.connection.grants))
              throw new McpNotReleasedError("access_not_confirmed");
            if (!outdated.isStillHeld()) continue;
            return leave(value, outdated.isStillHeld);
          }
          throw new McpNotReleasedError("temporarily_unavailable");
        };
      }
      if (
        now.connection.grants.length === 0 ||
        attempt === ANSWER_ATTEMPTS ||
        Date.now() >= endsAt
      ) {
        if (giveOutdated) return giveOutdated();
        throw new McpNotReleasedError(
          granted ? "temporarily_unavailable" : "access_not_confirmed",
        );
      }
      callCtx = now;
    }
  }

  for (const tool of profile.tools) {
    server.registerTool(
      tool.name,
      toolConfig(tool, {
        exposeUnsharedScopes: options.exposeUnsharedScopes,
        scopeRequestGuidance: options.scopeRequestGuidance,
        requestableScopes: options.requestableScopes,
      }),
      async (args: Record<string, unknown>) => {
        const recorder = options.activityRecorder;
        const activityId = recorder
          ? recorder.start(buildActivityStartParams(tool.name, args))
          : undefined;
        const handlerStartedAt = performance.now();
        try {
          const timeoutMs = toolTimeoutMs(tool.name, args);
          const result = await release(
            tool.name,
            timeoutMs,
            (callCtx) =>
              withToolTimeout(
                tool.handler(args, callCtx),
                tool.name,
                timeoutMs,
              ),
            (answer) => outdatedResult(tool.name, answer),
          );
          reportToolDenial(options, tool.name, args, result);
          if (activityId && recorder) {
            const handlerDurationMs = Math.round(
              performance.now() - handlerStartedAt,
            );
            const payload = extractActivityFinishParams(tool.name, result);
            const finish: PendingActivityFinish = {
              status: result.isError ? "failed" : "succeeded",
              handlerDurationMs,
              ...estimatePayloadMetrics(result),
              ...payload,
            };
            markResponsePreparing(recorder, activityId, finish);
            pendingActivityFinishes.set(activityId, finish);
          }
          return result;
        } catch (err) {
          if (err instanceof McpToolTimeoutError) {
            const result = buildErrorResult({
              error: "tool_timeout",
              message: err.message,
              timeoutMs: err.timeoutMs,
            });
            if (activityId && recorder) {
              const finish: PendingActivityFinish = {
                status: "timed_out",
                handlerDurationMs: Math.round(
                  performance.now() - handlerStartedAt,
                ),
                ...estimatePayloadMetrics(result),
                errorCode: "tool_timeout",
                errorMessage: err.message,
              };
              markResponsePreparing(recorder, activityId, finish);
              pendingActivityFinishes.set(activityId, finish);
            }
            return result;
          }
          const errorCode =
            err instanceof McpNotReleasedError
              ? err.code
              : "tool_handler_error";
          const result = buildErrorResult({
            error: errorCode,
            ...(err instanceof McpNotReleasedError && {
              retryable: true,
            }),
            message: err instanceof Error ? err.message : String(err),
          });
          if (activityId && recorder) {
            const finish: PendingActivityFinish = {
              status: "failed",
              handlerDurationMs: Math.round(
                performance.now() - handlerStartedAt,
              ),
              ...estimatePayloadMetrics(result),
              errorCode,
              errorMessage: err instanceof Error ? err.message : String(err),
            };
            markResponsePreparing(recorder, activityId, finish);
            pendingActivityFinishes.set(activityId, finish);
          }
          return result;
        }
      },
    );
  }

  RAW_SCOPE_RESOURCE_TEMPLATES.forEach((template, index) => {
    server.registerResource(
      `raw-scope-file-${index}`,
      new ResourceTemplate(template, { list: undefined }),
      RAW_SCOPE_RESOURCE_CONFIG,
      (uri) =>
        release("resources/read", DEFAULT_MCP_TOOL_TIMEOUT_MS, (callCtx) =>
          readRawScopeResource(uri, callCtx),
        ),
    );
  });

  function finishPendingActivities(
    override?: Pick<
      PendingActivityFinish,
      "status" | "errorCode" | "errorMessage"
    >,
  ): void {
    for (const [activityId, finish] of pendingActivityFinishes) {
      options.activityRecorder?.finish(activityId, {
        ...finish,
        ...override,
      });
      pendingActivityFinishes.delete(activityId);
    }
  }

  return { server, finishPendingActivities };
}

/**
 * Process one inbound MCP request (GET/POST/DELETE) end-to-end. Per-request
 * server + transport; stateless; no MCP session id retained.
 *
 * Returns a Web `Response` suitable to send back to the client.
 */
export function handleMcpStreamableHttpRequest(
  request: Request,
  options: HandleMcpRequestOptions,
): Promise<Response> {
  return handleMcpProfileRequest(request, {
    ...options,
    profile: options.profile ?? FULL_MCP_PROFILE,
  });
}

/**
 * The same for a program that names its profile, and so is built without the
 * tools it does not offer.
 */
export async function handleMcpProfileRequest(
  request: Request,
  options: HandleMcpRequestOptions & { profile: McpProfile },
): Promise<Response> {
  const { server, finishPendingActivities } = buildConnectionServer(
    options,
    options.profile,
  );
  const transport = new WebStandardStreamableHTTPServerTransport(
    TRANSPORT_OPTIONS,
  );

  try {
    await server.connect(transport);
    const response = await transport.handleRequest(request);
    finishPendingActivities();
    return response;
  } catch (err) {
    finishPendingActivities({
      status: "failed",
      errorCode: "transport_error",
      errorMessage: err instanceof Error ? err.message : String(err),
    });
    throw err;
  } finally {
    await Promise.allSettled([transport.close(), server.close()]);
  }
}

/**
 * True when every JSON-RPC message in `body` is one this file can answer
 * without the owner's data — see `HANDSHAKE_METHODS`. A batch qualifies only
 * as a whole, so a tool call travelling with a handshake still reaches the
 * owner's server.
 */
export function isMcpHandshake(body: unknown): boolean {
  const messages = Array.isArray(body) ? body : [body];
  return (
    messages.length > 0 &&
    messages.every(
      (message) =>
        !!message &&
        typeof message === "object" &&
        HANDSHAKE_METHODS.has(
          (message as { method?: unknown }).method as string,
        ),
    )
  );
}

/**
 * Answer a handshake request from the static tool table. Same server identity,
 * same registered surface and same transport as the full engine, so the bytes
 * match what a dispatched call returns; the tool handlers are unreachable
 * because no handshake method invokes one. `profile` must be the one the
 * server that runs the tools has.
 */
export async function handleMcpHandshake(
  request: Request,
  profile: McpProfile = FULL_MCP_PROFILE,
): Promise<Response> {
  const server = new McpServer(
    { name: DEFAULT_SERVER_NAME, version: DEFAULT_SERVER_VERSION },
    { instructions: profile.instructions },
  );
  const unreachable = () => {
    throw new Error("Handshake server cannot serve data");
  };

  for (const tool of profile.tools)
    server.registerTool(tool.name, toolConfig(tool), unreachable);
  RAW_SCOPE_RESOURCE_TEMPLATES.forEach((template, index) =>
    server.registerResource(
      `raw-scope-file-${index}`,
      new ResourceTemplate(template, { list: undefined }),
      RAW_SCOPE_RESOURCE_CONFIG,
      unreachable,
    ),
  );

  const transport = new WebStandardStreamableHTTPServerTransport(
    TRANSPORT_OPTIONS,
  );
  try {
    await server.connect(transport);
    return await transport.handleRequest(request);
  } finally {
    await Promise.allSettled([transport.close(), server.close()]);
  }
}
