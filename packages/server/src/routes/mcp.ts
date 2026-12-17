import type { ServerAccount } from "@opendatalabs/personal-server-ts-core/keys";
import type { LocalHistory } from "@opendatalabs/personal-server-ts-core/localdb";
/**
 * MCP routes — both the Claude-facing `/mcp/:token` Streamable HTTP endpoint
 * and the owner-only `/v1/mcp/connections` management surface.
 *
 * §1–§3 of `260604-PLAN-vana-mcp-personal-server.md`.
 *
 * Owner endpoints reuse `createServerApiAuth().authorizeOwner` so the same
 * auth surface that gates `/v1/grants` gates connection management. The
 * Claude-facing endpoint uses the connection token as a capability — there
 * is no Web3Signed payload from Claude; the token resolves to a connection
 * and we then sign reads ourselves with the per-connection grantee.
 *
 * NOTE on Phase-1 storage: this route accepts an `McpConnectionStore` from
 * the caller. The in-memory implementation in `core/src/mcp/store.ts` is
 * fine for tests and the first server-side smoke; for Web PS Lite an
 * IndexedDB-backed adapter is the natural production path (Phase-2 §4
 * "encrypt grantee private keys at rest" applies there).
 */

import { randomBytes } from "node:crypto";
import { Hono } from "hono";
import type { Context } from "hono";
import type { Logger } from "pino";
import {
  assertReadsFiles,
  type ScopeLoad,
} from "@opendatalabs/personal-server-ts-core/sync";
import type {
  DataPortabilityGatewayConfig,
  GatewayClient,
} from "@opendatalabs/vana-sdk/node";
import {
  approveMcpOAuthAuthorization,
  approveMcpOAuthAuthorizationWithScopes,
  approveMcpConnection,
  approveMcpScopeAccessRequest,
  editMcpConnectionAccess,
  liveGrants,
  liveMcpGrants,
  lookUpLiveMcpGrants,
  narrowGrants,
  buildMcpProtectedResourceMetadataUrl,
  buildMcpUrl,
  buildStableMcpUrl,
  createInMemoryMcpOAuthAuthorizationStore,
  createInMemoryMcpOAuthClientStore,
  createMcpConnection,
  createMcpOAuthAuthorization,
  createInMemoryMcpConnectionStore,
  createInMemoryMcpSessionStore,
  createInMemoryMcpProofReplayStore,
  createMcpSession,
  createMcpSessionAuthPort,
  buildMcpSessionConnection,
  type McpSessionPaymentConfig,
  type McpProofReplayStore,
  createMcpDataReadClient,
  createMcpDataWriteClient,
  McpDataWriteError,
  type McpDataWriteClient,
  withScopeLoads,
  denyMcpScopeAccessRequest,
  getMcpConnectionView,
  handleMcpStreamableHttpRequest,
  hashConnectionToken,
  listMcpConnectionViews,
  loadMcpGranteeAccount,
  MCP_CONNECTION_NOT_FOUND,
  McpConnectionNotFoundError,
  McpConnectionStateError,
  McpIngress,
  MCP_SCOPE_REQUEST_OPEN_CONNECTION_PARAM,
  isMcpConnectionId,
  resolveMcpScopeRequestApprovalUrl,
  McpOAuthAuthorizationError,
  isAllowedOAuthRedirectUri,
  McpScopeRequestError,
  MCP_SCOPE_REQUEST_NOT_FOUND,
  MCP_SCOPE_REQUEST_TOKEN_HEADER,
  McpInvalidScopeError,
  readMcpScopeRequestWithToken,
  redeemMcpOAuthAuthorizationCode,
  refreshMcpOAuthToken,
  requestMcpScopeAccess,
  toMcpOAuthAuthorizationView,
  revokeMcpConnection,
  toMcpConnectionView,
  type McpConnectionGrant,
  type McpConnectionRecord,
  type McpConnectionStore,
  type McpSessionStore,
  type McpOAuthAuthorizationStore,
  type McpOAuthClientRecord,
  type McpOAuthClientStore,
  type McpOAuthTransactions,
  type CreateMcpOAuthAuthorizationInput,
  type RedeemMcpOAuthAuthorizationCodeInput,
  type RefreshMcpOAuthTokenInput,
  type McpActivityRecorder,
  type McpProfile,
  type McpScopeRequestApprovalUrlHook,
  createFileSearchCheck,
  type FileSearchCheck,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  gatewayGrantLiveness,
  type GatewayGrantResponse,
} from "@opendatalabs/personal-server-ts-core/grants";
import {
  holdReadRecords,
  type OwnedAccountStorageMode,
  type PersonalServerDataApiDeps,
  type PersonalServerApiAuthPort,
  type PersonalServerReadFulfillmentReporter,
  type StreamSyncReadPort,
  type OnDemandStreamReads,
} from "@opendatalabs/personal-server-ts-core/api";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import { createServerApiAuth } from "../api-auth.js";
import { createBodyLimit, DEFAULT_MAX_SIZE } from "../middleware/body-limit.js";
import { arrivedOnLoopbackListener } from "../middleware/local-listener.js";
import {
  authenticateRequest,
  isWeb3SignedLifetimeError,
  web3SignedProofId,
  boundedProofExpiry,
} from "@opendatalabs/personal-server-ts-core/auth";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import type { WriteSessionStore } from "@opendatalabs/personal-server-ts-core/write";
import { verifyDataWritePolicy } from "@opendatalabs/personal-server-ts-core/policy";
import type { ServerSigner } from "@opendatalabs/personal-server-ts-core/signing";
import type { HierarchyManagerOptions } from "@opendatalabs/personal-server-ts-core/storage/hierarchy";
import type { IndexManager } from "@opendatalabs/personal-server-ts-core/storage/index";
import type {
  DataStoragePort,
  RuntimeAvailabilityPort,
} from "@opendatalabs/personal-server-ts-core/ports";
import type { TokenStore } from "../token-store.js";
import { withLegacyProjection } from "@opendatalabs/personal-server-ts-core/storage/legacy-projection";
import { createNodeDataStorage } from "../storage/node-data-storage.js";
import { unwiredLegacyWriteSeal } from "../storage/unwired-legacy-write-seal.js";
import type { LegacyWriteSeal } from "@opendatalabs/personal-server-ts-core/storage/legacy-write-seal";

export interface McpRouteDeps {
  /** The routes offer every tool; `createHostedMcpExecutor` takes a profile. */
  profile?: never;
  logger: Logger;
  /** The seal for the fallback storage built when no `dataStorage` is given. */
  legacyWriteSeal?: LegacyWriteSeal;
  /**
   * `serverOrigin` used both as the Web3Signed `aud` for the per-connection
   * grantee's self-issued read requests AND as the base URL printed back to
   * the user when they create a connection ("paste this into Claude").
   * Caller may pass a thunk if the public origin depends on relay state.
   */
  serverOrigin: string | (() => string);
  serverOwner?: `0x${string}`;
  /** The server's own account address — required for x402 payment settlement. */
  serverAddress?: `0x${string}`;
  serverSigner?: Pick<
    ServerSigner,
    "signGrantRegistration" | "signRecordDataAccess"
  >;
  gateway: GatewayClient;
  gatewayConfig?: (DataPortabilityGatewayConfig & { url?: string }) | null;
  /**
   * Enables x402 pay-per-read for self-signing (chatbot) MCP sessions only.
   * The owner/OAuth connection path is always free regardless of this flag.
   */
  paymentEnabled?: boolean;
  ownAppAccountUrl?: string;
  /**
   * Lifetime in seconds of grants this server signs itself for MCP
   * connections when there is no live grant expiry to keep. Unset or 0
   * signs perpetual grants (the default).
   */
  mcpGrantTtlSeconds?: number;
  devToken?: string;
  accessToken?: string;
  tokenStore?: TokenStore;
  accessLogWriter: AccessLogWriter;
  readFulfillmentReporter?: PersonalServerReadFulfillmentReporter;
  indexManager?: IndexManager;
  hierarchyOptions?: HierarchyManagerOptions;
  dataStorage?: DataStoragePort;
  /** See `AppDeps.loadedStorage`. */
  loadedStorage?: (loads: readonly ScopeLoad[]) => DataStoragePort;
  streamSyncRead?: StreamSyncReadPort;
  history?: LocalHistory;
  /** The account's storage mode; every MCP engine reads through this one. */
  accountStorageMode?: OwnedAccountStorageMode;
  /**
   * An always-on server: establish the mode as of now, from the Gateway. Never
   * rejects. Asked again before an answer made from old files is released.
   */
  refreshAccountMode?: () => Promise<void>;
  runtimeAvailability?: RuntimeAvailabilityPort;
  /** Per-process connection store. Defaults to in-memory. */
  connectionStore?: McpConnectionStore;
  /**
   * Per-process store for self-signing chatbot MCP sessions (Option A).
   * Defaults to in-memory. Shared within `mcpStreamableHttpRoutes` between the
   * `/mcp/session` handshake and the `/mcp` reads.
   */
  sessionStore?: McpSessionStore;
  /**
   * Per-process replay guard for `/mcp/session` handshake proofs. Defaults to
   * in-memory. Rejects reuse of a still-valid Web3Signed proof.
   */
  proofReplayStore?: McpProofReplayStore;
  /**
   * OAuth authorization store shared by `/mcp/oauth/authorize`,
   * `/mcp/oauth/token`, and the owner approval endpoint.
   */
  oauthAuthorizationStore?: McpOAuthAuthorizationStore;
  /**
   * Sign-in state shared by several processes. When present, authorize and
   * token use it instead of the connection and authorization stores, and the
   * caller mounts its own owner routes.
   */
  oauthTransactions?: McpOAuthTransactions;
  /** DCR client metadata, read back at authorize to name the connection. */
  oauthClientStore?: McpOAuthClientStore;
  /** Activity recorder for live MCP call visibility. */
  activityRecorder?: McpActivityRecorder;
  /**
   * Vana Web approval surface. `/mcp/oauth/authorize` redirects owners here
   * with `mcp_authorization` and `ps_origin` query params.
   */
  oauthApprovalUrl?: string | (() => string);
  /**
   * Host page where the owner answers an MCP client's scope request. When it
   * returns a URL, `request_scope_access` gives it to the agent to show the
   * user. Absent: the agent is told to wait for approval in Vana.
   */
  scopeRequestApprovalUrl?: McpScopeRequestApprovalUrlHook;
  scopeRequestReviewHint?: string;
  /** Opt-in `notShared` on `list_granted_scopes`; see McpToolContext. */
  mcpExposeUnsharedScopes?: boolean;
  /**
   * The deletion tracker and owner the ordinary data route gets; used only
   * by the owner-wide `notShared` listing, never by reads. No canonical view:
   * canonical-only scopes join `notShared` together with moving MCP reads to
   * the canonical view (follow-up after the demo).
   */
  mcpOwnerListingDeps?: Pick<
    PersonalServerDataApiDeps,
    "scopeDeletions" | "serverOwner"
  >;
  /** Opt-in `nextAction` on read-side `scope_not_granted`. */
  mcpScopeRequestGuidance?: boolean;
  /** Allow the owner to narrow connection scopes; default off. */
  mcpOwnerAccessEdit?: boolean;
  /** Static scope ids listed in `request_scope_access` under guidance. */
  mcpRequestableScopes?: string[];
  /**
   * MCP writes (`remember`): the store the data route redeems write sessions
   * from, and a dispatcher into the mounted data route. Absent: MCP stays
   * read-only and `remember` answers write_unavailable.
   */
  mcpWrites?: {
    sessionStore: WriteSessionStore;
    dispatch(request: Request): Promise<Response>;
  };
  /** Loopback auth listener port; requests on it are local MCP clients. */
  localApprovalPort?: number;
  /** Main (tunneled) port; a collision with `localApprovalPort` disables local MCP. */
  serverPort?: number;
}

function resolveOrigin(origin: string | (() => string)): string {
  return typeof origin === "function" ? origin() : origin;
}

type ListenerDeps = Pick<
  McpRouteDeps,
  "serverOrigin" | "localApprovalPort" | "serverPort"
>;

/** Which listener accepted the request: the loopback one or the tunneled main one. */
function requestIngress(c: Context, deps: ListenerDeps): McpIngress {
  const listeners = {
    localApprovalPort: deps.localApprovalPort,
    serverPort: deps.serverPort,
  };
  return arrivedOnLoopbackListener(c, listeners)
    ? McpIngress.Loopback
    : McpIngress.Public;
}

/**
 * The origin every OAuth/discovery URL in this response must name. A local
 * client on the loopback listener gets the exact origin it called (RFC 9728:
 * the advertised resource must match the URL the client used, so `localhost`
 * and `127.0.0.1` differ); everyone else gets the public origin.
 */
function requestOrigin(c: Context, deps: ListenerDeps): string {
  if (requestIngress(c, deps) === McpIngress.Public) {
    return resolveOrigin(deps.serverOrigin);
  }
  return new URL(c.req.url).origin;
}

/** The origin the caller used, only when the call arrived on the loopback listener. */
function loopbackOriginOption(
  c: Context,
  deps: ListenerDeps,
): { loopbackOrigin: string } | Record<string, never> {
  return requestIngress(c, deps) === McpIngress.Loopback
    ? { loopbackOrigin: requestOrigin(c, deps) }
    : {};
}

function jsonError(status: number, errorCode: string, message: string) {
  return {
    error: { code: status, errorCode, message },
  };
}

function bearerToken(request: Request): string | null {
  const authorization = request.headers.get("authorization");
  if (!authorization?.startsWith("Bearer ")) return null;
  const token = authorization.slice("Bearer ".length).trim();
  return token.length > 0 ? token : null;
}

function mcpUnauthorized(
  origin: string,
  message = "MCP authorization required",
) {
  return new Response(
    JSON.stringify(jsonError(401, "MCP_AUTH_REQUIRED", message)),
    {
      status: 401,
      headers: {
        "content-type": "application/json",
        "www-authenticate": `Bearer resource_metadata="${buildMcpProtectedResourceMetadataUrl(origin)}", scope="vana:read"`,
      },
    },
  );
}

/** Grant types this OAuth server implements — advertised and enforced here. */
const AUTHORIZATION_CODE_GRANT = "authorization_code";
const REFRESH_TOKEN_GRANT = "refresh_token";
const SUPPORTED_GRANT_TYPES = [
  AUTHORIZATION_CODE_GRANT,
  REFRESH_TOKEN_GRANT,
] as const;

function isSupportedGrantType(
  value: string,
): value is (typeof SUPPORTED_GRANT_TYPES)[number] {
  return (SUPPORTED_GRANT_TYPES as readonly string[]).includes(value);
}

/** Longest DCR client_name kept, in code points; it labels the connection. */
const MAX_CLIENT_NAME_CHARS = 64;
const MAX_CLIENT_URI_CHARS = 2048;
/** Control and format chars: NUL, newlines, bidi overrides, zero-width. */
const INVISIBLE_CHARS = /[\p{Cc}\p{Cf}]/gu;
const WEB_PROTOCOLS = new Set(["https:", "http:"]);

/** A printable label from an untrusted string, e.g. " Maple\u202e " → "Maple". */
function cleanClientName(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const visible = value.replace(INVISIBLE_CHARS, "").trim();
  const capped = Array.from(visible).slice(0, MAX_CLIENT_NAME_CHARS).join("");
  return capped.trim() || undefined;
}

/** An http(s) URL or nothing: the owner may be shown it as a link. */
function cleanClientUri(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > MAX_CLIENT_URI_CHARS) {
    return undefined;
  }
  try {
    const url = new URL(value.trim());
    return WEB_PROTOCOLS.has(url.protocol) ? url.href : undefined;
  } catch {
    return undefined;
  }
}

function authorizationServerMetadata(origin: string) {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/mcp/oauth/authorize`,
    token_endpoint: `${origin}/mcp/oauth/token`,
    registration_endpoint: `${origin}/mcp/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: [...SUPPORTED_GRANT_TYPES],
    token_endpoint_auth_methods_supported: ["none"],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: ["vana:read"],
  };
}

function protectedResourceMetadata(origin: string) {
  return {
    resource: buildStableMcpUrl(origin),
    authorization_servers: [origin],
    bearer_methods_supported: ["header"],
    scopes_supported: ["vana:read"],
    resource_name: "Vana Personal Server MCP",
  };
}

function resolveApprovalUrl(
  deps: Pick<McpRouteDeps, "oauthApprovalUrl">,
): string | null {
  const value = deps.oauthApprovalUrl;
  if (!value) return null;
  return typeof value === "function" ? value() : value;
}

function redirectWithOAuthError(
  redirectUri: string,
  error: string,
  description: string,
  state: string | null,
): Response {
  // RFC 6749 4.1.2.1: never redirect to an invalid or unvalidated URI.
  if (isAllowedOAuthRedirectUri(redirectUri)) {
    const url = new URL(redirectUri);
    url.searchParams.set("error", error);
    url.searchParams.set("error_description", description);
    if (state) url.searchParams.set("state", state);
    return Response.redirect(url.toString(), 302);
  }
  return new Response(
    JSON.stringify({
      error,
      error_description: description,
      ...(state ? { state } : {}),
    }),
    {
      status: 400,
      headers: { "content-type": "application/json" },
    },
  );
}

async function parseFormBody(request: Request): Promise<URLSearchParams> {
  const text = await request.text();
  return new URLSearchParams(text);
}

/**
 * A switched request must never accidentally answer from the old store.
 * Every operation fails loudly, including optional reads that callers might
 * otherwise treat as a missing entry or an empty listing.
 */
function sealedMcpLegacyStorage(mode: "switched" | "unknown"): DataStoragePort {
  return new Proxy({} as DataStoragePort, {
    get() {
      return () => {
        throw mode === "unknown"
          ? new ProtocolError(
              503,
              "ACCOUNT_MODE_UNKNOWN",
              "The account's storage mode is not known yet. Try again shortly.",
            )
          : new ProtocolError(
              503,
              "STREAM_SYNC_LEGACY_STORAGE",
              "Legacy storage is sealed for a switched account.",
            );
      };
    },
  });
}

function streamSyncMemoryWriteRefusal(
  message = "Memory writes are not available through stream sync.",
): McpDataWriteClient {
  return {
    async updateScope() {
      throw new McpDataWriteError(
        409,
        jsonError(409, "STREAM_SYNC_WRITE_UNAVAILABLE", message),
      );
    },
  };
}

/**
 * The key and the grant checks one request reads with, in place of the
 * connection's stored key and this server's own checks.
 */
export interface McpRequestAccess {
  readonly granteeAccount: ServerAccount;
  readonly auth: PersonalServerApiAuthPort;
}

/** What one request is executed with, behind a route or without one. */
export interface McpExecutionDeps extends Omit<McpRouteDeps, "profile"> {
  /** The tools and instructions offered. Default: all. */
  profile?: McpProfile;
  readonly access?: McpRequestAccess;
  /** The request is a search, which may read a file in many pages. */
  readonly isSearch?: boolean;
}

function buildDataApiDeps(
  deps: McpExecutionDeps,
  loads?: readonly ScopeLoad[],
): PersonalServerDataApiDeps {
  // Pin the account's answer before constructing either path. A reader being
  // wired is a runtime capability, not permission to use it.
  const mode = deps.accountStorageMode?.read() ?? "unknown";
  const switched = mode === "switched";
  const dataStorage =
    mode !== "unswitched"
      ? sealedMcpLegacyStorage(mode)
      : ((loads && deps.loadedStorage?.(loads)) ??
        deps.dataStorage ??
        (deps.indexManager && deps.hierarchyOptions
          ? withLegacyProjection(
              createNodeDataStorage({
                indexManager: deps.indexManager,
                hierarchyOptions: deps.hierarchyOptions,
                legacyWriteSeal:
                  deps.legacyWriteSeal ?? unwiredLegacyWriteSeal(),
              }),
            )
          : undefined));
  if (!dataStorage) {
    throw new Error(
      "mcpRoutes requires either `dataStorage` or `{ indexManager, hierarchyOptions }` to build the read path",
    );
  }

  const auth: PersonalServerApiAuthPort =
    deps.access?.auth ??
    createServerApiAuth({
      serverOrigin: deps.serverOrigin,
      serverOwner: deps.serverOwner,
      gateway: deps.gateway,
      devToken: deps.devToken,
      accessToken: deps.accessToken,
      tokenStore: deps.tokenStore,
      dataStorage: mode === "unswitched" ? dataStorage : undefined,
      runtimeAvailability: deps.runtimeAvailability,
    });

  return {
    storage: dataStorage,
    streamSyncRead: switched ? deps.streamSyncRead : undefined,
    history: switched ? deps.history : undefined,
    accountStorageMode: {
      owner: deps.accountStorageMode?.owner ?? deps.serverOwner ?? "",
      read: () => mode,
    },
    auth,
    accessLogWriter: deps.accessLogWriter,
    readFulfillmentReporter: deps.readFulfillmentReporter,
    runtimeAvailability: deps.runtimeAvailability,
    logger: deps.logger,
  };
}

/** Writes as the connection grantee, when the host wired MCP writes. */
function buildWriteClient(
  deps: McpExecutionDeps,
  granteeAccount: ReturnType<typeof loadMcpGranteeAccount>,
  dataApiDeps: PersonalServerDataApiDeps,
): McpDataWriteClient | undefined {
  if (dataApiDeps.accountStorageMode?.read() === "switched") {
    return streamSyncMemoryWriteRefusal();
  }
  const serverOwner = deps.serverOwner;
  if (!deps.mcpWrites || !serverOwner) return undefined;
  return createMcpDataWriteClient({
    serverOrigin: resolveOrigin(deps.serverOrigin),
    granteeAccount,
    storage: dataApiDeps.storage,
    sessionStore: deps.mcpWrites.sessionStore,
    dispatch: deps.mcpWrites.dispatch,
    authorize: async ({ scope, grantId }) => {
      await verifyDataWritePolicy(
        {
          signer: granteeAccount.address,
          grantId,
          requestedScope: scope,
          serverOwner,
        },
        {
          authSessionVerifier: deps.gateway,
          grantVerifier: deps.gateway,
          runtimeAvailability: deps.runtimeAvailability,
        },
      );
      // Recheck after policy's asynchronous work, before updateScope reads
      // the legacy record. A switch must not race a read-modify-write.
      const mode = deps.accountStorageMode?.read() ?? "unknown";
      if (mode !== "unswitched") {
        throw new ProtocolError(
          mode === "switched" ? 409 : 503,
          mode === "switched"
            ? "STREAM_SYNC_WRITE_UNAVAILABLE"
            : "ACCOUNT_MODE_UNKNOWN",
          "Legacy memory writes are unavailable for this account mode.",
        );
      }
    },
  });
}

/**
 * Shared engine for ordinary MCP connections and authenticated TEE dispatch.
 * `loads` is what an always-on server just loaded for this request: a scope
 * that could not be loaded is named, and nothing can be written. `loadsFor`
 * gives the loads of an answer made for `granted`, which may be fewer than the
 * stored grants `loads` was chosen by, or of one made `afresh`, through the
 * stream reads of that answer.
 */
export function executeMcpConnectionRequest(
  request: Request,
  connection: McpConnectionRecord,
  deps: McpExecutionDeps,
  loads?: readonly ScopeLoad[],
  loadsFor?: (
    granted: McpConnectionRecord,
    reads: OnDemandStreamReads | undefined,
    afresh: boolean,
  ) => Promise<readonly ScopeLoad[]>,
): Promise<Response> {
  const granteeAccount =
    deps.access?.granteeAccount ??
    loadMcpGranteeAccount({
      address: connection.granteeAddress,
      publicKey: connection.granteePublicKey,
      encryptedPrivateKey: connection.encryptedGranteePrivateKey,
    });
  const dataApiDeps = buildDataApiDeps(deps, loads);
  let chosen = { loads, dataApiDeps };
  /** The last grants the Gateway showed, to see them expire without asking. */
  const shown = new Map<string, GatewayGrantResponse>();
  const isLive = (grant: GatewayGrantResponse) =>
    gatewayGrantLiveness(grant, Date.now()).status === "live";
  const readClientOver = (
    over: Partial<PersonalServerDataApiDeps> = {},
    fileSearch?: FileSearchCheck,
  ) =>
    createMcpDataReadClient({
      fileSearch,
      serverOrigin: resolveOrigin(deps.serverOrigin),
      granteeAccount,
      dataApiDeps: { ...chosen.dataApiDeps, ...over },
    });
  // Only a switched account reads streams; see `buildDataApiDeps`.
  const { streamSyncRead } = dataApiDeps;
  const loaded = streamSyncRead?.onDemand?.forRequest();
  return handleMcpStreamableHttpRequest(request, {
    ...(deps.profile && { profile: deps.profile }),
    connection,
    readClient: readClientOver(),
    writeClient: loads
      ? streamSyncMemoryWriteRefusal(
          "Claude can't save memories through always-on yet.",
        )
      : buildWriteClient(deps, granteeAccount, dataApiDeps),
    activityRecorder: deps.activityRecorder,
    verifyGrantsLive: () =>
      loads
        ? lookUpLiveMcpGrants(connection, {
            async getGrant(id) {
              const grant = await deps.gateway.getGrant(id);
              if (grant && isLive(grant)) shown.set(id, grant);
              else shown.delete(id);
              return grant;
            },
          })
        : liveMcpGrants(connection, deps.gateway),
    hosted: loads && {
      async openAnswer(granted, afresh) {
        const reads = loaded?.forAnswer({ afresh });
        const now = loadsFor ? await loadsFor(granted, reads, afresh) : loads;
        if (now !== chosen.loads)
          chosen = { loads: now, dataApiDeps: buildDataApiDeps(deps, now) };
        const { take, ...records } = holdReadRecords(chosen.dataApiDeps);
        const mode = deps.accountStorageMode;
        // Set once per request; another request may learn of a switch since.
        const readsFiles =
          dataApiDeps.accountStorageMode?.read() === "unswitched";
        // An answer that touched no file holds in either mode.
        const touchedFiles =
          readsFiles && now.some((load) => load.state !== "failed");
        const { refreshAccountMode } = deps;
        const fileSearch =
          deps.isSearch && touchedFiles && refreshAccountMode
            ? createFileSearchCheck(request.signal)
            : undefined;
        // Its many log entries are written as it reads, so that nothing slow
        // is left to do after the last check. Reports wait for the release.
        if (fileSearch)
          records.accessLogWriter = chosen.dataApiDeps.accessLogWriter;
        return {
          fileSearch,
          readClient: withScopeLoads(
            readClientOver(
              {
                ...records,
                ...(streamSyncRead &&
                  reads && {
                    streamSyncRead: { ...streamSyncRead, onDemand: reads },
                  }),
              },
              fileSearch,
            ),
            now,
            reads &&
              ((scope) => reads.load([scope], { signal: request.signal })),
          ),
          ...(reads && {
            isNewest: reads.isNewest,
            outdated: {
              catchUp: reads.catchUp,
              isStillHeld: reads.isStillHeld,
            },
          }),
          assertCurrent() {
            request.signal.throwIfAborted();
            if (mode && readsFiles) assertReadsFiles(mode);
            if (fileSearch && ![...shown.values()].every(isLive))
              throw new Error("A grant of this search has expired");
          },
          // Nothing tells this server of a switch, so an answer from old files
          // waits for the Gateway to say the account still reads them.
          ...(mode &&
            touchedFiles &&
            refreshAccountMode && {
              async confirmCurrent() {
                await refreshAccountMode();
                assertReadsFiles(mode);
              },
            }),
          takeRecords: take,
        };
      },
    },
    // Denied tool calls are recorded by the wrapper, not the read path.
    reporterDeps: {
      readFulfillmentReporter: deps.readFulfillmentReporter,
      logger: deps.logger,
    },
  });
}

/** Activity-log tool names for owner answers to a client's scope request. */
const SCOPE_REQUEST_APPROVE_ACTIVITY = "owner.scope_request.approve";
const SCOPE_REQUEST_DENY_ACTIVITY = "owner.scope_request.deny";

function scopeRequestErrorCode(err: unknown): string {
  if (err instanceof McpScopeRequestError) return err.code;
  if (err instanceof McpConnectionNotFoundError)
    return MCP_CONNECTION_NOT_FOUND;
  if (err instanceof McpConnectionStateError) return "INVALID_STATE";
  return "INTERNAL";
}

function scopeRequestErrorResponse(c: Context, err: unknown): Response | null {
  if (err instanceof McpConnectionNotFoundError) {
    return c.json(jsonError(404, MCP_CONNECTION_NOT_FOUND, err.message), 404);
  }
  if (err instanceof McpConnectionStateError) {
    return c.json(jsonError(409, "INVALID_STATE", err.message), 409);
  }
  if (err instanceof McpScopeRequestError) {
    return c.json(jsonError(err.status, err.code, err.message), err.status);
  }
  return null;
}

/**
 * Hono sub-app for the owner-only `/v1/mcp/connections` endpoints.
 * Mount under `/v1/mcp/connections` in `app.ts`.
 */
export function mcpConnectionsRoutes(deps: McpRouteDeps): Hono {
  const app = new Hono();
  app.use("*", createBodyLimit(DEFAULT_MAX_SIZE));
  const store = deps.connectionStore ?? createInMemoryMcpConnectionStore();

  const ownerAuth: PersonalServerApiAuthPort = createServerApiAuth({
    serverOrigin: deps.serverOrigin,
    serverOwner: deps.serverOwner,
    gateway: deps.gateway,
    devToken: deps.devToken,
    accessToken: deps.accessToken,
    tokenStore: deps.tokenStore,
  });

  async function requireOwner(c: Context): Promise<Response | null> {
    try {
      await ownerAuth.authorizeOwner(c.req.raw);
      return null;
    } catch (err) {
      if (err instanceof ProtocolError) {
        return c.json(err.toJSON(), err.code as 401 | 403);
      }
      throw err;
    }
  }

  app.post("/", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    let body: { displayName?: string } = {};
    try {
      body = (await c.req.json()) as { displayName?: string };
    } catch {
      body = {};
    }
    const created = await createMcpConnection(
      { displayName: body.displayName },
      { store, publicOrigin: resolveOrigin(deps.serverOrigin) },
    );
    return c.json(created, 201);
  });

  app.get("/", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    const records = await listMcpConnectionViews(store);
    return c.json({ connections: records });
  });

  // One connection, e.g. the pending scope request Vana Web renders. An
  // unknown id answers MCP_CONNECTION_NOT_FOUND, never the generic NOT_FOUND
  // a server without this route returns.
  app.get("/:id", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    try {
      return c.json(await getMcpConnectionView(c.req.param("id"), store));
    } catch (caught) {
      const response = scopeRequestErrorResponse(c, caught);
      if (response) return response;
      throw caught;
    }
  });

  // The pending request, read with the token from its approval link instead
  // of an owner signature, so the owner signs only to answer. Every failure
  // is the same 404, so the route does not reveal which requests exist.
  app.get("/:id/scope-request", async (c) => {
    const view = await readMcpScopeRequestWithToken(
      {
        connectionId: c.req.param("id"),
        token: c.req.header(MCP_SCOPE_REQUEST_TOKEN_HEADER),
      },
      { store, gateway: deps.gateway },
    );
    c.header("Cache-Control", "no-store");
    if (!view) {
      return c.json(
        jsonError(404, MCP_SCOPE_REQUEST_NOT_FOUND, "Scope request not found"),
        404,
      );
    }
    return c.json(view);
  });

  app.post("/:id/approve", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    const id = c.req.param("id");
    let body: { grants?: McpConnectionGrant[] } = {};
    try {
      body = (await c.req.json()) as { grants?: McpConnectionGrant[] };
    } catch {
      return c.json(jsonError(400, "INVALID_BODY", "Body must be JSON"), 400);
    }
    if (!Array.isArray(body.grants) || body.grants.length === 0) {
      return c.json(
        jsonError(
          400,
          "GRANTS_REQUIRED",
          "Approve requires at least one grant — mint grants in the consent flow first",
        ),
        400,
      );
    }
    try {
      const updated = await approveMcpConnection(
        { connectionId: id, grants: body.grants },
        { store },
      );
      return c.json(toMcpConnectionView(updated));
    } catch (caught) {
      if (caught instanceof McpConnectionNotFoundError) {
        return c.json(jsonError(404, "NOT_FOUND", caught.message), 404);
      }
      if (caught instanceof McpConnectionStateError) {
        return c.json(jsonError(409, "INVALID_STATE", caught.message), 409);
      }
      if (caught instanceof McpInvalidScopeError) {
        return c.json(jsonError(400, caught.code, caught.message), 400);
      }
      throw caught;
    }
  });

  app.put("/:id/access", async (c) => {
    if (!deps.mcpOwnerAccessEdit) return c.notFound();
    const err = await requireOwner(c);
    if (err) return err;
    let body: { scopes?: unknown };
    try {
      body = await c.req.json();
    } catch {
      return c.json(jsonError(400, "INVALID_BODY", "Body must be JSON"), 400);
    }
    try {
      const connection = await editMcpConnectionAccess(
        { connectionId: c.req.param("id"), scopes: body?.scopes },
        {
          store,
          gateway: deps.gateway,
          serverOwner: deps.serverOwner,
          serverSigner: deps.serverSigner,
          grantTtlSeconds: deps.mcpGrantTtlSeconds,
        },
      );
      return c.json({ connection: toMcpConnectionView(connection) });
    } catch (caught) {
      const response = scopeRequestErrorResponse(c, caught);
      if (response) return response;
      throw caught;
    }
  });

  // Owner answers the client's `request_scope_access` here; the server signs
  // the replacement grant itself, so no Desktop/web signer is needed.
  app.post("/:id/scope-request/approve", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    const id = c.req.param("id");
    let body: { scopes?: unknown } = {};
    try {
      body = (await c.req.json()) as { scopes?: unknown };
    } catch {
      return c.json(jsonError(400, "INVALID_BODY", "Body must be JSON"), 400);
    }
    if (!deps.gatewayConfig?.url) {
      return c.json(
        jsonError(
          500,
          "SERVER_NOT_CONFIGURED",
          "Gateway config is not configured",
        ),
        500,
      );
    }
    const activityId = deps.activityRecorder?.start({
      tool: SCOPE_REQUEST_APPROVE_ACTIVITY,
      scopes: Array.isArray(body.scopes)
        ? body.scopes.filter((s): s is string => typeof s === "string")
        : undefined,
    });
    try {
      const approved = await approveMcpScopeAccessRequest(
        { connectionId: id, scopes: body.scopes },
        {
          store,
          gateway: deps.gateway,
          serverOwner: deps.serverOwner,
          serverSigner: deps.serverSigner,
          grantTtlSeconds: deps.mcpGrantTtlSeconds,
        },
      );
      if (activityId) {
        deps.activityRecorder?.finish(activityId, { status: "succeeded" });
      }
      return c.json({
        connection: toMcpConnectionView(approved.connection),
        grantId: approved.grantId,
        grantedScopes: approved.grantedScopes,
        approvedScopes: approved.approvedScopes,
        deniedScopes: approved.deniedScopes,
      });
    } catch (caught) {
      const response = scopeRequestErrorResponse(c, caught);
      if (activityId) {
        deps.activityRecorder?.finish(activityId, {
          status: "failed",
          errorCode: response ? scopeRequestErrorCode(caught) : "INTERNAL",
        });
      }
      if (response) return response;
      throw caught;
    }
  });

  app.post("/:id/scope-request/deny", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    const id = c.req.param("id");
    const activityId = deps.activityRecorder?.start({
      tool: SCOPE_REQUEST_DENY_ACTIVITY,
    });
    try {
      const denied = await denyMcpScopeAccessRequest(
        { connectionId: id },
        { store },
      );
      if (activityId) {
        deps.activityRecorder?.finish(activityId, { status: "succeeded" });
      }
      return c.json({ connection: toMcpConnectionView(denied) });
    } catch (caught) {
      const response = scopeRequestErrorResponse(c, caught);
      if (activityId) {
        deps.activityRecorder?.finish(activityId, {
          status: "failed",
          errorCode: response ? scopeRequestErrorCode(caught) : "INTERNAL",
        });
      }
      if (response) return response;
      throw caught;
    }
  });

  app.delete("/:id", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    const id = c.req.param("id");
    try {
      const updated = await revokeMcpConnection(id, { store });
      return c.json(toMcpConnectionView(updated));
    } catch (caught) {
      if (caught instanceof McpConnectionNotFoundError) {
        return c.json(jsonError(404, "NOT_FOUND", caught.message), 404);
      }
      throw caught;
    }
  });

  return app;
}

/**
 * Top-level MCP OAuth/discovery routes.
 *
 * Mount at `/` so the well-known documents are served from the PS origin and
 * Claude can discover auth for the stable `/mcp` resource.
 */
export type McpOAuthRouteDeps = Pick<
  McpRouteDeps,
  | "connectionStore"
  | "oauthAuthorizationStore"
  | "oauthClientStore"
  | "oauthTransactions"
  | "oauthApprovalUrl"
  | "serverOrigin"
  | "serverOwner"
  | "gateway"
  | "devToken"
  | "accessToken"
  | "tokenStore"
  | "gatewayConfig"
  | "serverSigner"
  | "mcpGrantTtlSeconds"
  | "localApprovalPort"
  | "serverPort"
>;

export function mcpOAuthRoutes(deps: McpOAuthRouteDeps): Hono {
  const app = new Hono();
  app.use("*", createBodyLimit(DEFAULT_MAX_SIZE));
  const connectionStore =
    deps.connectionStore ?? createInMemoryMcpConnectionStore();
  const authorizationStore =
    deps.oauthAuthorizationStore ?? createInMemoryMcpOAuthAuthorizationStore();
  const transactions = deps.oauthTransactions;
  const clientStore =
    deps.oauthClientStore ??
    transactions?.clients ??
    createInMemoryMcpOAuthClientStore();
  const createPending = (
    input: CreateMcpOAuthAuthorizationInput,
    publicOrigin: string,
  ) =>
    transactions
      ? transactions.createPending(input)
      : createMcpOAuthAuthorization(input, {
          connectionStore,
          authorizationStore,
          publicOrigin,
        });
  const refresh = (input: RefreshMcpOAuthTokenInput) =>
    transactions
      ? transactions.refresh(input)
      : refreshMcpOAuthToken(input, { connectionStore });
  const redeem = (input: RedeemMcpOAuthAuthorizationCodeInput) =>
    transactions
      ? transactions.redeem(input)
      : redeemMcpOAuthAuthorizationCode(input, {
          authorizationStore,
          connectionStore,
        });
  // With shared state an outage is not a bad request or a bad token. Telling
  // the client `invalid_grant` would sign it out, so the caller answers 503.
  const isOutage = (err: unknown) =>
    transactions !== undefined && !(err instanceof McpOAuthAuthorizationError);

  const ownerAuth: PersonalServerApiAuthPort = createServerApiAuth({
    serverOrigin: deps.serverOrigin,
    serverOwner: deps.serverOwner,
    gateway: deps.gateway,
    devToken: deps.devToken,
    accessToken: deps.accessToken,
    tokenStore: deps.tokenStore,
  });

  async function requireOwner(c: Context): Promise<Response | null> {
    try {
      await ownerAuth.authorizeOwner(c.req.raw);
      return null;
    } catch (err) {
      if (err instanceof ProtocolError) {
        return c.json(err.toJSON(), err.code as 401 | 403);
      }
      throw err;
    }
  }

  app.get("/.well-known/oauth-protected-resource/mcp", (c) =>
    resolveApprovalUrl(deps)
      ? c.json(protectedResourceMetadata(requestOrigin(c, deps)))
      : c.json(
          jsonError(
            404,
            "MCP_OAUTH_NOT_CONFIGURED",
            "MCP OAuth is not configured",
          ),
          404,
        ),
  );

  app.get("/.well-known/oauth-authorization-server", (c) =>
    resolveApprovalUrl(deps)
      ? c.json(authorizationServerMetadata(requestOrigin(c, deps)))
      : c.json(
          jsonError(
            404,
            "MCP_OAUTH_NOT_CONFIGURED",
            "MCP OAuth is not configured",
          ),
          404,
        ),
  );

  app.post("/mcp/oauth/register", async (c) => {
    if (!resolveApprovalUrl(deps)) {
      return c.json(
        jsonError(
          404,
          "MCP_OAUTH_NOT_CONFIGURED",
          "MCP OAuth is not configured",
        ),
        404,
      );
    }
    let body: {
      client_name?: unknown;
      client_uri?: unknown;
      redirect_uris?: string[];
    } = {};
    try {
      body = (await c.req.json()) as typeof body;
    } catch {
      body = {};
    }
    if (
      Array.isArray(body.redirect_uris) &&
      !body.redirect_uris.every(isAllowedOAuthRedirectUri)
    ) {
      return c.json(
        {
          error: "invalid_redirect_uri",
          error_description: "One or more redirect_uris are not allowed",
        },
        400,
      );
    }
    // Kept so /authorize can name the connection after the client.
    const clientName = cleanClientName(body.client_name);
    const clientUri = cleanClientUri(body.client_uri);
    const client: McpOAuthClientRecord = {
      clientId: `mcp-client-${crypto.randomUUID()}`,
      ...(clientName ? { clientName } : {}),
      ...(clientUri ? { clientUri } : {}),
      createdAt: new Date().toISOString(),
    };
    await clientStore.create(client);
    return c.json(
      {
        client_id: client.clientId,
        ...(clientName ? { client_name: clientName } : {}),
        ...(clientUri ? { client_uri: clientUri } : {}),
        redirect_uris: Array.isArray(body.redirect_uris)
          ? body.redirect_uris
          : [],
        token_endpoint_auth_method: "none",
        grant_types: [...SUPPORTED_GRANT_TYPES],
        response_types: ["code"],
      },
      201,
    );
  });

  app.get("/mcp/oauth/authorize", async (c) => {
    if (!resolveApprovalUrl(deps)) {
      return c.json(
        jsonError(
          404,
          "MCP_OAUTH_NOT_CONFIGURED",
          "MCP OAuth is not configured",
        ),
        404,
      );
    }
    const origin = requestOrigin(c, deps);
    const url = new URL(c.req.url);
    const responseType = url.searchParams.get("response_type");
    const clientId = url.searchParams.get("client_id") ?? "";
    const redirectUri = url.searchParams.get("redirect_uri") ?? "";
    const codeChallenge = url.searchParams.get("code_challenge") ?? "";
    const codeChallengeMethod =
      url.searchParams.get("code_challenge_method") ?? "";
    const state = url.searchParams.get("state");
    const scope = url.searchParams.get("scope") ?? "vana:read";

    if (responseType !== "code") {
      return redirectWithOAuthError(
        redirectUri,
        "unsupported_response_type",
        "Only response_type=code is supported",
        state,
      );
    }

    try {
      // Unknown ids (registered elsewhere or before) get the default name.
      const client = clientId ? await clientStore.getById(clientId) : null;
      const created = await createPending(
        {
          clientId,
          clientName: client?.clientName,
          clientUri: client?.clientUri,
          redirectUri,
          codeChallenge,
          codeChallengeMethod,
          scope,
          ...(state ? { state } : {}),
          ingress: requestIngress(c, deps),
        },
        origin,
      );
      const approvalUrl = resolveApprovalUrl(deps);
      if (!approvalUrl) {
        return c.json(
          jsonError(
            500,
            "MCP_APPROVAL_URL_MISSING",
            "MCP OAuth approval URL is not configured",
          ),
          500,
        );
      }
      const approve = new URL(approvalUrl);
      approve.searchParams.set("mcp_authorization", created.authorizationId);
      // The approver signs for the registered public origin, never loopback.
      approve.searchParams.set("ps_origin", resolveOrigin(deps.serverOrigin));
      return c.redirect(approve.toString(), 302);
    } catch (err) {
      if (isOutage(err)) throw err;
      const message = err instanceof Error ? err.message : String(err);
      return redirectWithOAuthError(
        redirectUri,
        err instanceof McpOAuthAuthorizationError
          ? err.code
          : "invalid_request",
        message,
        state,
      );
    }
  });

  app.post("/mcp/oauth/token", async (c) => {
    if (!resolveApprovalUrl(deps)) {
      return c.json(
        jsonError(
          404,
          "MCP_OAUTH_NOT_CONFIGURED",
          "MCP OAuth is not configured",
        ),
        404,
      );
    }
    const body = await parseFormBody(c.req.raw);
    const grantType = body.get("grant_type") ?? "";
    if (!isSupportedGrantType(grantType)) {
      return c.json(
        {
          error: "unsupported_grant_type",
          error_description: `Supported grant types: ${SUPPORTED_GRANT_TYPES.join(", ")}`,
        },
        400,
      );
    }
    const clientId = body.get("client_id") ?? "";
    try {
      const token =
        grantType === REFRESH_TOKEN_GRANT
          ? await refresh({
              refreshToken: body.get("refresh_token") ?? "",
              clientId,
            })
          : await redeem({
              authorizationCode: body.get("code") ?? "",
              codeVerifier: body.get("code_verifier") ?? "",
              clientId,
              redirectUri: body.get("redirect_uri") ?? "",
            });
      return c.json({
        access_token: token.accessToken,
        token_type: "Bearer",
        expires_in: token.expiresIn,
        refresh_token: token.refreshToken,
        ...(token.scope ? { scope: token.scope } : {}),
      });
    } catch (err) {
      if (isOutage(err)) throw err;
      return c.json(
        {
          error:
            err instanceof McpOAuthAuthorizationError
              ? err.code
              : "invalid_grant",
          error_description: err instanceof Error ? err.message : String(err),
        },
        400,
      );
    }
  });

  // The owner routes below are for a server with one owner and its own stores.
  if (transactions) return app;

  app.get("/v1/mcp/oauth/authorizations/:id", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    const record = await authorizationStore.getById(c.req.param("id"));
    if (!record) {
      return c.json(
        jsonError(404, "NOT_FOUND", "Authorization not found"),
        404,
      );
    }
    return c.json(toMcpOAuthAuthorizationView(record));
  });

  app.post("/v1/mcp/oauth/authorizations/:id/approve", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    let body: {
      expiresAt?: number;
      grants?: McpConnectionGrant[];
      nonce?: number;
      scopes?: string[];
    } = {};
    try {
      body = (await c.req.json()) as typeof body;
    } catch {
      return c.json(jsonError(400, "INVALID_BODY", "Body must be JSON"), 400);
    }
    if (Array.isArray(body.scopes) && body.scopes.length > 0) {
      if (!deps.gatewayConfig?.url) {
        return c.json(
          jsonError(
            500,
            "SERVER_NOT_CONFIGURED",
            "Gateway config is not configured",
          ),
          500,
        );
      }
      try {
        const approved = await approveMcpOAuthAuthorizationWithScopes(
          {
            authorizationId: c.req.param("id"),
            scopes: body.scopes,
            ...(body.expiresAt !== undefined
              ? { expiresAt: body.expiresAt }
              : {}),
            ...(body.nonce !== undefined ? { nonce: body.nonce } : {}),
          },
          {
            connectionStore,
            authorizationStore,
            gateway: deps.gateway,
            gatewayConfig: deps.gatewayConfig,
            gatewayUrl: deps.gatewayConfig.url,
            serverOwner: deps.serverOwner,
            serverSigner: deps.serverSigner,
            grantTtlSeconds: deps.mcpGrantTtlSeconds,
          },
        );
        return c.json({ redirectTo: approved.redirectTo });
      } catch (err) {
        if (err instanceof McpOAuthAuthorizationError) {
          return c.json(
            jsonError(err.status, err.code, err.message),
            err.status as 400 | 404 | 500,
          );
        }
        throw err;
      }
    }
    if (!Array.isArray(body.grants) || body.grants.length === 0) {
      return c.json(
        jsonError(400, "GRANTS_REQUIRED", "Approve requires grants or scopes"),
        400,
      );
    }
    try {
      const approved = await approveMcpOAuthAuthorization(
        { authorizationId: c.req.param("id"), grants: body.grants },
        { connectionStore, authorizationStore },
      );
      return c.json({ redirectTo: approved.redirectTo });
    } catch (err) {
      if (err instanceof McpOAuthAuthorizationError) {
        return c.json(
          jsonError(err.status, err.code, err.message),
          err.status as 400 | 404 | 500,
        );
      }
      throw err;
    }
  });

  return app;
}

/**
 * Hono sub-app for the Claude-facing Streamable HTTP endpoint.
 * Mount under `/mcp` in `app.ts`; stable `/mcp` accepts OAuth bearer tokens
 * and legacy `/mcp/:connectionToken` still accepts token-in-path calls.
 *
 * NOTE: this MUST receive the SAME `connectionStore` instance you pass to
 * `mcpConnectionsRoutes` — otherwise the management API creates connections
 * that the Claude endpoint can never see.
 */
export function mcpStreamableHttpRoutes(deps: McpRouteDeps): Hono {
  const app = new Hono();
  const store = deps.connectionStore ?? createInMemoryMcpConnectionStore();
  const sessionStore = deps.sessionStore ?? createInMemoryMcpSessionStore();
  const proofReplayStore =
    deps.proofReplayStore ?? createInMemoryMcpProofReplayStore();
  if (!deps.connectionStore) {
    deps.logger.warn(
      "mcpStreamableHttpRoutes: no connectionStore passed; using a fresh in-memory store. The management routes will not see these connections unless they share the same store.",
    );
  }

  function dataApiDepsOrError(
    c: Context,
  ): PersonalServerDataApiDeps | Response {
    try {
      return buildDataApiDeps(deps);
    } catch (caught) {
      deps.logger.error({ err: caught }, "mcp route data deps failed");
      return c.json(
        jsonError(500, "SERVER_NOT_CONFIGURED", String(caught)),
        500,
      );
    }
  }

  // Owner's-Claude path: PS holds the per-connection grantee key and signs.
  async function handleConnectionRead(
    c: Context,
    record: Awaited<ReturnType<McpConnectionStore["getByTokenHash"]>> & object,
  ) {
    const dataApiDeps = dataApiDepsOrError(c);
    if (dataApiDeps instanceof Response) return dataApiDeps;
    const granteeAccount = loadMcpGranteeAccount({
      address: record.granteeAddress,
      publicKey: record.granteePublicKey,
      encryptedPrivateKey: record.encryptedGranteePrivateKey,
    });
    const readClient = createMcpDataReadClient({
      serverOrigin: resolveOrigin(deps.serverOrigin),
      granteeAccount,
      dataApiDeps,
      ownerListingDeps: deps.mcpOwnerListingDeps,
    });
    const response = await handleMcpStreamableHttpRequest(c.req.raw, {
      connection: record,
      readClient,
      writeClient: buildWriteClient(deps, granteeAccount, dataApiDeps),
      activityRecorder: deps.activityRecorder,
      requestScopeAccess: async (input) => {
        return requestMcpScopeAccess(
          { connectionId: record.id, ...input },
          { store },
        );
      },
      scopeRequestApprovalUrl: deps.scopeRequestApprovalUrl,
      scopeRequestReviewHint: deps.scopeRequestReviewHint,
      serverOrigin: resolveOrigin(deps.serverOrigin),
      ...loopbackOriginOption(c, deps),
      exposeUnsharedScopes: deps.mcpExposeUnsharedScopes,
      verifyGrantsLive: () => liveMcpGrants(record, deps.gateway),
      scopeRequestGuidance: deps.mcpScopeRequestGuidance,
      requestableScopes: deps.mcpRequestableScopes,
    });
    void store
      .update(record.id, { lastUsedAt: new Date().toISOString() })
      .catch((err) => {
        console.warn("[mcp] failed to update lastUsedAt", err);
      });
    return response;
  }

  // Chatbot-first path (Option A): the app self-signed the handshake, so the PS
  // holds NO key. We authorize reads as the app via a session auth port; the
  // read client's own signature (with a throwaway key) is ignored.
  async function handleSessionRead(
    c: Context,
    session: Awaited<ReturnType<McpSessionStore["getByTokenHash"]>> & object,
  ) {
    // Fail closed: session reads can't be authorized without this server's
    // owner to bind the grant to (verifyDataReadPolicy requires it).
    if (!deps.serverOwner) {
      return c.json(
        jsonError(
          500,
          "SERVER_NOT_CONFIGURED",
          "Server owner is not configured",
        ),
        500,
      );
    }

    // Fail closed: if x402 is enabled but the gateway isn't fully configured,
    // refuse the read rather than silently serving it for free.
    if (deps.paymentEnabled && !deps.gatewayConfig?.url) {
      return c.json(
        jsonError(
          500,
          "SERVER_NOT_CONFIGURED",
          "x402 payment is enabled but the gateway URL is not configured",
        ),
        500,
      );
    }

    const baseDeps = dataApiDepsOrError(c);
    if (baseDeps instanceof Response) return baseDeps;

    // Paid session: wire x402 for this self-signing session only. Owner/OAuth
    // reads never build this, so they stay free.
    let payment: McpSessionPaymentConfig | undefined;
    const gatewayUrl = deps.gatewayConfig?.url;
    if (deps.paymentEnabled && deps.gatewayConfig && gatewayUrl) {
      payment = {
        dataApiDeps: {
          ...baseDeps,
          gateway: deps.gateway,
          gatewayConfig: deps.gatewayConfig,
          gatewayUrl,
          serverOwner: deps.serverOwner,
          serverSigner: deps.serverSigner,
          serverAddress: deps.serverAddress,
          paymentEnabled: true,
          ownAppAccountUrl: deps.ownAppAccountUrl,
        },
        gateway: deps.gateway,
        gatewayConfig: deps.gatewayConfig,
        gatewayUrl,
      };
    }

    const auth = createMcpSessionAuthPort({
      builderAddress: session.builderAddress,
      grantId: session.grantId,
      authSessionVerifier: deps.gateway,
      grantVerifier: deps.gateway,
      serverOwner: deps.serverOwner,
      runtimeAvailability: deps.runtimeAvailability,
      payment,
    });
    const { connection, account } = buildMcpSessionConnection(session);
    // Revocation is checked on every session request, not only on data reads:
    // the listing tools answer from the session record and would keep
    // describing a revoked grant's scopes until the token expired. A failed
    // lookup counts as not live, never as "continue".
    const live = await liveGrants(() =>
      liveMcpGrants(connection, deps.gateway),
    );
    if (narrowGrants(connection.grants, live).length === 0) {
      return c.json(
        jsonError(403, "GRANT_REVOKED", "Grant has been revoked or expired"),
        403,
      );
    }
    const readClient = createMcpDataReadClient({
      serverOrigin: resolveOrigin(deps.serverOrigin),
      granteeAccount: account,
      dataApiDeps: { ...baseDeps, auth },
      // Paid session: mark reads as x402-enforced so tools skip any
      // payment-bypassing shortcut (e.g. the searchScopeIndex preview path).
      enforcesPayment: Boolean(payment),
    });
    return handleMcpStreamableHttpRequest(c.req.raw, {
      connection,
      readClient,
      writeClient:
        baseDeps.accountStorageMode?.read() === "switched"
          ? streamSyncMemoryWriteRefusal()
          : undefined,
      activityRecorder: deps.activityRecorder,
      verifyGrantsLive: () => liveMcpGrants(connection, deps.gateway),
    });
  }

  async function handleToken(
    c: Context,
    rawToken: string | null,
    options: { oauthChallenge: boolean },
  ) {
    if (!rawToken) {
      if (!options.oauthChallenge) {
        return c.json(
          jsonError(401, "INVALID_TOKEN", "Missing MCP connection token"),
          401,
        );
      }
      return mcpUnauthorized(requestOrigin(c, deps));
    }
    const tokenHash = await hashConnectionToken(rawToken);
    const record = await store.getByTokenHash(tokenHash);
    // A token presented on the other listener reads as unknown.
    const ingress = record?.ingress ?? McpIngress.Public;
    if (record && ingress === requestIngress(c, deps)) {
      return handleConnectionRead(c, record);
    }
    const session = await sessionStore.getByTokenHash(tokenHash);
    if (session) return handleSessionRead(c, session);
    if (!options.oauthChallenge) {
      return c.json(
        jsonError(401, "INVALID_TOKEN", "Unknown or revoked MCP connection"),
        401,
      );
    }
    return mcpUnauthorized(
      requestOrigin(c, deps),
      "Unknown or revoked MCP connection",
    );
  }

  // Self-signing handshake (Option A): the app proves control of its key + DCR
  // grant with a Web3Signed proof, and gets a short-lived bearer session token.
  // Registered BEFORE `/:connectionToken` so it isn't captured as a token.
  app.post("/session", async (c) => {
    // Fail closed: minting a session requires this server's owner to bind the
    // grant to (createMcpSession rejects grants issued by a different owner).
    if (!deps.serverOwner) {
      return c.json(
        jsonError(
          500,
          "SERVER_NOT_CONFIGURED",
          "Server owner is not configured",
        ),
        500,
      );
    }
    let authResult;
    try {
      authResult = await authenticateRequest({
        request: c.req.raw,
        serverOrigin: deps.serverOrigin,
        devToken: deps.devToken,
        accessToken: deps.accessToken,
        sessionTokenVerifier: deps.tokenStore,
        serverOwner: deps.serverOwner,
      });
    } catch (err) {
      // The request-auth lifetime cap fires before boundedProofExpiry below;
      // keep the handshake's own error code for an over-long proof.
      const errorCode = isWeb3SignedLifetimeError(err)
        ? "MCP_SESSION_PROOF_LIFETIME"
        : "MCP_SESSION_AUTH_FAILED";
      return c.json(
        jsonError(
          401,
          errorCode,
          err instanceof Error ? err.message : String(err),
        ),
        401,
      );
    }
    if (authResult.mechanism !== "web3-signed") {
      return c.json(
        jsonError(
          401,
          "MCP_SESSION_PROOF_REQUIRED",
          "POST /mcp/session requires a Web3Signed proof signed by the app key",
        ),
        401,
      );
    }
    const grantId = authResult.auth.payload.grantId;
    if (!grantId) {
      return c.json(
        jsonError(
          400,
          "GRANT_ID_REQUIRED",
          "The Web3Signed proof must carry a grantId (the DCR grant issued to the app)",
        ),
        400,
      );
    }
    try {
      const expiresAtMs = boundedProofExpiry(
        authResult.auth.payload,
        "MCP_SESSION_PROOF_LIFETIME",
      );
      const proofId = await web3SignedProofId(
        c.req.raw.headers.get("authorization") ?? "",
        authResult.auth.signer,
      );
      const session = await createMcpSession(
        {
          builderAddress: authResult.auth.signer,
          grantId,
          proof: { id: proofId, expiresAtMs },
        },
        {
          store: sessionStore,
          authSessionVerifier: deps.gateway,
          grantVerifier: deps.gateway,
          serverOwner: deps.serverOwner,
          randomToken: () => `vana_mcp_${randomBytes(32).toString("hex")}`,
          replayStore: proofReplayStore,
        },
      );
      return c.json({
        access_token: session.accessToken,
        token_type: "Bearer",
        expires_in: session.expiresInSeconds,
        scope: session.scopes.join(" "),
      });
    } catch (err) {
      if (err instanceof ProtocolError) {
        return c.json(err.toJSON(), err.code as 400 | 401 | 403 | 404);
      }
      return c.json(
        jsonError(
          400,
          "MCP_SESSION_FAILED",
          err instanceof Error ? err.message : String(err),
        ),
        400,
      );
    }
  });

  // Chat clients open links in a browser, which ignores a bare `vana://` URL.
  // This http link on the loopback listener redirects to the host's approval
  // URL for one connection id, so the browser hands it to the OS. Only what the
  // host hook returns is ever a redirect target. Same answer whether or not
  // the connection exists. Not served through the tunnel.
  app.get("/scope-request/open", (c) => {
    if (requestIngress(c, deps) !== McpIngress.Loopback) return c.notFound();
    c.header("Cache-Control", "no-store");
    c.header("Referrer-Policy", "no-referrer");
    const id = c.req.query(MCP_SCOPE_REQUEST_OPEN_CONNECTION_PARAM) ?? "";
    if (!isMcpConnectionId(id)) return c.text("Invalid connection", 400);
    const target = resolveMcpScopeRequestApprovalUrl(
      deps.scopeRequestApprovalUrl,
      id,
      { serverOrigin: resolveOrigin(deps.serverOrigin) },
    );
    if (!target) return c.notFound();
    return c.redirect(target, 302);
  });

  app.all("/", async (c) =>
    handleToken(c, bearerToken(c.req.raw), {
      oauthChallenge: Boolean(resolveApprovalUrl(deps)),
    }),
  );

  app.all("/:connectionToken", async (c) => {
    const rawToken = c.req.param("connectionToken");
    return handleToken(c, rawToken, { oauthChallenge: false });
  });

  return app;
}

/**
 * Owner-only activity feed route. Mount at `/v1/mcp/activity` in `app.ts`.
 * Returns the current snapshot from the shared `McpActivityRecorder`.
 */
export function mcpActivityRoutes(deps: McpRouteDeps): Hono {
  const app = new Hono();

  const ownerAuth: PersonalServerApiAuthPort = createServerApiAuth({
    serverOrigin: deps.serverOrigin,
    serverOwner: deps.serverOwner,
    gateway: deps.gateway,
    devToken: deps.devToken,
    accessToken: deps.accessToken,
    tokenStore: deps.tokenStore,
  });

  async function requireOwner(c: Context): Promise<Response | null> {
    try {
      await ownerAuth.authorizeOwner(c.req.raw);
      return null;
    } catch (err) {
      if (err instanceof ProtocolError) {
        return c.json(err.toJSON(), err.code as 401 | 403);
      }
      throw err;
    }
  }

  app.get("/", async (c) => {
    const err = await requireOwner(c);
    if (err) return err;
    const snapshot = deps.activityRecorder
      ? deps.activityRecorder.snapshot()
      : { events: [], running: 0, total: 0 };
    return c.json(snapshot);
  });

  return app;
}

export { buildMcpUrl, buildStableMcpUrl };
