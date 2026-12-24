import {
  createLitePdpp,
  isLitePdppPath,
  type LitePdppHandle,
  type LitePdppOptions,
} from "./pdpp.js";
import type { LiteLegacyImportReport } from "./legacy-runner.js";
import type { SeedIntake } from "@opendatalabs/personal-server-ts-core/localdb";
import type {
  LocalSync,
  LocalHistory,
} from "@opendatalabs/personal-server-ts-core/localdb";
import { liveStreamCounts } from "@opendatalabs/personal-server-ts-core/stream-sync-read";
import { RunIntakeError } from "@opendatalabs/personal-server-ts-core/stream-sync";
import { importOuraBrowserRecords } from "./oura-import.js";
import type { DurableAdditionsService } from "@opendatalabs/personal-server-ts-core/additions";
import {
  withLegacyProjection,
  type LegacyProjectionIssue,
} from "@opendatalabs/personal-server-ts-core/storage/legacy-projection";
import {
  ContentTooLargeError,
  GrantRequiredError,
  InvalidSignatureError,
  MissingAuthError,
  NotOwnerError,
  ProtocolError,
  PsUnavailableError,
} from "@opendatalabs/personal-server-ts-core/errors";
import {
  authenticateRequest,
  cacheRequestBodyBytes,
  type AuthenticatedRequest,
  type SessionTokenVerifierPort,
} from "@opendatalabs/personal-server-ts-core/auth";
import {
  approveDeviceSessionContract,
  createMemoryDeviceSessionStore,
  initiateDeviceSessionContract,
  pollDeviceSessionContract,
  provisionDeviceTokenContract,
  revokeDeviceTokenContract,
  type DeviceSessionStore,
} from "@opendatalabs/personal-server-ts-core/contracts";
import {
  signStreamCutoverChallenge,
  accountStorageModeOf,
  decisionBody,
  normalizeOwner,
  type ModeDecision,
  parseEvidenceBody,
  type ModeAuthority,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import {
  handleOwnerConnectorDelete,
  handleOwnerConnectorLifetime,
  handleOwnerLegacyRetire,
  handleOwnerLegacyRetireStatus,
  type ConnectionDeletePort,
  handlePersonalServerAccessLogsRequest,
  handlePersonalServerConfigRequest,
  handlePersonalServerDataRequest,
  handlePersonalServerScopeUploadAppend,
  refuseLegacyWrite,
  LegacyWriteRefusedError,
  type OwnedAccountStorageMode,
  accountStorageModeFor,
  createScopeUploadRegistry,
  handleOuraCollectionRequirementsRequest,
  handlePersonalServerGrantsRequest,
  handlePersonalServerOauthTokenRequest,
  handlePersonalServerSyncRequest,
  type PersonalServerApiAuthPort,
  type PersonalServerApiLogger,
  type PersonalServerReadAuthInput,
  type PersonalServerReadAuthResult,
  type PersonalServerReadFulfillmentReporter,
  type PreparedScopeUploadBatch,
  type StreamSyncReadPort,
} from "@opendatalabs/personal-server-ts-core/api";
import {
  handlePersonalServerDerivativesRequest,
  type QuestionStore,
  type RecomputeScheduler,
} from "@opendatalabs/personal-server-ts-core/derivatives";
import type { LineageGatewayPort } from "@opendatalabs/personal-server-ts-core/lineage";
import {
  resolveDataListGrantScopes,
  verifyDataReadPolicy,
  dataReadGrantRevision,
  type DataListPolicyPorts,
  type DataWritePolicyPorts,
} from "@opendatalabs/personal-server-ts-core/policy";
import {
  createInMemoryWriteProofReplayStore,
  createWriteSessionAuthorization,
  handleWriteSessionRequest,
  type WriteProofReplayStore,
  type WriteSessionAuthorization,
  type WriteSessionStore,
} from "@opendatalabs/personal-server-ts-core/write";
import type {
  DataStoragePort,
  RuntimeAvailabilityPort,
} from "@opendatalabs/personal-server-ts-core/ports";
import type { ScopeDeletionTracker } from "@opendatalabs/personal-server-ts-core/sync";
import type {
  DataPortabilityGatewayConfig,
  GatewayClient,
} from "@opendatalabs/vana-sdk/browser";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import type { AccessLogReader } from "@opendatalabs/personal-server-ts-core/logging/access-reader";
import type { ServerSigner } from "@opendatalabs/personal-server-ts-core/signing";
import type { SyncManager } from "@opendatalabs/personal-server-ts-core/sync";
import {
  approveMcpOAuthAuthorization,
  approveMcpOAuthAuthorizationWithScopes,
  approveMcpConnection,
  approveMcpScopeAccessRequest,
  liveMcpGrants,
  buildMcpProtectedResourceMetadataUrl,
  buildStableMcpUrl,
  createInMemoryMcpOAuthAuthorizationStore,
  createMcpConnection,
  createMcpOAuthAuthorization,
  createMcpDataReadClient,
  McpDataWriteError,
  denyMcpScopeAccessRequest,
  handleMcpStreamableHttpRequest,
  hashConnectionToken,
  listMcpConnectionViews,
  loadMcpGranteeAccount,
  MCP_CONNECTION_NOT_FOUND,
  MCP_SCOPE_REQUEST_NOT_FOUND,
  MCP_SCOPE_REQUEST_TOKEN_HEADER,
  McpInvalidScopeError,
  readMcpScopeRequestWithToken,
  getMcpConnectionView,
  McpConnectionNotFoundError,
  McpConnectionStateError,
  McpOAuthAuthorizationError,
  isAllowedOAuthRedirectUri,
  McpScopeRequestError,
  redeemMcpOAuthAuthorizationCode,
  refreshMcpOAuthToken,
  requestMcpScopeAccess,
  toMcpOAuthAuthorizationView,
  revokeMcpConnection,
  toMcpConnectionView,
  McpActivityRecorder,
  type McpConnectionGrant,
  type McpConnectionStore,
  type McpOAuthAuthorizationStore,
  type McpScopeRequestApprovalUrlHook,
} from "@opendatalabs/personal-server-ts-core/mcp";
import { startPullSignals, startVisibilityPause } from "./pull-signals.js";
import type { PsLiteActivitySource } from "./pull-signals.js";
import type { PsLiteStorageCapabilities } from "./storage.js";
import type { LiteReplicationRuntime } from "./replication-runtime.js";
import {
  createDefaultPsLiteAccessLogStore,
  createDefaultPsLiteSaveConfig,
  createDefaultPsLiteTokenStore,
} from "./state.js";
import { handleLitePdppRecords } from "./pdpp-records.js";
import {
  collectDiagnosticsWithTimeout,
  DiagnosticsRecorder,
} from "./diagnostics.js";

export interface PsLiteStorageAdapter {
  kind: "indexeddb" | "opfs" | "custom";
}

export type PsLiteReadAuthInput = PersonalServerReadAuthInput;

export type PsLiteReadAuthResult = PersonalServerReadAuthResult;

export interface PsLiteAuthAdapter extends PersonalServerApiAuthPort {
  /**
   * Opt in only when owner authorization does not interpret application body
   * fields. Direct uploads authenticate a digest commitment instead of items.
   * Existing/custom adapters without this flag retain their HTTP body contract.
   */
  supportsScopeUploadCommitments?: true;
}

export type { PsLiteActivitySource } from "./pull-signals.js";

export interface PsLiteRuntimeOptions {
  /** Opt in to a co-located PDPP Core authorization and resource server. */
  pdpp?: LitePdppOptions;
  /** Aggregate host activity, independent of service availability. */
  activity?: PsLiteActivitySource;
  localSync?: () => Promise<LocalSync>;
  streamSyncSeed?: SeedIntake | null;
  /** The last legacy store import report, served at `read-status?audit=1`. */
  legacyStoreReport?: () => LiteLegacyImportReport | null;
  history?: LocalHistory;

  /**
   * The stream-sync writer's connection delete. Absent = `DELETE
   * /v1/owner/connectors/:id` answers 503, as the Node server does unwired.
   */
  streamSyncConnectionDelete?: ConnectionDeletePort | null;
  storage: PsLiteStorageAdapter | DataStoragePort;
  auth?: PsLiteAuthAdapter;
  active?: boolean;
  now?: () => Date;
  config?: {
    server?: { origin?: string };
    gateway?: Partial<DataPortabilityGatewayConfig> & { url?: string };
    /** X402 read enforcement. Off by default in the browser runtime. */
    payment?: { enabled?: boolean };
  };
  saveConfig?: (config: unknown) => Promise<void>;
  /**
   * The account-mode module: the only source of the account's storage mode.
   * The legacy write gate, the data routes and the MCP engines read the port
   * derived from it, and no option supplies a mode separately. When wired, the
   * owner-authenticated `POST /v1/account-mode/evidence`
   * route answers and the host gives the module the Account's answers
   * through it. Absent = unknown: every legacy
   * write answers a retryable 503.
   */
  accountModeAuthority?: ModeAuthority;
  identity?: { address: `0x${string}`; publicKey: `0x${string}` };
  gateway?: GatewayClient;
  serverOwner?: `0x${string}`;
  // Only signGrantRegistration is required (grants/MCP paths). signRecordDataAccess
  // is optional — it's needed solely for the x402 accessRecord on paid reads,
  // which is opt-in (payment disabled by default). Keeping it optional avoids
  // breaking non-x402 callers that supply just a grant signer.
  serverSigner?: Pick<ServerSigner, "signGrantRegistration"> &
    Partial<
      Pick<
        ServerSigner,
        | "signGrantRevocation"
        | "signRecordDataAccess"
        | "signStreamCutover"
        | "address"
      >
    >;
  syncManager?:
    | (Pick<SyncManager, "trigger" | "getStatus"> &
        Partial<
          Pick<
            SyncManager,
            | "start"
            | "stop"
            | "deleteScope"
            | "requestPull"
            | "pause"
            | "resume"
            | "subscribeStatus"
          >
        >)
    | null;
  /**
   * Read-side tombstone memory; reads of a scope the gateway reports deleted
   * answer 410 (stale local copy or not). Built by the browser runtime
   * alongside the sync manager, which keeps it current.
   */
  scopeDeletions?: ScopeDeletionTracker;
  /**
   * Stream-sync reads, from `createPsLiteSyncManager`'s `streamSyncRead`.
   * Absent = reads as before.
   */
  streamSyncRead?: StreamSyncReadPort;
  /** Receives the cause of every 500 the runtime answers. */
  logger?: PersonalServerApiLogger;
  additions?: DurableAdditionsService;
  accessLogReader?: AccessLogReader;
  accessLogWriter?: AccessLogWriter;
  readFulfillmentReporter?: PersonalServerReadFulfillmentReporter;
  /**
   * Derivative data: gateway lineage access for the data routes (source
   * lookups on write, signed lineage read, cascade delete walk).
   */
  lineageGateway?: LineageGatewayPort;
  /**
   * Derivative compute layer (store + scheduler). Omit to leave
   * /v1/derivatives answering 503; see createPsLiteDerivativeCompute.
   */
  derivatives?: { store: QuestionStore; scheduler: RecomputeScheduler } | null;
  accessToken?: string;
  /**
   * Write API sessions. When present, POST /v1/write/session is mounted and
   * mints the bearer tokens the auth adapter redeems on POST /v1/data/:scope
   * and the derivative question routes. The SAME store must be wired into the
   * adapter (`writeSessions.store`); `createIndexedDbPsLiteRuntime` does both.
   * Absent = owner-only ingest and no handshake endpoint.
   *
   * KNOWN LIMITATION, same as the Node build: sessions and the proof replay
   * guard are in-memory, so a reload drops live tokens and the builder
   * re-handshakes. Because both live in the same memory, a reload can never
   * leave a replayable proof for a session that survived it.
   */
  writeSessionStore?: WriteSessionStore;
  /**
   * Replay guard shared by the handshake proof and the per-write proofs.
   * Defaults to a fresh in-memory store.
   */
  writeProofReplayStore?: WriteProofReplayStore;
  /**
   * The audience every builder proof must name. It MUST be the origin the
   * auth adapter verifies write proofs against, or a builder would have to
   * sign the handshake for one audience and its writes for another. Defaults
   * to the request's own origin.
   */
  serverOrigin?: string | (() => string);
  tokenStore?: PsLiteTokenStore;
  stateCapabilities?: Partial<PsLiteRuntimeStateCapabilities>;
  /**
   * Per-runtime MCP connection store. Omit to disable the MCP endpoints
   * (`/mcp/:token` + `/v1/mcp/connections`). Pass `createInMemoryMcpConnectionStore()`
   * to enable with non-persistent storage, or `createIndexedDbMcpConnectionStore()`
   * for the production browser default.
   */
  mcpConnectionStore?: McpConnectionStore;
  mcpOAuthAuthorizationStore?: McpOAuthAuthorizationStore;
  mcpOAuthApprovalUrl?: string | (() => string);
  /**
   * Page where the owner answers an MCP client's `request_scope_access`.
   * Called with the connection id and this runtime's public origin; a
   * returned URL is handed to the agent to show the user. Omit to keep
   * pointing the owner at Vana.
   */
  mcpScopeRequestApprovalUrl?: McpScopeRequestApprovalUrlHook;
  /** Default off. `list_granted_scopes` adds `notShared`; see the server option. */
  mcpExposeUnsharedScopes?: boolean;
  /** Default off. Read-side `scope_not_granted` adds `nextAction`. */
  mcpScopeRequestGuidance?: boolean;
  /**
   * Lifetime in seconds of grants this runtime signs itself for MCP
   * connections (OAuth approve, scope-request approve with no live grant to
   * inherit an expiry from). Unset or 0 signs perpetual grants (the default).
   */
  mcpGrantTtlSeconds?: number;
  /**
   * Optional diagnostics recorder. When provided, GET /v1/diagnostics (owner-only)
   * returns a structured snapshot useful for debugging stuck approval pages.
   */
  diagnostics?: DiagnosticsRecorder;
  /**
   * Record replication (host contract §4.4). `activate` resumes it and
   * `deactivate` pauses it; owner-only `GET /v1/replication/status` and
   * `POST /v1/replication/sync` expose it. Absent means off.
   */
  replication?: LiteReplicationRuntime;
  /**
   * Called when a legacy scope cannot be projected from stored PDPP records
   * (the stored body is then served) or is projected with rows left out.
   * Defaults to a console warning.
   */
  onLegacyProjectionIssue?: (issue: LegacyProjectionIssue) => void;
}

export interface PsLiteRuntimeStateCapabilities {
  tokens: "indexeddb" | "memory" | "custom";
  accessLogs: "indexeddb" | "memory" | "custom";
  config: "indexeddb" | "memory" | "custom";
}

export interface PsLiteTokenStore {
  getTokens(): Promise<string[]>;
  isValid(token: string): Promise<boolean>;
  addToken(
    token: string,
    options?: { expiresAt?: string | Date | null },
  ): Promise<void>;
  removeToken(token: string): Promise<void>;
}

interface PsLiteRuntimeStoreCapabilities {
  capabilities?: Partial<PsLiteRuntimeStateCapabilities>;
}

export interface PsLiteRuntime extends RuntimeAvailabilityPort {
  readonly kind: "ps-lite";
  readonly pdpp?: LitePdppHandle;
  /** Descriptor-first streamed snapshot intake, admitted by Account mode. */
  readonly streamSyncSeed?: SeedIntake | null;
  readonly storage: PsLiteStorageAdapter | DataStoragePort;
  activate(): void;
  deactivate(): void;
  fetch(request: Request): Promise<Response>;
  /** Optional direct bulk transport; older/custom runtimes keep HTTP. */
  appendScopeUpload?(
    request: Request,
    batch: PreparedScopeUploadBatch,
  ): Promise<Response>;
}

/**
 * Delegated-write (Write API) wiring for a PS-Lite auth adapter.
 *
 * A builder holding `write:<scope>` opens a session at POST /v1/write/session
 * and then writes through the ordinary ingest endpoint. The adapter and the
 * handshake route MUST share one `store` (the route mints what the adapter
 * redeems) and one `replayStore` (the handshake proof and the per-write proofs
 * are guarded by the same memory). `createIndexedDbPsLiteRuntime` wires both
 * for you; supply them yourself only when you build the adapter by hand.
 */
export interface PsLiteWriteSessionAuthOptions {
  /** Live write sessions, shared with the handshake route. */
  store: WriteSessionStore;
  /**
   * Replay guard for the per-write `X-Vana-Write-Signature` proofs. Defaults
   * to a fresh in-memory store, so replay protection is always on; pass the
   * runtime's store to share one guard with the handshake route.
   */
  replayStore?: WriteProofReplayStore;
  /**
   * Live builder/grant verification, re-run on EVERY delegated write, so a
   * revoked or narrowed grant stops writes at the next one.
   */
  policyPorts: DataWritePolicyPorts;
}

export interface BearerTokenPsLiteAuthOptions {
  ownerToken: string;
  /**
   * Owner-equivalent for listings by design: `authorizeBuilderList` returns
   * void for it, so it sees every scope. The token names no builder, so there
   * is no grant to scope a listing by; reads still require a grantId. Hand it
   * only to a party trusted with the owner's scope inventory.
   */
  builderToken: string;
  /**
   * Optional delegated-write support. The static builder token never gains
   * write access through it: a delegated write still needs a real session
   * token plus the builder's signed payload proof, verified exactly as the
   * Node server verifies it.
   */
  writeSessions?: PsLiteWriteSessionAuthOptions & {
    serverOrigin: string | (() => string);
    serverOwner: `0x${string}`;
  };
}

export interface Web3SignedPsLiteAuthOptions {
  origin: string | (() => string);
  ownerAddress: `0x${string}`;
  /** `grantLister` lets a builder list without presenting a grantId. */
  dataReadPolicyPorts?: DataListPolicyPorts;
  accessToken?: string;
  tokenStore?: SessionTokenVerifierPort;
  now?: () => number;
  /**
   * Optional delegated-write support. Absent = owner-only ingest, exactly as
   * before write sessions existed.
   */
  writeSessions?: PsLiteWriteSessionAuthOptions;
}

type JsonStatus =
  200 | 201 | 400 | 401 | 403 | 404 | 405 | 409 | 500 | 501 | 502 | 503;
function jsonResponse(body: unknown, init?: ResponseInit): Response {
  const headers = new Headers(init?.headers);
  headers.set("Content-Type", "application/json");
  return new Response(JSON.stringify(body), { ...init, headers });
}

/**
 * A mode answer: the decision body, with a refusal's own HTTP status. A 503 is
 * retryable and says when to ask again.
 */
function decisionResponse(decision: ModeDecision): Response {
  const refused = decision.kind === "refuse";
  return jsonResponse(decisionBody(decision), {
    status: refused ? decision.status : 200,
    ...(refused && decision.status === 503
      ? { headers: { "Retry-After": MODE_RETRY_AFTER_SECONDS } }
      : {}),
  });
}

// The mode routes take small bodies, as on the Node server: at most 16 KiB
// (413 above it, sized or chunked), a flat object of at most 8 plain values,
// and an owner of at most 100 characters (400 otherwise).
const MODE_BODY_MAX_BYTES = 16 * 1024;
const MODE_BODY_MAX_KEYS = 8;
const MODE_OWNER_MAX_LENGTH = 100;
const MODE_RETRY_AFTER_SECONDS = "5";
const BODY_TOO_LARGE = Symbol("body too large");

/** The request's flat JSON object, null when it is not one, or too large. */
async function readModeBody(
  request: Request,
): Promise<Record<string, unknown> | null | typeof BODY_TOO_LARGE> {
  if (Number(request.headers.get("content-length")) > MODE_BODY_MAX_BYTES) {
    return BODY_TOO_LARGE;
  }
  let parsed: unknown;
  try {
    const bytes = await cacheRequestBodyBytes(
      request,
      MODE_BODY_MAX_BYTES,
      true,
    );
    if (bytes && bytes.byteLength > MODE_BODY_MAX_BYTES) return BODY_TOO_LARGE;
    parsed = JSON.parse(new TextDecoder().decode(bytes));
  } catch (error) {
    if (error instanceof ContentTooLargeError) return BODY_TOO_LARGE;
    if (error instanceof SyntaxError) return null;
    throw error;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  const values = Object.values(parsed);
  if (values.length > MODE_BODY_MAX_KEYS) return null;
  if (values.some((v) => v !== null && typeof v === "object")) return null;
  return parsed as Record<string, unknown>;
}

function modeBodyRefusal(
  body: Record<string, unknown> | null | typeof BODY_TOO_LARGE,
  code: string,
  shape: string,
): Response | null {
  if (body === BODY_TOO_LARGE) {
    return jsonResponse(
      {
        error: "CONTENT_TOO_LARGE",
        message: `Request body exceeds maximum size of ${MODE_BODY_MAX_BYTES} bytes`,
      },
      { status: 413 },
    );
  }
  return body ? null : errorResponse(400, code, shape);
}

function protocolErrorResponse(err: ProtocolError): Response {
  return jsonResponse(err.toJSON(), { status: err.code });
}

function errorResponse(
  status: JsonStatus,
  errorCode: string,
  message: string,
): Response {
  return jsonResponse(
    {
      error: {
        code: status,
        errorCode,
        message,
      },
    },
    { status },
  );
}

function mcpUnauthorized(
  origin: string,
  message = "MCP authorization required",
) {
  return jsonResponse(
    {
      error: {
        code: 401,
        errorCode: "MCP_AUTH_REQUIRED",
        message,
      },
    },
    {
      status: 401,
      headers: {
        "WWW-Authenticate": `Bearer resource_metadata="${buildMcpProtectedResourceMetadataUrl(origin)}", scope="vana:read"`,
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

function resolveMcpApprovalUrl(
  value: string | (() => string) | undefined,
): string | null {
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
  return jsonResponse(
    {
      error,
      error_description: description,
      ...(state ? { state } : {}),
    },
    { status: 400 },
  );
}

async function parseFormBody(request: Request): Promise<URLSearchParams> {
  return new URLSearchParams(await request.text());
}

function unavailableResponse(): Response {
  const err = new PsUnavailableError({
    runtime: "ps-lite",
    reason: "Browser runtime is inactive",
  });
  return protocolErrorResponse(err);
}

function parseBearerToken(request: Request): string | null {
  const authorization = request.headers.get("authorization");
  if (!authorization) return null;
  const match = /^Bearer\s+(.+)$/i.exec(authorization);
  return match?.[1] ?? null;
}

function assertBearerToken(
  request: Request,
  expectedToken: string,
  ownerOnly = false,
): void {
  const token = parseBearerToken(request);
  if (!token) {
    throw new MissingAuthError();
  }
  if (token !== expectedToken) {
    throw ownerOnly ? new NotOwnerError() : new InvalidSignatureError();
  }
}

function createMissingAuthAdapter(): PsLiteAuthAdapter {
  return {
    async authorizeOwner() {
      throw new MissingAuthError();
    },
    async authorizeBuilderList() {
      throw new MissingAuthError();
    },
    async authorizeBuilderRead() {
      throw new MissingAuthError();
    },
  };
}

/**
 * The two write-session methods of the auth port, built on the SHARED core
 * authorizer (`createWriteSessionAuthorization`) — the same code the Node
 * server's adapter runs. `authorizeWrite` falls back to the adapter's owner
 * gate for any request that carries no live session, so owner ingest behaves
 * exactly as it did before write sessions existed.
 */
function writeSessionAuthMethods(
  writeSessions: PsLiteWriteSessionAuthOptions & {
    serverOrigin: string | (() => string);
    serverOwner: `0x${string}`;
  },
  authorizeOwner: (request: Request) => Promise<void>,
): Pick<PsLiteAuthAdapter, "authorizeWrite" | "authorizeWriteSession"> {
  const authorization: WriteSessionAuthorization =
    createWriteSessionAuthorization({
      serverOrigin: writeSessions.serverOrigin,
      serverOwner: writeSessions.serverOwner,
      sessionStore: writeSessions.store,
      replayStore:
        writeSessions.replayStore ?? createInMemoryWriteProofReplayStore(),
      policyPorts: writeSessions.policyPorts,
    });
  return {
    async authorizeWrite(input) {
      const delegated = await authorization.authorizeSessionWrite(input);
      if (delegated) return delegated;
      await authorizeOwner(input.request);
    },
    async authorizeWriteSession(request) {
      return authorization.recognizeWriteSession(request);
    },
  };
}

export function createBearerTokenPsLiteAuth(
  options: BearerTokenPsLiteAuthOptions,
): PsLiteAuthAdapter {
  const authorizeOwner = async (request: Request) => {
    assertBearerToken(request, options.ownerToken, true);
  };
  return {
    supportsScopeUploadCommitments: true,
    authorizeOwner,
    ...(options.writeSessions
      ? writeSessionAuthMethods(options.writeSessions, authorizeOwner)
      : {}),
    async authorizeBuilderList(request) {
      if (parseBearerToken(request) === options.ownerToken) return;
      // Owner-equivalent listing by design; see `builderToken`.
      assertBearerToken(request, options.builderToken);
    },
    async authorizeBuilderRead(input) {
      if (parseBearerToken(input.request) === options.ownerToken) {
        return { builder: "owner", grantId: "owner" };
      }
      assertBearerToken(input.request, options.builderToken);
      if (!input.grantId) {
        throw new GrantRequiredError({
          reason: "No grantId in request",
        });
      }
      // This adapter echoes the caller-supplied grantId into the auth
      // result, so it must never mint the server-internal sentinels that
      // confer the unredacted owner view and the x402 payment exemption.
      if (input.grantId === "owner" || input.grantId === "policy-bypass") {
        throw new GrantRequiredError({
          reason: "Reserved grantId",
          grantId: input.grantId,
        });
      }
      return { grantId: input.grantId };
    },
  };
}

async function authenticatePsLiteRequest(
  request: Request,
  options: Web3SignedPsLiteAuthOptions,
): Promise<AuthenticatedRequest> {
  return authenticateRequest({
    request,
    serverOrigin: options.origin,
    serverOwner: options.ownerAddress,
    accessToken: options.accessToken,
    sessionTokenVerifier: options.tokenStore,
    now: options.now,
  });
}

function isOwnerSigner(
  auth: AuthenticatedRequest,
  ownerAddress: string,
): boolean {
  return auth.auth.signer.toLowerCase() === ownerAddress.toLowerCase();
}

function dataReadPolicyPortsRequired(): ProtocolError {
  return new ProtocolError(
    500,
    "SERVER_NOT_CONFIGURED",
    "Server is not configured",
    {
      reason: "PS Lite read policy ports are not configured",
    },
  );
}

export function createWeb3SignedPsLiteAuth(
  options: Web3SignedPsLiteAuthOptions,
): PsLiteAuthAdapter {
  const authorizeOwner = async (request: Request) => {
    const auth = await authenticatePsLiteRequest(request, options);
    if (!isOwnerSigner(auth, options.ownerAddress)) {
      throw new NotOwnerError({
        expected: options.ownerAddress,
        actual: auth.auth.signer,
      });
    }
  };
  return {
    supportsScopeUploadCommitments: true,
    authorizeOwner,
    ...(options.writeSessions
      ? writeSessionAuthMethods(
          {
            ...options.writeSessions,
            serverOrigin: options.origin,
            serverOwner: options.ownerAddress,
          },
          authorizeOwner,
        )
      : {}),
    async authorizeBuilderList(request, listOptions) {
      const auth = await authenticatePsLiteRequest(request, options);
      if (auth.isPolicyBypass || isOwnerSigner(auth, options.ownerAddress)) {
        return;
      }
      if (!options.dataReadPolicyPorts) {
        throw dataReadPolicyPortsRequired();
      }
      // A builder lists only what its grants from this PS's owner cover.
      const grantedScopes = await resolveDataListGrantScopes(
        {
          signer: auth.auth.signer,
          grantId: auth.auth.payload.grantId ?? listOptions?.grantId,
          serverOwner: options.ownerAddress,
        },
        options.dataReadPolicyPorts,
      );
      return { grantedScopes };
    },
    async authorizeBuilderRead(input) {
      const auth = await authenticatePsLiteRequest(input.request, options);
      if (auth.isPolicyBypass) {
        return { builder: auth.auth.signer, grantId: "policy-bypass" };
      }
      if (isOwnerSigner(auth, options.ownerAddress)) {
        return { builder: auth.auth.signer, grantId: "owner" };
      }
      if (!options.dataReadPolicyPorts) {
        throw dataReadPolicyPortsRequired();
      }
      const grant = await verifyDataReadPolicy(
        {
          signer: auth.auth.signer,
          grantId: auth.auth.payload.grantId ?? input.grantId,
          requestedScope: input.scope,
          fileId: input.fileId,
          // Bind the read to this PS's owner — the grant must have been issued
          // by us. Required now that the policy fails closed on a missing owner.
          serverOwner: options.ownerAddress,
        },
        options.dataReadPolicyPorts,
      );
      return {
        builder: auth.auth.signer,
        grantId: grant.id,
        grantRevision: dataReadGrantRevision(grant),
      };
    },
  };
}

function toDataStoragePort(
  storage: PsLiteStorageAdapter | DataStoragePort,
): DataStoragePort {
  if ("listScopes" in storage) {
    return storage;
  }
  throw new Error(
    "PS Lite runtime requires a persistent DataStoragePort. Use createIndexedDbPsLiteRuntime() or createPersistentPsLiteStorage().",
  );
}

function createLogId(): string {
  return globalThis.crypto?.randomUUID?.() ?? `log-${Date.now()}`;
}

function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

function bearerToken(request: Request): string | null {
  const authorization = request.headers.get("authorization");
  if (!authorization?.startsWith("Bearer ")) return null;
  return authorization.slice(7);
}

type PsLiteGatewayConfig = NonNullable<
  NonNullable<PsLiteRuntimeOptions["config"]>["gateway"]
>;

/**
 * Detached copy of the gateway block the caller built the gateway client and
 * the server signer from, so a later live config write cannot mutate it.
 */
function snapshotGatewayConfig(
  config: PsLiteRuntimeOptions["config"],
): PsLiteGatewayConfig | undefined {
  const gateway = config?.gateway;
  if (!gateway) return undefined;
  return {
    ...gateway,
    ...(gateway.contracts ? { contracts: { ...gateway.contracts } } : {}),
  };
}

function resolveX402Settings(
  config: PsLiteRuntimeOptions["config"],
  gateway: PsLiteGatewayConfig | undefined = config?.gateway,
): {
  paymentEnabled: boolean;
  gatewayConfig?: DataPortabilityGatewayConfig & { url: string };
} {
  // Paid reads need the complete EIP-712 gateway domain. A partial gateway is
  // valid while payment is disabled, but must never enter the x402 path.
  const paymentEnabled = config?.payment?.enabled ?? false;
  const gatewayConfigComplete = Boolean(
    gateway &&
    typeof gateway.url === "string" &&
    typeof gateway.chainId === "number" &&
    gateway.contracts &&
    typeof gateway.contracts.dataPortabilityEscrow === "string" &&
    typeof gateway.contracts.dataRegistry === "string",
  );
  if (paymentEnabled && !gatewayConfigComplete) {
    throw new Error(
      "PS-Lite x402 payment is enabled (config.payment.enabled) but the gateway " +
        "config is incomplete. A complete gateway config — url, chainId, and " +
        "contracts (dataPortabilityEscrow, dataRegistry) — is required to charge " +
        "for reads. Provide the full config or disable payment.",
    );
  }
  return {
    paymentEnabled,
    gatewayConfig: gatewayConfigComplete
      ? (gateway as DataPortabilityGatewayConfig & { url: string })
      : undefined,
  };
}

function warnLegacyProjectionIssue(issue: LegacyProjectionIssue): void {
  console.warn(
    issue.kind === "projection_failed"
      ? "[legacy-projection] served read refused"
      : "[legacy-projection] projection left rows out",
    issue,
  );
}

// Only the relay transport registers here, so request headers cannot replace
// the advertised origin. A closing connection releases only its own entry.
const relayOrigins = new WeakMap<PsLiteRuntime, Map<object, string>>();

export function setLitePdppRelayOrigin(
  runtime: PsLiteRuntime,
  relay: object,
  origin?: string,
) {
  if (!runtime.pdpp) return;
  const origins = relayOrigins.get(runtime) ?? new Map<object, string>();
  origins.delete(relay);
  if (origin) origins.set(relay, origin);
  relayOrigins.set(runtime, origins);
}

export function createPsLiteRuntime(
  options: PsLiteRuntimeOptions,
): PsLiteRuntime {
  let active = options.active ?? false;
  // Page signals start a pull while the runtime is active (D4-SYNC-TRIGGERS).
  let stopPullSignals: (() => void) | undefined;
  const now = options.now ?? (() => new Date());
  const auth = options.auth ?? createMissingAuthAdapter();
  // Readers get legacy bodies projected from stored PDPP records; writes and
  // listings pass through. Sync is built outside with the raw port.
  const dataStorage = withLegacyProjection(toDataStoragePort(options.storage), {
    onIssue: options.onLegacyProjectionIssue ?? warnLegacyProjectionIssue,
  });
  // Streamed scope writes need a file store that can append to an unindexed
  // file; without one the upload routes answer 501.
  const scopeUploads = dataStorage.openVersionWriter
    ? createScopeUploadRegistry()
    : undefined;
  // Wire diagnostics by default so GET /v1/diagnostics is always available.
  const diagnostics = options.diagnostics ?? new DiagnosticsRecorder();
  options = { ...options, diagnostics };
  diagnostics.push({ phase: "booting", detail: "runtime created" });
  let accessLogReader = options.accessLogReader;
  let accessLogWriter = options.accessLogWriter;
  if (!accessLogReader || !accessLogWriter) {
    const accessLogStore = createDefaultPsLiteAccessLogStore();
    accessLogReader ??= accessLogStore;
    accessLogWriter ??= accessLogStore;
  }
  if (options.localSync) {
    const legacyReader = accessLogReader;
    accessLogReader = {
      read: async (page) => {
        if (accountStorageMode.read() === "switched")
          return (await options.localSync!()).accessActivity.read(page);
        return legacyReader!.read(page);
      },
    };
    const fallback = accessLogWriter;
    accessLogWriter = {
      write: async (entry) => {
        if (accountStorageMode.read() === "switched")
          await (await options.localSync!()).accessActivity.write(entry);
        else await fallback!.write(entry);
      },
    };
  }
  const tokenStore = options.tokenStore ?? createDefaultPsLiteTokenStore();
  const saveConfig = options.saveConfig ?? createDefaultPsLiteSaveConfig();

  // The gateway client (options.gateway) and the server signer are built ONCE
  // by the caller, from the startup gateway block: the gateway URL and the
  // EIP-712 domain (chainId + contracts) are baked into them. A live config
  // write persists a new gateway block but cannot rebuild those dependencies,
  // so every gateway-derived request setting stays pinned to this snapshot —
  // otherwise a config save (the UI PUTs a schema-defaulted config, so an
  // omitted gateway block silently becomes the schema default) would issue
  // x402 challenges, and query a gateway, for a domain the accessRecord
  // signature was never made against. Gateway changes take effect on restart.
  const boundGatewayConfig = snapshotGatewayConfig(options.config);
  // Validate initial x402 readiness. The same derivation runs for every read
  // and before every config write so payment policy cannot drift from the live
  // config after a same-runtime update.
  resolveX402Settings(options.config, boundGatewayConfig);
  // The data handler's x402 path only needs signRecordDataAccess; narrow the
  // (optional) signer so a grant-only signer doesn't masquerade as one that can
  // sign access records.
  const x402ServerSigner = options.serverSigner?.signRecordDataAccess
    ? { signRecordDataAccess: options.serverSigner.signRecordDataAccess }
    : undefined;

  // One replay guard for the handshake proof and (when the caller shares it
  // with the auth adapter) the per-write proofs, matching createApp's single
  // writeProofReplayStore in the Node build.
  const writeProofReplayStore =
    options.writeProofReplayStore ?? createInMemoryWriteProofReplayStore();

  const deviceSessions: DeviceSessionStore = createMemoryDeviceSessionStore();
  const mcpOAuthAuthorizationStore =
    options.mcpOAuthAuthorizationStore ??
    createInMemoryMcpOAuthAuthorizationStore();
  const activityRecorder = options.mcpConnectionStore
    ? new McpActivityRecorder()
    : undefined;

  async function withProtocolErrors(
    handler: () => Promise<Response> | Response,
  ): Promise<Response> {
    try {
      return await handler();
    } catch (err) {
      if (err instanceof ProtocolError) {
        return protocolErrorResponse(err);
      }
      options.logger?.error?.(
        {
          errorCode: "INTERNAL_ERROR",
          err:
            err instanceof Error
              ? { name: err.name, message: err.message, stack: err.stack }
              : { message: String(err) },
        },
        "Unhandled error in PS Lite runtime",
      );
      return errorResponse(500, "INTERNAL_ERROR", "Internal server error");
    }
  }

  function sendContractResult(result: {
    status: number;
    body: unknown;
  }): Response {
    return jsonResponse(result.body, { status: result.status });
  }

  function ownerAddress(): `0x${string}` | undefined {
    return options.serverOwner ?? options.identity?.address;
  }

  // The owner the account mode is bound to: the person's owner only, as on the
  // Node server. The server identity is never a substitute.
  function modeOwner(): `0x${string}` | undefined {
    return options.serverOwner;
  }

  function modeMethodNotAllowed(): Response {
    return jsonResponse(
      {
        error: {
          code: 405,
          errorCode: "METHOD_NOT_ALLOWED",
          message: "Method not allowed",
        },
      },
      { status: 405, headers: { Allow: "POST" } },
    );
  }

  /** A refusal unless the body's owner is the runtime's mode owner. */
  function modeOwnerRefusal(owner: unknown): Response | null {
    if (typeof owner !== "string" || owner.length > MODE_OWNER_MAX_LENGTH) {
      return errorResponse(
        400,
        "INVALID_ACCOUNT_MODE_OWNER",
        "Body owner must be a string of at most 100 characters",
      );
    }
    const bound = modeOwner();
    if (
      bound === undefined ||
      normalizeOwner(owner) !== normalizeOwner(bound)
    ) {
      return errorResponse(
        403,
        "ACCOUNT_MODE_OWNER_MISMATCH",
        "This server only takes account mode for its own owner",
      );
    }
    return null;
  }

  // The host's mode, bound once to this runtime's owner. Every consumer below
  // (scope-upload append, the data handler, Oura, every MCP engine) receives
  // this bound view, which cannot be asked about another account. The mode
  // answers `unknown` when it is bound to a different owner or this runtime
  // has none.
  const accountStorageMode: OwnedAccountStorageMode = accountStorageModeFor(
    options.accountModeAuthority
      ? accountStorageModeOf(options.accountModeAuthority)
      : { read: () => "unknown" },
    modeOwner(),
  );

  async function handleAuthDevice(request: Request, url: URL) {
    if (url.pathname === "/auth/device") {
      if (request.method !== "POST") {
        return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
      }
      return sendContractResult(
        initiateDeviceSessionContract({
          sessionStore: deviceSessions,
          serverOwner: ownerAddress(),
          requestOrigin: url.origin,
          approvalOrigin: url.origin,
          sessionId: randomHex(32),
          pollToken: randomHex(32),
          now: now().getTime(),
        }),
      );
    }

    if (url.pathname === "/auth/device/poll") {
      if (request.method !== "GET") {
        return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
      }
      return sendContractResult(
        pollDeviceSessionContract({
          sessionStore: deviceSessions,
          pollToken: url.searchParams.get("token"),
          serverOwner: ownerAddress(),
          now: now().getTime(),
        }),
      );
    }

    if (url.pathname === "/auth/device/approve") {
      const sessionId = url.searchParams.get("session");
      if (!sessionId) {
        return request.method === "GET"
          ? new Response("Missing session parameter", { status: 400 })
          : jsonResponse(
              { error: { code: 400, message: "Missing session parameter" } },
              { status: 400 },
            );
      }
      const session = deviceSessions.get(sessionId);
      if (!session) {
        return request.method === "GET"
          ? new Response("Session expired or invalid", { status: 404 })
          : jsonResponse(
              { error: { code: 404, message: "Session expired or invalid" } },
              { status: 404 },
            );
      }
      if (request.method === "GET") {
        return new Response("Device authorization pending", {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      if (request.method !== "POST") {
        return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
      }
      if (session.status === "approved") {
        return jsonResponse({ status: "already_approved" });
      }
      await auth.authorizeOwner(request);
      return sendContractResult(
        await approveDeviceSessionContract({
          sessionStore: deviceSessions,
          tokenStore,
          sessionId,
          serverOwner: ownerAddress(),
          accessToken: `vana_ps_${randomHex(32)}`,
          now: now().getTime(),
        }),
      );
    }

    if (url.pathname === "/auth/device/token") {
      if (request.method === "DELETE") {
        const token = bearerToken(request);
        if (!token) {
          return jsonResponse(
            { error: { code: 401, message: "Missing Bearer token" } },
            { status: 401 },
          );
        }
        return sendContractResult(
          await revokeDeviceTokenContract({
            tokenStore,
            bearerToken: token,
          }),
        );
      }
      if (request.method !== "POST") {
        return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
      }
      const token = bearerToken(request);
      if (!options.accessToken || token !== options.accessToken) {
        return jsonResponse(
          {
            error: {
              code: 403,
              message:
                "Only control-plane tokens can provision Personal Server session tokens",
            },
          },
          { status: 403 },
        );
      }
      let body: { token?: string; expires_at?: string | null };
      try {
        body = (await request.json()) as {
          token?: string;
          expires_at?: string | null;
        };
      } catch {
        return jsonResponse(
          { error: { code: 400, message: "Request body must be valid JSON" } },
          { status: 400 },
        );
      }
      if (!body.token || typeof body.token !== "string") {
        return jsonResponse(
          { error: { code: 400, message: "Missing token" } },
          { status: 400 },
        );
      }
      return sendContractResult(
        await provisionDeviceTokenContract({
          tokenStore,
          body,
          now: now().getTime(),
        }),
      );
    }

    return undefined;
  }

  const pdpp =
    options.pdpp &&
    createLitePdpp(options.pdpp, {
      owner: options.serverOwner,
      now,
      publicOrigin: () => {
        const relayOrigin = Array.from(
          relayOrigins.get(runtime)?.values() ?? [],
        ).at(-1);
        const configured =
          options.pdpp?.publicOrigin ??
          options.serverOrigin ??
          options.config?.server?.origin;
        return new URL(
          relayOrigin ??
            (typeof configured === "function" ? configured() : configured) ??
            "https://ps-lite.local",
        ).origin;
      },
      authorizeOwner: (request) => auth.authorizeOwner(request),
      accountStorageMode,
      localSync: options.localSync,
      // Resolved per write: a switched account moves the feed to its database.
      accessLogWriter: { write: (entry) => accessLogWriter!.write(entry) },
      ...(options.localSync && {
        localOwnerRecords: (
          request: Request,
          stream: string,
          recordKey?: string,
        ) =>
          handleLitePdppRecords(
            request,
            stream,
            {
              localSync: options.localSync!,
              accountStorageMode,
              authorizeOwner: () => Promise.resolve(),
              ownerAddress,
            },
            recordKey,
          ),
      }),
      logger: options.logger,
    });

  const runtime: PsLiteRuntime = {
    kind: "ps-lite",
    ...(pdpp && { pdpp: pdpp.handle }),
    streamSyncSeed: options.streamSyncSeed ?? null,
    storage: options.storage,
    activate() {
      active = true;
      stopPullSignals?.();
      options.syncManager?.start?.();
      const manager = options.syncManager;
      // Hides pause the manager; shows resume it, then the pull below probes.
      const requestPull = () => {
        manager?.requestPull?.().catch(() => undefined);
      };
      const stopVisibility = manager
        ? options.activity
          ? startVisibilityPause(manager, {
              activity: options.activity,
              onActive: requestPull,
            })
          : startVisibilityPause(manager)
        : undefined;
      const stopPulls = manager?.requestPull
        ? startPullSignals(requestPull)
        : undefined;
      stopPullSignals = () => {
        try {
          stopVisibility?.();
        } finally {
          stopPulls?.();
        }
      };
      options.derivatives?.scheduler.start();
      options.replication?.resume();
    },
    deactivate() {
      active = false;
      stopPullSignals?.();
      stopPullSignals = undefined;
      void options.syncManager?.stop?.();
      options.derivatives?.scheduler.stop();
      void options.replication?.pause();
    },
    isAvailable() {
      return active;
    },
    ...(auth.supportsScopeUploadCommitments
      ? {
          async appendScopeUpload(
            request: Request,
            batch: PreparedScopeUploadBatch,
          ) {
            if (!active) return unavailableResponse();
            return handlePersonalServerScopeUploadAppend(
              request,
              {
                storage: dataStorage,
                auth,
                accessLogWriter,
                scopeUploads,
                accountStorageMode,
              },
              batch,
            );
          },
        }
      : {}),
    async fetch(request: Request) {
      return withProtocolErrors(async () => {
        const url = new URL(request.url);
        if (pdpp && isLitePdppPath(url.pathname)) {
          if (!active && request.method !== "OPTIONS")
            return unavailableResponse();
          return pdpp.fetch(request);
        }

        if (url.pathname === "/health") {
          const apiOrigin = url.origin;
          const identity = options.identity ?? null;
          let serverId: string | null = null;
          if (
            identity &&
            options.gateway &&
            url.searchParams.get("registration") !== "skip"
          ) {
            try {
              const server = await options.gateway.getServer(identity.address);
              serverId = server?.id ?? null;
            } catch {
              serverId = null;
            }
          }
          const registration =
            options.serverOwner && identity
              ? {
                  ownerAddress: options.serverOwner,
                  serverAddress: identity.address,
                  publicKey: identity.publicKey,
                  serverUrl: apiOrigin,
                  serverId,
                  registered: Boolean(serverId),
                }
              : null;
          const capabilities = (
            dataStorage as DataStoragePort & {
              capabilities?: PsLiteStorageCapabilities;
            }
          ).capabilities;
          const stateCapabilities: PsLiteRuntimeStateCapabilities = {
            tokens:
              (tokenStore as PsLiteTokenStore & PsLiteRuntimeStoreCapabilities)
                .capabilities?.tokens ?? "custom",
            accessLogs:
              (
                accessLogReader as AccessLogReader &
                  PsLiteRuntimeStoreCapabilities
              ).capabilities?.accessLogs ?? "custom",
            config:
              options.stateCapabilities?.config ??
              (options.saveConfig ? "custom" : "indexeddb"),
          };
          return jsonResponse({
            status: active ? "healthy" : "unavailable",
            runtime: "ps-lite",
            storage: options.storage.kind,
            capabilities: capabilities ?? null,
            stateCapabilities,
            owner: options.serverOwner ?? null,
            apiOrigin,
            gatewayUrl: options.config?.gateway?.url ?? null,
            gatewayConfig: options.config?.gateway ?? null,
            identity,
            registration,
            active,
            checkedAt: now().toISOString(),
          });
        }

        if (url.pathname === "/v1/diagnostics") {
          if (request.method !== "GET") {
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          }
          try {
            await auth.authorizeOwner(request);
          } catch (err) {
            if (err instanceof ProtocolError) {
              return protocolErrorResponse(err);
            }
            throw err;
          }
          if (!options.diagnostics) {
            return jsonResponse(
              {
                error: {
                  code: 404,
                  errorCode: "DIAGNOSTICS_NOT_CONFIGURED",
                  message:
                    "Diagnostics recorder not configured for this runtime",
                },
              },
              { status: 404 },
            );
          }
          const syncStatus = options.syncManager?.getStatus() ?? null;
          const snapshot = await collectDiagnosticsWithTimeout(
            options.diagnostics,
            {
              runtimeActive: active,
              syncStatus,
              storage: dataStorage,
            },
          );
          return jsonResponse(snapshot);
        }

        if (url.pathname === "/v1/replication/status") {
          if (request.method !== "GET")
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          await auth.authorizeOwner(request);
          return jsonResponse(
            options.replication?.status() ?? { state: "off" },
          );
        }

        // Account-mode answers do not wait for activation: a host submits the
        // first Off or On, and only then starts the workers that depend on it.
        if (
          url.pathname === "/v1/account-mode/cutover-signature" &&
          options.accountModeAuthority
        ) {
          if (request.method !== "POST") return modeMethodNotAllowed();
          await auth.authorizeOwner(request);
          const raw = await readModeBody(request);
          const bad = modeBodyRefusal(
            raw,
            "INVALID_ACCOUNT_MODE_BODY",
            "Body must be a flat JSON object",
          );
          if (bad) return bad;
          const body = raw as Record<string, unknown>;
          const mismatch = modeOwnerRefusal(body.owner);
          if (mismatch) return mismatch;
          const signer = options.serverSigner;
          if (!signer?.signStreamCutover)
            return errorResponse(
              503,
              "CUTOVER_SIGNER_UNAVAILABLE",
              "Server signer unavailable",
            );
          return jsonResponse(
            await signStreamCutoverChallenge(body, options.serverOwner!, {
              signStreamCutover: (message) =>
                signer.signStreamCutover!(message),
            }),
          );
        }

        if (
          url.pathname === "/v1/account-mode/evidence" &&
          options.accountModeAuthority
        ) {
          if (request.method !== "POST") return modeMethodNotAllowed();
          await auth.authorizeOwner(request);
          const raw = await readModeBody(request);
          const bad = modeBodyRefusal(
            raw,
            "INVALID_ACCOUNT_MODE_BODY",
            "Body must be a flat JSON object",
          );
          if (bad) return bad;
          const mismatch = modeOwnerRefusal(
            (raw as Record<string, unknown>).owner,
          );
          if (mismatch) return mismatch;
          const body = parseEvidenceBody(raw);
          if (!body) {
            return errorResponse(
              400,
              "INVALID_ACCOUNT_MODE_EVIDENCE",
              "Body must be {owner, state, generation?} or {owner, rawStatus, streamSync?, generation?}",
            );
          }
          // authorizeOwner succeeded, so the caller is this runtime's owner,
          // and so is the body's.
          return decisionResponse(
            await options.accountModeAuthority.submitEvidence(body),
          );
        }

        if (!active) {
          return unavailableResponse();
        }

        const connectorPath =
          /^\/v1\/owner\/connectors\/([^/]+)(\/legacy)?$/.exec(url.pathname);
        if (connectorPath) {
          if (request.method !== "DELETE" && request.method !== "GET") {
            // Owner first: a caller who is not the owner learns nothing of the route.
            await auth.authorizeOwner(request);
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          }
          let connectorId: string | null;
          try {
            connectorId = decodeURIComponent(connectorPath[1]!);
          } catch {
            // A malformed percent-escape is a bad id (400 after authorization).
            connectorId = null;
          }
          const connectorDeps = {
            authorizeOwner: (req: Request) => auth.authorizeOwner(req),
            mode: accountStorageMode,
            connectionDelete: options.streamSyncConnectionDelete,
          };
          if (connectorPath[2] !== undefined)
            return request.method === "GET"
              ? handleOwnerLegacyRetireStatus(
                  request,
                  connectorId,
                  connectorDeps,
                )
              : handleOwnerLegacyRetire(request, connectorId, connectorDeps);
          return request.method === "GET"
            ? handleOwnerConnectorLifetime(request, connectorId, connectorDeps)
            : handleOwnerConnectorDelete(request, connectorId, connectorDeps);
        }

        if (url.pathname === "/v1/replication/sync") {
          if (request.method !== "POST")
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          await auth.authorizeOwner(request);
          const status = options.replication?.status() ?? { state: "off" };
          if (status.state !== "on")
            return jsonResponse(
              {
                error: {
                  code: 409,
                  errorCode: "REPLICATION_NOT_RUNNING",
                  message: "Replication is not running",
                },
                status,
              },
              { status: 409 },
            );
          // "Sync now" starts a step and answers at once; the step may run
          // up to its deadline. Its outcome shows in the status.
          void options.replication!.trigger("sync_now");
          return jsonResponse({ accepted: true, status }, { status: 202 });
        }

        if (url.pathname === "/v1/import/oura-browser/requirements") {
          return handleOuraCollectionRequirementsRequest(request, {
            auth,
            storage: toDataStoragePort(options.storage),
          });
        }

        if (url.pathname === "/v1/import/oura-browser") {
          await auth.authorizeOwner(request);
          if (request.method !== "POST")
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          // An Oura browser import is a legacy write: a switched account refuses
          // it. This is the early refusal; each stream the import stores is a
          // storage write that passes the storage's seal on its own, so an
          // account that switches mid-batch stops at the next stream.
          const refusal = refuseLegacyWrite(accountStorageMode);
          if (refusal) return refusal;
          let body;
          try {
            body = await request.json();
          } catch {
            return errorResponse(400, "INVALID_BODY", "Body must be JSON");
          }
          try {
            const result = await importOuraBrowserRecords(
              toDataStoragePort(options.storage),
              body,
              {
                accountStorageMode,
                additions: options.additions,
                scopeDeletions: options.scopeDeletions,
                syncManager: options.syncManager ?? null,
                onDataWritten: options.derivatives
                  ? (event) =>
                      options.derivatives?.scheduler.markSourceChanged(
                        event.scope,
                        { lineageSources: event.lineageSources },
                      )
                  : undefined,
              },
            );
            return jsonResponse(result, { status: result.ok ? 200 : 409 });
          } catch (error) {
            if (error instanceof LegacyWriteRefusedError) return error.response;
            throw error;
          }
        }

        const pdppRecords =
          /^\/v1\/streams\/([^/]+)\/records(?:\/([^/]+))?$/.exec(url.pathname);
        if (pdppRecords && options.localSync) {
          if (request.method !== "GET")
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          return handleLitePdppRecords(
            request,
            decodeURIComponent(pdppRecords[1]!),
            {
              localSync: options.localSync,
              accountStorageMode,
              authorizeOwner: (req) => auth.authorizeOwner(req),
              ownerAddress,
            },
            pdppRecords[2] === undefined
              ? undefined
              : decodeURIComponent(pdppRecords[2]),
          );
        }

        const dataPrefix = "/v1/data";
        if (
          url.pathname === dataPrefix ||
          url.pathname.startsWith(`${dataPrefix}/`)
        ) {
          const x402 = resolveX402Settings(options.config, boundGatewayConfig);
          return handlePersonalServerDataRequest(
            request,
            {
              storage: dataStorage,
              accountStorageMode,
              auth,
              logger: options.logger,
              accessLogWriter,
              readFulfillmentReporter: options.readFulfillmentReporter,
              additions: options.additions,
              syncManager: options.syncManager ?? null,
              scopeDeletions: options.scopeDeletions,
              streamSyncRead: options.streamSyncRead,
              history: options.history,
              scopeUploads,
              now,
              createLogId,
              // x402 payment enforcement for builder reads. Only engages with a
              // complete gateway config (validated at construction); a partial
              // config leaves these undefined so reads are served free instead
              // of yielding a malformed challenge.
              paymentEnabled: x402.paymentEnabled,
              gateway: options.gateway,
              gatewayConfig: x402.gatewayConfig,
              gatewayUrl: x402.gatewayConfig?.url,
              serverAddress: options.identity?.address,
              // The data owner signed into the RecordDataAccess attestation.
              // Distinct from serverAddress (the server keypair): the core only
              // embeds the x402 accessRecord when BOTH serverSigner and
              // serverOwner are present (see x402.ts buildChallenge). We pass
              // the real owner — not identity.address — so the on-chain
              // recordDataAccess attributes the read to the correct owner; if
              // serverOwner is absent the accessRecord is safely omitted.
              serverOwner: options.serverOwner,
              serverSigner: x402ServerSigner,
              lineageGateway: options.lineageGateway,
              // A new local version marks every question that reads the
              // scope stale; the recompute waits for a reader.
              onDataWritten: options.derivatives
                ? (event) =>
                    options.derivatives?.scheduler.markSourceChanged(
                      event.scope,
                      { lineageSources: event.lineageSources },
                    )
                : undefined,
              // And an authorized read of a derived scope is that reader.
              onDataRead: options.derivatives
                ? (event) =>
                    options.derivatives?.scheduler.markDemand(event.scope)
                : undefined,
            },
            { basePath: dataPrefix },
          );
        }

        // Write API handshake. Mounted only when a session store is wired,
        // so a runtime without delegated writes has no endpoint to probe.
        if (url.pathname === "/v1/write/session") {
          if (!options.writeSessionStore) {
            return errorResponse(404, "NOT_FOUND", "Not found");
          }
          if (request.method !== "POST") {
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          }
          if (!options.gateway) {
            return errorResponse(
              500,
              "SERVER_NOT_CONFIGURED",
              "Gateway client is not configured",
            );
          }
          return handleWriteSessionRequest(request, {
            serverOrigin: options.serverOrigin ?? url.origin,
            // The real data owner only — never the identity.address fallback
            // the other routes accept. The grant's grantor must equal what
            // the auth adapter binds delegated writes to, and a session
            // minted against the SERVER key would authorize nothing. Absent
            // = the handshake answers 500 rather than guessing.
            serverOwner: options.serverOwner,
            sessionStore: options.writeSessionStore,
            replayStore: writeProofReplayStore,
            authSessionVerifier: options.gateway,
            grantVerifier: options.gateway,
            accessToken: options.accessToken,
            tokenStore,
          });
        }

        const derivativesPrefix = "/v1/derivatives";
        if (url.pathname.startsWith(`${derivativesPrefix}/`)) {
          return handlePersonalServerDerivativesRequest(
            request,
            { auth, compute: options.derivatives ?? null, now },
            { basePath: derivativesPrefix },
          );
        }

        if (url.pathname.startsWith("/auth/device")) {
          const response = await handleAuthDevice(request, url);
          if (response) return response;
        }

        if (url.pathname === "/oauth/token") {
          return handlePersonalServerOauthTokenRequest(request, {
            tokenStore,
            controlPlaneSecret: options.accessToken,
            randomToken: () => `vana_ps_${randomHex(32)}`,
            now,
            deviceSessions: {
              findByDeviceCode(deviceCode) {
                const session = deviceSessions.findByPollToken(deviceCode);
                if (!session) return null;
                return {
                  status: session.status,
                  accessToken: session.accessToken,
                  accessTokenExpiresAt: session.accessTokenExpiresAt,
                  sessionId: session.sessionId,
                };
              },
              consume(sessionId) {
                deviceSessions.delete(sessionId);
              },
            },
          });
        }

        const grantsPrefix = "/v1/grants";
        if (
          url.pathname === grantsPrefix ||
          url.pathname === `${grantsPrefix}/` ||
          url.pathname.startsWith(`${grantsPrefix}/`)
        ) {
          return handlePersonalServerGrantsRequest(
            request,
            {
              auth,
              gateway: options.gateway,
              gatewayConfig: options.config?.gateway as
                DataPortabilityGatewayConfig | undefined,
              serverOwner: options.serverOwner ?? options.identity?.address,
              serverSigner: options.serverSigner,
              now,
            },
            { basePath: grantsPrefix },
          );
        }

        const accessLogsPrefix = "/v1/access-logs";
        if (
          url.pathname === accessLogsPrefix ||
          url.pathname === `${accessLogsPrefix}/`
        ) {
          return handlePersonalServerAccessLogsRequest(
            request,
            { auth, accessLogReader },
            { basePath: accessLogsPrefix },
          );
        }

        if (
          url.pathname === "/v1/stream-sync/read-status" &&
          options.localSync
        ) {
          await auth.authorizeOwner(request);
          if (request.method !== "GET")
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          const local = await options.localSync();
          const status = await local.listing.status();
          const body = {
            listed: status.listed,
            streams: liveStreamCounts(status),
            issues: status.issues.length,
          };
          // The owner's diagnostics: what the last legacy store import left out.
          return jsonResponse(
            url.searchParams.get("audit") === "1"
              ? {
                  ...body,
                  seedExclusions: {
                    legacyStore: options.legacyStoreReport?.() ?? null,
                  },
                }
              : body,
          );
        }
        // Whether a run is saved: `GET /v1/stream-sync/runs/:runId/publication`.
        // `superseded` alone does not mean saved; a consumer must check `reason`.
        const runPublication =
          /^\/v1\/stream-sync\/runs\/([A-Za-z0-9._-]{1,128})\/publication$/.exec(
            url.pathname,
          );
        if (runPublication && options.localSync) {
          await auth.authorizeOwner(request);
          if (request.method !== "GET")
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          // Bind to the runtime's owner: a run written under another owner
          // answers 404, the same as an unknown run, so it is not revealed.
          const owner = ownerAddress();
          if (!owner)
            return errorResponse(404, "RUN_NOT_FOUND", "Run not found");
          try {
            const { intake } = await options.localSync();
            const connectionId = url.searchParams.get("connectionId");
            const endSha256 = url.searchParams.get("endSha256");
            if (connectionId !== null || endSha256 !== null) {
              return jsonResponse(
                (connectionId &&
                  endSha256 &&
                  (await intake.exactRunPublication?.(
                    {
                      runId: runPublication[1],
                      ownerAddress: owner,
                      connectionId,
                      endSha256,
                    },
                    request.signal,
                  ))) || { state: "unknown" },
              );
            }
            return jsonResponse(
              await intake.publicationStatus(runPublication[1], { owner }),
            );
          } catch (err) {
            if (
              err instanceof RunIntakeError &&
              (err.code === "gone" || err.code === "owner_mismatch")
            )
              return errorResponse(404, "RUN_NOT_FOUND", "Run not found");
            throw err;
          }
        }
        const syncPrefix = "/v1/sync";
        if (
          url.pathname === `${syncPrefix}/status` &&
          options.localSync &&
          accountStorageMode.read() !== "unswitched"
        ) {
          await auth.authorizeOwner(request);
          if (request.method !== "GET")
            return errorResponse(
              405,
              "METHOD_NOT_ALLOWED",
              "Method not allowed",
            );
          return jsonResponse(
            await (await options.localSync()).listing.status(),
          );
        }
        if (
          url.pathname === `${syncPrefix}/trigger` ||
          url.pathname === `${syncPrefix}/status` ||
          url.pathname.startsWith(`${syncPrefix}/file/`)
        ) {
          return handlePersonalServerSyncRequest(
            request,
            { auth, syncManager: options.syncManager ?? null },
            { basePath: syncPrefix },
          );
        }

        if (url.pathname === "/ui/api/config") {
          return handlePersonalServerConfigRequest(request, {
            auth,
            async readConfig() {
              return options.config ?? {};
            },
            async writeConfig(config) {
              // Validate the policy that will actually run: the incoming
              // payment toggle against the pinned gateway, so a persisted
              // config can never leave live reads without a usable domain.
              resolveX402Settings(
                config as PsLiteRuntimeOptions["config"],
                boundGatewayConfig,
              );
              await saveConfig(config);
              // Reflect the persisted config in memory so reads (and
              // GET /ui/api/config) stop serving the pre-write snapshot. The
              // gateway block is reported as persisted but stays pinned for
              // behavior until the next restart rebuilds gateway + signer.
              if (
                options.config &&
                typeof config === "object" &&
                config !== null
              ) {
                Object.assign(options.config, config);
              }
            },
          });
        }

        if (options.mcpConnectionStore) {
          const mcpResponse = await handleMcpRoute({
            request,
            url,
            store: options.mcpConnectionStore,
            authorizationStore: mcpOAuthAuthorizationStore,
            approvalUrl: options.mcpOAuthApprovalUrl,
            scopeRequestApprovalUrl: options.mcpScopeRequestApprovalUrl,
            exposeUnsharedScopes: options.mcpExposeUnsharedScopes,
            scopeRequestGuidance: options.mcpScopeRequestGuidance,
            auth,
            dataStorage,
            streamSyncRead: options.streamSyncRead,
            accountStorageMode,
            accessLogWriter,
            readFulfillmentReporter: options.readFulfillmentReporter,
            now,
            runtimeAvailability: { isAvailable: () => active },
            serverOrigin: url.origin,
            gateway: options.gateway,
            // Pinned like the x402 path: grant registration is signed with the
            // startup EIP-712 domain, so the MCP route must see the same one.
            gatewayConfig: boundGatewayConfig as
              (DataPortabilityGatewayConfig & { url?: string }) | undefined,
            serverOwner: options.serverOwner ?? options.identity?.address,
            serverSigner: options.serverSigner,
            grantTtlSeconds: options.mcpGrantTtlSeconds,
            activityRecorder,
          });
          if (mcpResponse) return mcpResponse;
        }

        return errorResponse(404, "NOT_FOUND", "Not found");
      });
    },
  };
  return runtime;
}

/**
 * MCP route dispatcher used inside `createPsLiteRuntime.fetch`. Handles both
 * the owner-only `/v1/mcp/connections` management endpoints and the public
 * `/mcp/:connectionToken` Streamable HTTP endpoint that Claude dials.
 *
 * Returns `null` for paths that don't match — the caller continues to the
 * 404. Errors are passed through; the caller is already inside
 * `withProtocolErrors`.
 */
async function handleMcpRoute(input: {
  request: Request;
  url: URL;
  store: McpConnectionStore;
  authorizationStore: McpOAuthAuthorizationStore;
  approvalUrl?: string | (() => string);
  scopeRequestApprovalUrl?: McpScopeRequestApprovalUrlHook;
  exposeUnsharedScopes?: boolean;
  scopeRequestGuidance?: boolean;
  auth: PsLiteAuthAdapter;
  dataStorage: DataStoragePort;
  streamSyncRead?: StreamSyncReadPort;
  accountStorageMode?: OwnedAccountStorageMode;
  accessLogWriter: AccessLogWriter;
  readFulfillmentReporter?: PersonalServerReadFulfillmentReporter;
  now: () => Date;
  runtimeAvailability: RuntimeAvailabilityPort;
  serverOrigin: string;
  gateway?: GatewayClient;
  gatewayConfig?: (DataPortabilityGatewayConfig & { url?: string }) | null;
  serverOwner?: `0x${string}`;
  serverSigner?: Pick<ServerSigner, "signGrantRegistration">;
  grantTtlSeconds?: number;
  activityRecorder?: McpActivityRecorder;
}): Promise<Response | null> {
  const pathname = input.url.pathname;
  const ownerPrefix = "/v1/mcp/connections";
  const ownerAuthorizationPrefix = "/v1/mcp/oauth/authorizations";

  if (pathname === "/.well-known/oauth-protected-resource/mcp") {
    if (!resolveMcpApprovalUrl(input.approvalUrl)) {
      return errorResponse(
        404,
        "MCP_OAUTH_NOT_CONFIGURED",
        "MCP OAuth is not configured",
      );
    }
    return jsonResponse(protectedResourceMetadata(input.serverOrigin));
  }

  if (pathname === "/.well-known/oauth-authorization-server") {
    if (!resolveMcpApprovalUrl(input.approvalUrl)) {
      return errorResponse(
        404,
        "MCP_OAUTH_NOT_CONFIGURED",
        "MCP OAuth is not configured",
      );
    }
    return jsonResponse(authorizationServerMetadata(input.serverOrigin));
  }

  if (pathname === "/mcp/oauth/register") {
    if (!resolveMcpApprovalUrl(input.approvalUrl)) {
      return errorResponse(
        404,
        "MCP_OAUTH_NOT_CONFIGURED",
        "MCP OAuth is not configured",
      );
    }
    if (input.request.method !== "POST") {
      return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
    }
    let body: { client_name?: string; redirect_uris?: string[] } = {};
    try {
      body = (await input.request.json()) as typeof body;
    } catch {
      body = {};
    }
    if (
      Array.isArray(body.redirect_uris) &&
      !body.redirect_uris.every(isAllowedOAuthRedirectUri)
    ) {
      return jsonResponse(
        {
          error: "invalid_redirect_uri",
          error_description: "One or more redirect_uris are not allowed",
        },
        { status: 400 },
      );
    }
    return jsonResponse(
      {
        client_id: `mcp-client-${crypto.randomUUID()}`,
        client_name: body.client_name ?? "Claude",
        redirect_uris: Array.isArray(body.redirect_uris)
          ? body.redirect_uris
          : [],
        token_endpoint_auth_method: "none",
        grant_types: [...SUPPORTED_GRANT_TYPES],
        response_types: ["code"],
      },
      { status: 201 },
    );
  }

  if (pathname === "/mcp/oauth/authorize") {
    if (!resolveMcpApprovalUrl(input.approvalUrl)) {
      return errorResponse(
        404,
        "MCP_OAUTH_NOT_CONFIGURED",
        "MCP OAuth is not configured",
      );
    }
    if (input.request.method !== "GET") {
      return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
    }
    const responseType = input.url.searchParams.get("response_type");
    const clientId = input.url.searchParams.get("client_id") ?? "";
    const redirectUri = input.url.searchParams.get("redirect_uri") ?? "";
    const codeChallenge = input.url.searchParams.get("code_challenge") ?? "";
    const codeChallengeMethod =
      input.url.searchParams.get("code_challenge_method") ?? "";
    const state = input.url.searchParams.get("state");
    const scope = input.url.searchParams.get("scope") ?? "vana:read";
    if (responseType !== "code") {
      return redirectWithOAuthError(
        redirectUri,
        "unsupported_response_type",
        "Only response_type=code is supported",
        state,
      );
    }
    try {
      const created = await createMcpOAuthAuthorization(
        {
          clientId,
          redirectUri,
          codeChallenge,
          codeChallengeMethod,
          scope,
          ...(state ? { state } : {}),
        },
        {
          connectionStore: input.store,
          authorizationStore: input.authorizationStore,
          publicOrigin: input.serverOrigin,
          now: input.now,
        },
      );
      const approvalUrl = resolveMcpApprovalUrl(input.approvalUrl);
      if (!approvalUrl) {
        return errorResponse(
          500,
          "MCP_APPROVAL_URL_MISSING",
          "MCP OAuth approval URL is not configured",
        );
      }
      const approve = new URL(approvalUrl);
      approve.searchParams.set("mcp_authorization", created.authorizationId);
      approve.searchParams.set("ps_origin", input.serverOrigin);
      return Response.redirect(approve.toString(), 302);
    } catch (err) {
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
  }

  if (pathname === "/mcp/oauth/token") {
    if (!resolveMcpApprovalUrl(input.approvalUrl)) {
      return errorResponse(
        404,
        "MCP_OAUTH_NOT_CONFIGURED",
        "MCP OAuth is not configured",
      );
    }
    if (input.request.method !== "POST") {
      return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
    }
    const body = await parseFormBody(input.request);
    const grantType = body.get("grant_type") ?? "";
    if (!isSupportedGrantType(grantType)) {
      return jsonResponse(
        {
          error: "unsupported_grant_type",
          error_description: `Supported grant types: ${SUPPORTED_GRANT_TYPES.join(", ")}`,
        },
        { status: 400 },
      );
    }
    const clientId = body.get("client_id") ?? "";
    try {
      const token =
        grantType === REFRESH_TOKEN_GRANT
          ? await refreshMcpOAuthToken(
              { refreshToken: body.get("refresh_token") ?? "", clientId },
              { connectionStore: input.store, now: input.now },
            )
          : await redeemMcpOAuthAuthorizationCode(
              {
                authorizationCode: body.get("code") ?? "",
                codeVerifier: body.get("code_verifier") ?? "",
                clientId,
                redirectUri: body.get("redirect_uri") ?? "",
              },
              {
                authorizationStore: input.authorizationStore,
                connectionStore: input.store,
                now: input.now,
              },
            );
      return jsonResponse({
        access_token: token.accessToken,
        token_type: "Bearer",
        expires_in: token.expiresIn,
        refresh_token: token.refreshToken,
        ...(token.scope ? { scope: token.scope } : {}),
      });
    } catch (err) {
      return jsonResponse(
        {
          error:
            err instanceof McpOAuthAuthorizationError
              ? err.code
              : "invalid_grant",
          error_description: err instanceof Error ? err.message : String(err),
        },
        { status: 400 },
      );
    }
  }

  if (
    pathname === ownerAuthorizationPrefix ||
    pathname.startsWith(`${ownerAuthorizationPrefix}/`)
  ) {
    try {
      await input.auth.authorizeOwner(input.request);
    } catch (err) {
      if (err instanceof ProtocolError) {
        return protocolErrorResponse(err);
      }
      throw err;
    }
    const tail = pathname.slice(ownerAuthorizationPrefix.length + 1);
    const [id, action] = tail.split("/");
    if (!id) {
      return errorResponse(404, "NOT_FOUND", "Not found");
    }
    if (!action && input.request.method === "GET") {
      const record = await input.authorizationStore.getById(id);
      if (!record) {
        return errorResponse(404, "NOT_FOUND", "Authorization not found");
      }
      return jsonResponse(toMcpOAuthAuthorizationView(record));
    }
    if (action === "approve") {
      if (input.request.method !== "POST") {
        return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
      }
      let body: {
        expiresAt?: number;
        grants?: McpConnectionGrant[];
        nonce?: number;
        scopes?: string[];
      } = {};
      try {
        body = (await input.request.json()) as typeof body;
      } catch {
        return errorResponse(400, "INVALID_BODY", "Body must be JSON");
      }
      if (Array.isArray(body.scopes) && body.scopes.length > 0) {
        if (!input.gateway || !input.gatewayConfig?.url) {
          return errorResponse(
            500,
            "SERVER_NOT_CONFIGURED",
            "Gateway config is not configured",
          );
        }
        try {
          const approved = await approveMcpOAuthAuthorizationWithScopes(
            {
              authorizationId: id,
              scopes: body.scopes,
              ...(body.expiresAt !== undefined
                ? { expiresAt: body.expiresAt }
                : {}),
              ...(body.nonce !== undefined ? { nonce: body.nonce } : {}),
            },
            {
              connectionStore: input.store,
              authorizationStore: input.authorizationStore,
              gateway: input.gateway,
              gatewayConfig: input.gatewayConfig,
              gatewayUrl: input.gatewayConfig.url,
              serverOwner: input.serverOwner,
              serverSigner: input.serverSigner,
              now: input.now,
              grantTtlSeconds: input.grantTtlSeconds,
            },
          );
          return jsonResponse({ redirectTo: approved.redirectTo });
        } catch (err) {
          if (err instanceof McpOAuthAuthorizationError) {
            return errorResponse(err.status as never, err.code, err.message);
          }
          throw err;
        }
      }
      if (!Array.isArray(body.grants) || body.grants.length === 0) {
        return errorResponse(
          400,
          "GRANTS_REQUIRED",
          "Approve requires grants or scopes",
        );
      }
      try {
        const approved = await approveMcpOAuthAuthorization(
          { authorizationId: id, grants: body.grants },
          {
            connectionStore: input.store,
            authorizationStore: input.authorizationStore,
            now: input.now,
          },
        );
        return jsonResponse({ redirectTo: approved.redirectTo });
      } catch (err) {
        if (err instanceof McpOAuthAuthorizationError) {
          return errorResponse(err.status as never, err.code, err.message);
        }
        throw err;
      }
    }
    return errorResponse(404, "NOT_FOUND", "Not found");
  }

  // GET /v1/mcp/connections/:id/scope-request: the pending request, read
  // with the token from its approval link instead of an owner signature, so
  // the owner signs only to answer. Every failure is the same 404, so the
  // route does not reveal which requests exist.
  const scopeRequestRead =
    /^\/v1\/mcp\/connections\/([^/]+)\/scope-request$/u.exec(pathname);
  if (scopeRequestRead && input.request.method === "GET") {
    let connectionId = "";
    try {
      connectionId = decodeURIComponent(scopeRequestRead[1] ?? "");
    } catch {
      connectionId = "";
    }
    const view = await readMcpScopeRequestWithToken(
      {
        connectionId,
        token: input.request.headers.get(MCP_SCOPE_REQUEST_TOKEN_HEADER),
      },
      { store: input.store, gateway: input.gateway, now: input.now },
    );
    if (!view) {
      const notFound = errorResponse(
        404,
        MCP_SCOPE_REQUEST_NOT_FOUND,
        "Scope request not found",
      );
      notFound.headers.set("Cache-Control", "no-store");
      return notFound;
    }
    return jsonResponse(view, { headers: { "Cache-Control": "no-store" } });
  }

  // Owner management endpoints
  if (pathname === ownerPrefix || pathname.startsWith(`${ownerPrefix}/`)) {
    try {
      await input.auth.authorizeOwner(input.request);
    } catch (err) {
      if (err instanceof ProtocolError) {
        return protocolErrorResponse(err);
      }
      throw err;
    }
    // POST /v1/mcp/connections — create
    if (pathname === ownerPrefix) {
      if (input.request.method === "POST") {
        let body: { displayName?: string } = {};
        try {
          body = (await input.request.json()) as { displayName?: string };
        } catch {
          body = {};
        }
        const created = await createMcpConnection(
          { displayName: body.displayName },
          {
            store: input.store,
            publicOrigin: input.serverOrigin,
            now: input.now,
          },
        );
        return jsonResponse(created, { status: 201 });
      }
      if (input.request.method === "GET") {
        const records = await listMcpConnectionViews(input.store);
        return jsonResponse({ connections: records });
      }
      return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
    }
    // /v1/mcp/connections/:id[/approve | /scope-request/(approve|deny)]
    // GET /:id reads one connection; DELETE /:id revokes it.
    const tail = pathname.slice(ownerPrefix.length + 1);
    const [id, action, subAction, ...rest] = tail.split("/");
    if (!id) {
      return errorResponse(404, "NOT_FOUND", "Not found");
    }
    if (action === "scope-request") {
      if (
        rest.length > 0 ||
        (subAction !== "approve" && subAction !== "deny")
      ) {
        return errorResponse(404, "NOT_FOUND", "Not found");
      }
      if (input.request.method !== "POST") {
        return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
      }
      return handleScopeRequestAnswer(id, subAction);
    }
    if (action === "approve") {
      if (input.request.method !== "POST") {
        return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
      }
      let body: { grants?: McpConnectionGrant[] } = {};
      try {
        body = (await input.request.json()) as {
          grants?: McpConnectionGrant[];
        };
      } catch {
        return errorResponse(400, "INVALID_BODY", "Body must be JSON");
      }
      if (!Array.isArray(body.grants) || body.grants.length === 0) {
        return errorResponse(
          400,
          "GRANTS_REQUIRED",
          "Approve requires at least one grant — mint grants in the consent flow first",
        );
      }
      try {
        const updated = await approveMcpConnection(
          { connectionId: id, grants: body.grants },
          { store: input.store, now: input.now },
        );
        return jsonResponse(toMcpConnectionView(updated));
      } catch (err) {
        if (err instanceof McpConnectionNotFoundError) {
          return errorResponse(404, "NOT_FOUND", err.message);
        }
        if (err instanceof McpConnectionStateError) {
          return errorResponse(409, "INVALID_STATE", err.message);
        }
        if (err instanceof McpInvalidScopeError) {
          return errorResponse(400, err.code, err.message);
        }
        throw err;
      }
    }
    if (!action) {
      if (input.request.method === "GET") {
        try {
          return jsonResponse(await getMcpConnectionView(id, input.store));
        } catch (err) {
          if (err instanceof McpConnectionNotFoundError) {
            return errorResponse(404, MCP_CONNECTION_NOT_FOUND, err.message);
          }
          throw err;
        }
      }
      if (input.request.method === "DELETE") {
        try {
          const updated = await revokeMcpConnection(id, {
            store: input.store,
            now: input.now,
          });
          return jsonResponse(toMcpConnectionView(updated));
        } catch (err) {
          if (err instanceof McpConnectionNotFoundError) {
            return errorResponse(404, "NOT_FOUND", err.message);
          }
          throw err;
        }
      }
      return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
    }
    return errorResponse(404, "NOT_FOUND", "Not found");
  }

  async function handleScopeRequestAnswer(
    id: string,
    answer: "approve" | "deny",
  ): Promise<Response> {
    let scopes: unknown;
    if (answer === "approve") {
      try {
        scopes = ((await input.request.json()) as { scopes?: unknown }).scopes;
      } catch {
        return errorResponse(400, "INVALID_BODY", "Body must be JSON");
      }
    }
    const gateway = input.gateway;
    if (answer === "approve" && !gateway) {
      return errorResponse(
        500,
        "SERVER_NOT_CONFIGURED",
        "Gateway is not configured",
      );
    }
    const activityId = input.activityRecorder?.start({
      tool: `owner.scope_request.${answer}`,
      ...(Array.isArray(scopes)
        ? {
            scopes: scopes.filter(
              (scope): scope is string => typeof scope === "string",
            ),
          }
        : {}),
    });
    const finish = (status: "succeeded" | "failed", errorCode?: string) => {
      if (activityId) {
        input.activityRecorder?.finish(activityId, {
          status,
          ...(errorCode ? { errorCode } : {}),
        });
      }
    };
    try {
      if (answer === "deny" || !gateway) {
        const denied = await denyMcpScopeAccessRequest(
          { connectionId: id },
          { store: input.store, now: input.now },
        );
        finish("succeeded");
        return jsonResponse({ connection: toMcpConnectionView(denied) });
      }
      const approved = await approveMcpScopeAccessRequest(
        { connectionId: id, scopes },
        {
          store: input.store,
          gateway,
          serverOwner: input.serverOwner,
          serverSigner: input.serverSigner,
          now: input.now,
          grantTtlSeconds: input.grantTtlSeconds,
        },
      );
      finish("succeeded");
      return jsonResponse({
        connection: toMcpConnectionView(approved.connection),
        grantId: approved.grantId,
        grantedScopes: approved.grantedScopes,
        approvedScopes: approved.approvedScopes,
        deniedScopes: approved.deniedScopes,
      });
    } catch (err) {
      if (err instanceof McpConnectionNotFoundError) {
        finish("failed", MCP_CONNECTION_NOT_FOUND);
        return errorResponse(404, MCP_CONNECTION_NOT_FOUND, err.message);
      }
      if (err instanceof McpConnectionStateError) {
        finish("failed", "INVALID_STATE");
        return errorResponse(409, "INVALID_STATE", err.message);
      }
      if (err instanceof McpScopeRequestError) {
        finish("failed", err.code);
        return errorResponse(err.status, err.code, err.message);
      }
      finish("failed", "INTERNAL");
      throw err;
    }
  }

  async function handleMcpToken(
    rawToken: string | null,
    options: { oauthChallenge: boolean },
  ): Promise<Response> {
    if (!rawToken) {
      if (!options.oauthChallenge) {
        return errorResponse(
          401,
          "INVALID_TOKEN",
          "Missing MCP connection token",
        );
      }
      return mcpUnauthorized(input.serverOrigin);
    }
    const tokenHash = await hashConnectionToken(rawToken);
    const record = await input.store.getByTokenHash(tokenHash);
    if (!record) {
      if (!options.oauthChallenge) {
        return errorResponse(
          401,
          "INVALID_TOKEN",
          "Unknown or revoked MCP connection",
        );
      }
      return mcpUnauthorized(
        input.serverOrigin,
        "Unknown or revoked MCP connection",
      );
    }
    const granteeAccount = loadMcpGranteeAccount({
      address: record.granteeAddress,
      publicKey: record.granteePublicKey,
      encryptedPrivateKey: record.encryptedGranteePrivateKey,
    });
    const mode = input.accountStorageMode?.read() ?? "unknown";
    const storage =
      mode === "unswitched"
        ? input.dataStorage
        : new Proxy({} as DataStoragePort, {
            get() {
              return () => {
                throw new ProtocolError(
                  503,
                  "STREAM_SYNC_LEGACY_STORAGE",
                  "Legacy storage is sealed for this account mode",
                );
              };
            },
          });
    const readClient = createMcpDataReadClient({
      serverOrigin: input.serverOrigin,
      granteeAccount,
      dataApiDeps: {
        storage,
        streamSyncRead: mode === "switched" ? input.streamSyncRead : undefined,
        accountStorageMode: {
          owner: input.accountStorageMode?.owner ?? input.serverOwner ?? "",
          read: () => mode,
        },
        auth: input.auth,
        accessLogWriter: input.accessLogWriter,
        readFulfillmentReporter: input.readFulfillmentReporter,
        runtimeAvailability: input.runtimeAvailability,
        now: input.now,
        createLogId,
      },
    });
    const response = await handleMcpStreamableHttpRequest(input.request, {
      connection: record,
      readClient,
      writeClient:
        mode === "switched"
          ? {
              async updateScope() {
                throw new McpDataWriteError(409, {
                  error: {
                    code: 409,
                    errorCode: "STREAM_SYNC_WRITE_UNAVAILABLE",
                    message:
                      "Memory writes are not available through stream sync",
                  },
                });
              },
            }
          : undefined,
      activityRecorder: input.activityRecorder,
      requestScopeAccess: async (request) => {
        return requestMcpScopeAccess(
          { connectionId: record.id, ...request },
          { store: input.store, now: input.now },
        );
      },
      scopeRequestApprovalUrl: input.scopeRequestApprovalUrl,
      exposeUnsharedScopes: input.exposeUnsharedScopes,
      verifyGrantsLive: () => liveMcpGrants(record, input.gateway, input.now),
      scopeRequestGuidance: input.scopeRequestGuidance,
      serverOrigin: input.serverOrigin,
    });
    void input.store
      .update(record.id, {
        lastUsedAt: input.now().toISOString(),
      })
      .catch((err) => {
        console.warn("[mcp] failed to update lastUsedAt", err);
      });
    return response;
  }

  // Owner-only activity feed endpoint.
  if (pathname === "/v1/mcp/activity") {
    try {
      await input.auth.authorizeOwner(input.request);
    } catch (err) {
      if (err instanceof ProtocolError) {
        return protocolErrorResponse(err);
      }
      throw err;
    }
    if (input.request.method !== "GET") {
      return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
    }
    const snapshot = input.activityRecorder
      ? input.activityRecorder.snapshot()
      : { events: [], running: 0, total: 0 };
    return jsonResponse(snapshot);
  }

  // Claude-facing stable endpoint: /mcp with Bearer token.
  if (pathname === "/mcp") {
    return handleMcpToken(bearerToken(input.request), {
      oauthChallenge: Boolean(resolveMcpApprovalUrl(input.approvalUrl)),
    });
  }

  // The self-signing app handshake (Node server only). Without this it falls
  // into the legacy /mcp/:token route below, which reads "session" as a
  // connection token and answers "Unknown or revoked MCP connection".
  if (pathname === "/mcp/session") {
    return errorResponse(
      501,
      "MCP_SESSION_NOT_SUPPORTED",
      "Third-party MCP sessions are not available on this Personal Server. The user needs Vana Desktop.",
    );
  }

  // Legacy Claude-facing endpoint: /mcp/:token
  const mcpPrefix = "/mcp/";
  if (pathname.startsWith(mcpPrefix)) {
    const rawToken = decodeURIComponent(pathname.slice(mcpPrefix.length));
    if (!rawToken || rawToken.includes("/")) {
      return errorResponse(404, "NOT_FOUND", "Not found");
    }
    return handleMcpToken(rawToken, { oauthChallenge: false });
  }

  return null;
}
