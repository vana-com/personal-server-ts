import type { ReplicationDoorStatus } from "./replication/door.js";
import type { ReplicaWriterRotation } from "./replication/writer-identity.js";
import type {
  ModeDecision,
  ModeEvidenceInput,
} from "./sync/account-mode/index.js";
import {
  buildWeb3SignedHeader,
  type DataFileEnvelope,
  type DataPortabilityGatewayConfig,
  type GatewayClient,
  type GrantListItem,
  type ServerInfo,
  type RegisterServerParams,
  type RegisterServerResult,
  type Web3SignedSignFn,
} from "@opendatalabs/vana-sdk/browser";
import {
  buildPersonalServerRegistrationTypedData,
  type PersonalServerRegistrationTypedData,
} from "@opendatalabs/vana-sdk/protocol/personal-server-registration";
import type { AccessLogEntry } from "./logging/access-log.js";
import type { ScopeSummary } from "./storage/index/types.js";
import type { SyncStatus } from "./sync/types.js";

export type PersonalServerKind = "node" | "lite";

export type PersonalServerStatus =
  "starting" | "ready" | "unavailable" | "stopped" | "error";

export interface PersonalServerIdentity {
  address: `0x${string}`;
  publicKey: `0x${string}`;
  serverId: string | null;
}

export interface PersonalServerUrls {
  local: string | null;
  public: string | null;
  apiOrigin: string | null;
  registration: string | null;
  /**
   * Loopback auth listener origin, e.g. `http://127.0.0.1:34127`: local MCP
   * clients connect to `${loopback}/mcp`. Null when no loopback listener is
   * bound (Lite, cloud mode, `localApproval: false`, or the bind failed).
   */
  loopback: string | null;
}

export type PersonalServerRegistrationCandidate = Omit<
  RegisterServerParams,
  "signature"
>;

export interface PersonalServerRegistrationRequest {
  gatewayConfig: DataPortabilityGatewayConfig;
  candidate: PersonalServerRegistrationCandidate;
  typedData: PersonalServerRegistrationTypedData;
}

export interface PersonalServerInfo {
  kind: PersonalServerKind;
  status: PersonalServerStatus;
  ownerAddress: `0x${string}` | null;
  server: PersonalServerIdentity | null;
  urls: PersonalServerUrls;
  registration: {
    registered: boolean;
    candidate: PersonalServerRegistrationCandidate | null;
  };
  gatewayUrl: string | null;
  gatewayConfig: DataPortabilityGatewayConfig | null;
  checkedAt?: string;
  details?: unknown;
}

export interface PersonalServerReadyOptions {
  publicUrl?: boolean;
}

export interface PersonalServerPrepareRegistrationOptions {
  serverUrl?: string;
}

export interface PersonalServerSubmitRegistrationOptions {
  request?: PersonalServerRegistrationRequest;
  serverUrl?: string;
  signature: `0x${string}`;
}

export type PersonalServerOwnerAuth =
  { signMessage: Web3SignedSignFn } | { bearerToken: string };

export type PersonalServerPostDataOptions = PersonalServerOwnerAuth & {
  headers?: Record<string, string>;
};

export type PersonalServerOpenScopeUploadOptions =
  PersonalServerPostDataOptions & {
    /** Keys written before the record array. */
    data?: Record<string, unknown>;
    /** Name of the record array in `data`. Default `"records"`. */
    arrayKey?: string;
  };

export interface PersonalServerScopeUploadResult {
  scope: string;
  collectedAt: string;
  status: string;
  records: number;
  sizeBytes: number;
}

/**
 * One scope version being written in batches; see `openScopeUpload`. Calls
 * must not overlap.
 */
export interface PersonalServerScopeUpload {
  readonly uploadId: string;
  readonly collectedAt: string;
  /** Largest batch body the server accepts, in bytes. */
  readonly maxBatchBytes: number;
  /**
   * Append records. A list over 1 MiB serialized is sent as several batches;
   * one record over that goes alone (Web3Signed auth refuses it).
   *
   * Retry contract: if `append` throws, the server may already hold some of
   * its batches, and the handle does not record which. The handle then refuses
   * every later `append` and `commit` with `UPLOAD_FAILED`, so a retry cannot
   * resend a batch that landed. Call `abort()`, then start a new upload with
   * the full list. `abort()` is the only call that still works.
   */
  append(items: unknown[]): Promise<void>;
  /**
   * Write `data` after the record array and make the version visible. Throws
   * `UPLOAD_FAILED` if an earlier `append` failed; see `append`.
   */
  commit(
    data?: Record<string, unknown>,
  ): Promise<PersonalServerScopeUploadResult>;
  /** Discard the upload. The scope keeps its previous version. */
  abort(): Promise<void>;
}

export interface PersonalServerListDataOptions {
  scopePrefix?: string;
  /** Use the same complete-scope inventory as grantees. */
  publicScopes?: boolean;
  limit?: number;
  offset?: number;
  auth?: PersonalServerOwnerAuth;
  headers?: Record<string, string>;
}

export interface PersonalServerListDataResult {
  /** The store that served this page, fixed before any listing read. */
  listingStore?: "stream-sync" | "legacy";
  scopes: ScopeSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface PersonalServerListAccessLogsOptions {
  limit?: number;
  offset?: number;
  auth?: PersonalServerOwnerAuth;
  headers?: Record<string, string>;
}

export interface PersonalServerListAccessLogsResult {
  logs: AccessLogEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface PersonalServerListVersionsOptions {
  limit?: number;
  offset?: number;
  auth?: PersonalServerOwnerAuth;
  headers?: Record<string, string>;
}

export interface PersonalServerDataVersion {
  fileId: string | null;
  schemaId: string | null;
  collectedAt: string;
}

export interface PersonalServerListVersionsResult {
  scope: string;
  versions: PersonalServerDataVersion[];
  total: number;
  limit: number;
  offset: number;
}

export interface PersonalServerReadDataOptions {
  grantId?: string;
  fileId?: string;
  at?: string;
  /** Only serve a complete stream head, including for an owner. */
  requireComplete?: boolean;
  auth?: PersonalServerOwnerAuth;
  headers?: Record<string, string>;
}

export interface PersonalServerSyncTriggerResult {
  status: "started" | "disabled";
  message?: string;
  fileId?: string;
  /**
   * Sources whose data the cycle did not upload. Absent when every source went
   * through, and from a server or an account mode that does not report it.
   * `reason`: `unavailable` (no answer; the server tries again), `refused`,
   * `update_required` or `failed`. Treat an unknown word as `failed`.
   */
  failedSources?: readonly { connector: string; reason: string }[];
}

export interface PersonalServerAuthRequestOptions {
  auth?: PersonalServerOwnerAuth;
  headers?: Record<string, string>;
}

export interface PersonalServerCreateGrantOptions extends PersonalServerAuthRequestOptions {
  granteeAddress: `0x${string}`;
  scopes: string[];
  /** Unix seconds. 0 or omitted = perpetual. */
  expiresAt?: number;
  /**
   * Decimal uint256 string. Defaults to "1" for first registration.
   * Re-registration must pass a strictly higher value than the live grant's
   * grantVersion; otherwise the gateway returns 409. Shares the monotonic
   * (grantor, grantee) nonce with revocation (canary 87b4310).
   */
  grantVersion?: string;
}

export interface PersonalServerCreateGrantResult {
  grantId?: string;
}

export interface PersonalServerListGrantsResult {
  grants: GrantListItem[];
}

export interface PersonalServerRevokeGrantResult {
  status: "revoked";
  grantId: string;
}

export interface PersonalServerHandle {
  readonly kind: PersonalServerKind;
  /**
   * The replication door this boot passed, fixed before the handle is
   * returned. Present only on a server whose storage enforces the door, so
   * its presence means the door is enforced, whatever the state. A host shows
   * the opt-in from `never`, and the reason from `refused`.
   * `writerRotation` is what this boot did with the host's request to
   * rotate the writer identity (host contract §3.2); absent on a runtime
   * that cannot rotate at boot.
   */
  readonly replication?: {
    status(): ReplicationDoorStatus;
    writerRotation?(): ReplicaWriterRotation;
  };
  /**
   * Give the account-mode module the Account's answer for this server's
   * owner, as a host does after sign-in and at every launch. Until the first
   * answer, reads and legacy writes pause with a retryable 503. The answer is
   * kept with no expiry and still used while the Account cannot be read: a read
   * that failed (state `unknown`) changes nothing, so an Off keeps allowing
   * legacy writes, and with no answer saved yet it is the same 503. Absent on a runtime that takes evidence another way.
   */
  submitAccountModeEvidence?(input: ModeEvidenceInput): Promise<ModeDecision>;
  ready(options?: PersonalServerReadyOptions): Promise<PersonalServerInfo>;
  info(): Promise<PersonalServerInfo>;
  prepareRegistration(
    options?: PersonalServerPrepareRegistrationOptions,
  ): Promise<PersonalServerRegistrationRequest>;
  submitRegistration(
    options: PersonalServerSubmitRegistrationOptions,
  ): Promise<RegisterServerResult>;
  fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>;
  postData(
    scope: string,
    body: unknown,
    options: PersonalServerPostDataOptions,
  ): Promise<{ scope: string; collectedAt: string; status: string }>;
  /**
   * Write one new version of a scope as record batches, so neither side holds
   * the whole scope in memory. The stored envelope equals a `postData` of
   * `{...options.data, [arrayKey]: [...every appended item], ...commitData}`.
   * Absent on servers without streamed writes.
   */
  openScopeUpload?(
    scope: string,
    options: PersonalServerOpenScopeUploadOptions,
  ): Promise<PersonalServerScopeUpload>;
  listData(
    options?: PersonalServerListDataOptions,
  ): Promise<PersonalServerListDataResult>;
  /**
   * Read the owner's access-log entries, newest first. Owner-only — the
   * request goes through the same Web3Signed owner auth as {@link listData}.
   * Returns paginated entries describing which builders read which scopes.
   */
  listAccessLogs(
    options?: PersonalServerListAccessLogsOptions,
  ): Promise<PersonalServerListAccessLogsResult>;
  listVersions(
    scope: string,
    options?: PersonalServerListVersionsOptions,
  ): Promise<PersonalServerListVersionsResult>;
  readData(
    scope: string,
    options?: PersonalServerReadDataOptions,
  ): Promise<DataFileEnvelope>;
  createGrant(
    options: PersonalServerCreateGrantOptions,
  ): Promise<PersonalServerCreateGrantResult>;
  listGrants(
    options?: PersonalServerAuthRequestOptions,
  ): Promise<PersonalServerListGrantsResult>;
  revokeGrant(
    grantId: string,
    options?: PersonalServerAuthRequestOptions,
  ): Promise<PersonalServerRevokeGrantResult>;
  syncStatus(options?: PersonalServerAuthRequestOptions): Promise<SyncStatus>;
  syncNow(
    options?: PersonalServerAuthRequestOptions,
  ): Promise<PersonalServerSyncTriggerResult>;
  stop(): Promise<void>;
}

export interface PersonalServerClientErrorBody {
  error?: {
    code?: number;
    errorCode?: string;
    message?: string;
    details?: unknown;
  };
  [key: string]: unknown;
}

export class PersonalServerClientError extends Error {
  readonly status: number;
  readonly errorCode?: string;
  readonly details?: unknown;
  readonly body?: unknown;

  constructor(params: {
    message: string;
    status: number;
    errorCode?: string;
    details?: unknown;
    body?: unknown;
    cause?: unknown;
  }) {
    super(
      params.message,
      params.cause === undefined ? undefined : { cause: params.cause },
    );
    this.name = "PersonalServerClientError";
    this.status = params.status;
    this.errorCode = params.errorCode;
    this.details = params.details;
    this.body = params.body;
  }
}

/**
 * A response's body stopped before its end. In process the body errors with
 * what produced it (a view whose head moved while the body was read, which
 * the database layer calls `PartialViewMoved`); over HTTP the connection drops
 * after the headers and the reader sees only a network error. Both reach the
 * caller as this one error, so a caller does not need to know which transport
 * it has. The body is not a complete read of anything: a read that follows
 * starts from the data as it then stands. `cause` holds the original error.
 */
export class PersonalServerReadInterrupted extends PersonalServerClientError {
  readonly retryable = true;

  constructor(params: { status: number; cause: unknown }) {
    super({
      message: "Personal Server response body stopped before its end",
      status: params.status,
      errorCode: "READ_INTERRUPTED",
      cause: params.cause,
    });
    this.name = "PersonalServerReadInterrupted";
  }
}

export interface PersonalServerHealthRegistration {
  ownerAddress?: `0x${string}`;
  serverAddress: `0x${string}`;
  publicKey: `0x${string}`;
  serverUrl: string;
  serverId: string | null;
  registered: boolean;
}

interface PersonalServerHealthIdentity {
  address: `0x${string}`;
  publicKey: `0x${string}`;
  serverId: string | null;
}

interface PersonalServerHealthBody {
  status?: string;
  owner?: `0x${string}` | null;
  apiOrigin?: string | null;
  gatewayUrl?: string | null;
  gatewayConfig?: (DataPortabilityGatewayConfig & { url?: string }) | null;
  identity?: PersonalServerHealthIdentity | null;
  registration?: PersonalServerHealthRegistration | null;
  runtime?: unknown;
  checkedAt?: string;
}

export function createPersonalServerRegistrationRequest(params: {
  gatewayConfig: DataPortabilityGatewayConfig;
  ownerAddress: `0x${string}`;
  serverAddress: `0x${string}`;
  publicKey: `0x${string}`;
  serverUrl: string;
}): PersonalServerRegistrationRequest {
  const candidate = {
    ownerAddress: params.ownerAddress,
    serverAddress: params.serverAddress,
    publicKey: params.publicKey,
    serverUrl: params.serverUrl,
  };
  return {
    gatewayConfig: params.gatewayConfig,
    candidate,
    typedData: buildPersonalServerRegistrationTypedData({
      ownerAddress: params.ownerAddress,
      serverAddress: params.serverAddress,
      serverPublicKey: params.publicKey,
      serverUrl: params.serverUrl,
      config: params.gatewayConfig,
    }),
  };
}

export function createPersonalServerInfoFromHealth(params: {
  kind: PersonalServerKind;
  status: PersonalServerStatus;
  health: unknown;
  localUrl?: string | null;
  publicUrl?: string | null;
  loopbackUrl?: string | null;
}): PersonalServerInfo {
  const health = toHealthBody(params.health);
  const publicUrl =
    params.publicUrl === undefined
      ? (health.apiOrigin ?? null)
      : params.publicUrl;
  const apiOrigin = publicUrl ?? health.apiOrigin ?? params.localUrl ?? null;
  const gatewayConfig = stripGatewayUrl(health.gatewayConfig);
  const candidate = health.registration?.ownerAddress
    ? {
        ownerAddress: health.registration.ownerAddress,
        serverAddress: health.registration.serverAddress,
        publicKey: health.registration.publicKey,
        serverUrl: publicUrl ?? health.registration.serverUrl,
      }
    : null;

  return {
    kind: params.kind,
    status:
      health.status === "unavailable" && params.status === "ready"
        ? "unavailable"
        : params.status,
    ownerAddress: health.owner ?? health.registration?.ownerAddress ?? null,
    server: health.identity
      ? {
          address: health.identity.address,
          publicKey: health.identity.publicKey,
          serverId: health.identity.serverId,
        }
      : null,
    urls: {
      local: params.localUrl ?? null,
      public: publicUrl,
      apiOrigin,
      registration: publicUrl ?? health.registration?.serverUrl ?? null,
      loopback: params.loopbackUrl ?? null,
    },
    registration: {
      registered: Boolean(health.registration?.registered),
      candidate,
    },
    gatewayUrl: health.gatewayUrl ?? health.gatewayConfig?.url ?? null,
    gatewayConfig,
    checkedAt: health.checkedAt,
    details: health,
  };
}

export async function createOwnerSignedPersonalServerRequest(params: {
  origin: string;
  path: string;
  method: string;
  body?: Uint8Array;
  auth: PersonalServerOwnerAuth;
  headers?: Record<string, string>;
}): Promise<Request> {
  const headers = new Headers(params.headers);
  if ("bearerToken" in params.auth) {
    headers.set("Authorization", `Bearer ${params.auth.bearerToken}`);
  } else {
    headers.set(
      "Authorization",
      await buildWeb3SignedHeader({
        signMessage: params.auth.signMessage,
        aud: params.origin,
        method: params.method,
        uri: new URL(params.path, params.origin).pathname,
        body: params.body,
      }),
    );
  }
  return new Request(`${params.origin}${params.path}`, {
    method: params.method,
    headers,
    body: params.body as BodyInit | undefined,
  });
}

export async function submitPersonalServerRegistration(params: {
  gateway: Pick<GatewayClient, "getServer" | "registerServer">;
  request: PersonalServerRegistrationRequest;
  signature: `0x${string}`;
}): Promise<RegisterServerResult> {
  const existing = await params.gateway.getServer(
    params.request.candidate.serverAddress,
  );
  if (existing?.id && !serverInfoRevoked(existing)) {
    assertRegistrationMatches(existing, params.request.candidate);
    return { alreadyRegistered: true, serverId: existing.id };
  }
  return params.gateway.registerServer({
    ...params.request.candidate,
    signature: params.signature,
  });
}

export function requestPath(input: string | URL | Request): string {
  const url =
    input instanceof Request
      ? new URL(input.url)
      : input instanceof URL
        ? input
        : new URL(input, "https://personal-server.local");
  return `${url.pathname}${url.search}`;
}

export function dataListPath(
  options: PersonalServerListDataOptions = {},
): string {
  const params = new URLSearchParams();
  if (options.scopePrefix) params.set("scopePrefix", options.scopePrefix);
  if (options.publicScopes) params.set("publicScopes", "true");
  if (options.limit !== undefined) params.set("limit", String(options.limit));
  if (options.offset !== undefined)
    params.set("offset", String(options.offset));
  const query = params.toString();
  return query ? `/v1/data?${query}` : "/v1/data";
}

export function accessLogsListPath(
  options: PersonalServerListAccessLogsOptions = {},
): string {
  const params = new URLSearchParams();
  if (options.limit !== undefined) params.set("limit", String(options.limit));
  if (options.offset !== undefined)
    params.set("offset", String(options.offset));
  const query = params.toString();
  return query ? `/v1/access-logs?${query}` : "/v1/access-logs";
}

export function dataVersionsPath(
  scope: string,
  options: PersonalServerListVersionsOptions = {},
): string {
  const params = new URLSearchParams();
  if (options.limit !== undefined) params.set("limit", String(options.limit));
  if (options.offset !== undefined)
    params.set("offset", String(options.offset));
  const query = params.toString();
  return `/v1/data/${encodeURIComponent(scope)}/versions${
    query ? `?${query}` : ""
  }`;
}

export function dataReadPath(
  scope: string,
  options: PersonalServerReadDataOptions = {},
): string {
  const params = new URLSearchParams();
  if (options.grantId) params.set("grantId", options.grantId);
  if (options.fileId) params.set("fileId", options.fileId);
  if (options.at) params.set("at", options.at);
  if (options.requireComplete) params.set("requireComplete", "true");
  const query = params.toString();
  return `/v1/data/${encodeURIComponent(scope)}${query ? `?${query}` : ""}`;
}

export function grantRevokePath(grantId: string): string {
  return `/v1/grants/${encodeURIComponent(grantId)}`;
}

export async function parsePersonalServerJsonResponse<T>(
  response: Response,
  action: string,
): Promise<T> {
  const body = await readJsonBody(response);
  if (!response.ok) {
    const structured = toClientErrorBody(body);
    throw new PersonalServerClientError({
      status: response.status,
      errorCode: structured?.error?.errorCode,
      details: structured?.error?.details,
      body,
      message:
        structured?.error?.message ??
        `Personal Server ${action} failed: ${response.status}`,
    });
  }
  return body as T;
}

async function readJsonBody(response: Response): Promise<unknown> {
  let text: string;
  try {
    text = await response.text();
  } catch (error) {
    // A body it stopped reading still holds what produced it.
    await response.body?.cancel(error).catch(() => undefined);
    if (
      typeof error === "object" &&
      error !== null &&
      "name" in error &&
      error.name === "AbortError"
    )
      throw error;
    throw new PersonalServerReadInterrupted({
      status: response.status,
      cause: error,
    });
  }
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

function toClientErrorBody(
  value: unknown,
): PersonalServerClientErrorBody | null {
  if (!value || typeof value !== "object") return null;
  const record = value as Record<string, unknown>;

  // Nested protocol shape: `{ error: { errorCode, message, details, code } }`.
  if (record.error && typeof record.error === "object") {
    return record as PersonalServerClientErrorBody;
  }

  // Flat contract shape: `{ error: "INVALID_BODY", message }`. The data/scope
  // contract layer (contractError) emits `error` as a bare code string with a
  // top-level `message` — normalize it into the nested shape so the real
  // errorCode + message reach the consumer instead of collapsing into the
  // opaque "Personal Server <action> failed: <status>" (see BUI-683).
  const message =
    typeof record.message === "string" ? record.message : undefined;
  if (typeof record.error === "string") {
    return { ...record, error: { errorCode: record.error, message } };
  }

  // No structured `error`, but a top-level `message` is still worth surfacing.
  if (message !== undefined) {
    return { ...record, error: { message } };
  }

  return record as PersonalServerClientErrorBody;
}

function assertRegistrationMatches(
  existing: ServerInfo,
  candidate: PersonalServerRegistrationCandidate,
): void {
  if (existing.serverUrl === candidate.serverUrl) return;
  throw new PersonalServerClientError({
    status: 409,
    errorCode: "SERVER_URL_MISMATCH",
    message: `Server ${existing.id} is already registered with URL "${existing.serverUrl}". Cannot change to "${candidate.serverUrl}".`,
    details: {
      serverId: existing.id,
      existingUrl: existing.serverUrl,
      candidateUrl: candidate.serverUrl,
    },
  });
}

function serverInfoRevoked(existing: ServerInfo): boolean {
  const revokedAt = (existing as ServerInfo & { revokedAt?: unknown })
    .revokedAt;
  return revokedAt !== undefined && revokedAt !== null;
}

function toHealthBody(value: unknown): PersonalServerHealthBody {
  return value && typeof value === "object"
    ? (value as PersonalServerHealthBody)
    : {};
}

function stripGatewayUrl(
  config: (DataPortabilityGatewayConfig & { url?: string }) | null | undefined,
): DataPortabilityGatewayConfig | null {
  if (!config) return null;
  return {
    chainId: config.chainId,
    contracts: config.contracts,
  };
}
