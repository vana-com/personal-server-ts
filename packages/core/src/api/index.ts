import { gatewayPaymentReasonCode } from "../payment/x402.js";
import { decodeBase64UrlUtf8 } from "../encoding/base64url.js";
import type { LocalListing } from "../localdb/listing.js";
import { dataReadGrantRevision } from "../policy/data-read.js";
import type { OnDemandStreamReads } from "./on-demand-reads.js";
import { isOwnAppRead } from "../payment/own-app.js";
import type { DurableAdditionsService } from "../additions/durable.js";
import { HISTORY_PAGE_LIMIT, type LocalHistory } from "../localdb/history.js";
import {
  isReservedSystemScope,
  isSystemScope,
} from "../policy/reserved-scopes.js";
import {
  CloudStorageOffError,
  DataDeletedError,
  DeleteTombstoneFailedError,
  GrantRequiredError,
  InvalidCascadeError,
  LineageCascadeUnavailableError,
  LineageGatewayError,
  LineageUnavailableError,
  ProtocolError,
  ServerNotConfiguredError,
} from "../errors/catalog.js";
import type { AccessLogWriter } from "../logging/access-log.js";
import type { AccessLogReader } from "../logging/access-reader.js";
import {
  type DataStoragePort,
  type RuntimeAvailabilityPort,
} from "../ports/index.js";
import type { DataReadPolicyPorts } from "../policy/index.js";
import type { SyncManager } from "../sync/index.js";
import { computeDataPointId } from "../sync/data-point-id.js";
import {
  isEntryCoveredByTombstone,
  type ScopeDeletionTracker,
} from "../sync/scope-deletions.js";
import type { IndexEntry, ScopeSummary } from "../storage/index/types.js";
import {
  isPermanentRejection,
  type PdppImporter,
} from "../sync/pdpp-import.js";
import {
  supersedeLegacyVersions,
  type SupersedeResult,
} from "../storage/legacy-projection.js";
import {
  deleteScope as deleteScopeLocally,
  type DeleteScopeResult,
} from "../sync/workers/delete.js";
import {
  ingestDataContract,
  ingestBinaryDataContract,
  listAccessLogsContract,
  listDataScopesContract,
  listDataVersionsContract,
  parseDataReadScopeContract,
  parseDataScopeContract,
  parseJsonObjectBody,
  readDataContract,
  syncFileContract,
  triggerSyncContract,
  getSyncStatusContract,
  configReadErrorContract,
  configWriteErrorContract,
  createGrantContract,
  listGrantsContract,
  oauthTokenContract,
  revokeGrantContract,
  type ContractResult,
  type DataContractError,
  type OAuthDeviceSessionLookup,
  type OAuthTokenStorePort,
  type VerifyGrantContractInput,
  validateServerConfigContract,
  verifyGrantContract,
  decodeBinaryEnvelope,
  isBinaryEnvelope,
  parseMetadataHeader,
  stringifyMetadataHeader,
  IngestPersistedError,
  sha256Hex,
  type LegacyPrecondition,
  type LegacyProducer,
  type LegacyProducerProvenance,
} from "../contracts/index.js";
import { canonicalJsonBytes } from "../derivatives/e2ee/jcs.js";
import { binaryContentDisposition } from "../contracts/binary.js";
// Imported directly: the contracts barrel does not re-export this addition.
import { summarizeDataAdditionsContract } from "../contracts/data.js";
import type {
  DataFileEnvelope,
  DataPortabilityGatewayConfig,
  GatewayClient,
} from "@opendatalabs/vana-sdk/browser";
import { scopeCoveredByGrant } from "@opendatalabs/vana-sdk/browser";
import type { ServerSigner } from "../signing/index.js";
import {
  WRITER_ATTRIBUTION_KEY,
  type WriterAttribution,
} from "../write/attribution.js";
import {
  extractLineageField,
  LINEAGE_KEY,
  prepareLineage,
  type StoredLineage,
} from "../lineage/lineage.js";
import type { LineageGatewayPort } from "../lineage/gateway.js";
import { ScopeUploadError, type ScopeUploadRegistry } from "./scope-uploads.js";
import type {
  OwnerNotes,
  ReadDecision,
  StreamedReadDecision,
  ResolveInput,
  StreamSyncReadStatus,
  WithheldRun,
} from "../stream-sync-read/service.js";
import type { PreparedScopeUploadBatch } from "./scope-upload-batches.js";
import {
  accountModeUnknownResponse,
  type OwnedAccountStorageMode,
} from "./account-storage-mode.js";
import {
  LegacyWriteRefusedError,
  refuseLegacyWrite,
  updateRequiredResponse,
} from "./legacy-write-gate.js";
import type { StorageModeRead } from "./owner-connector-delete.js";
export {
  handleOwnerLegacyRetire,
  handleOwnerLegacyRetireStatus,
} from "./owner-legacy-retire.js";
import { switchedDeleteRefusalResponse } from "./switched-delete-refusal.js";
import type { LegacyWriteSeal } from "../storage/legacy-write-seal.js";
import {
  deletionHistoryOf,
  type LegacyScopeRefusal,
  type LegacyScopeViewPort,
} from "../storage/legacy-scope-view.js";
import {
  binaryFilename,
  binaryMimeType,
  isJsonContentType,
} from "../contracts/binary.js";
import {
  buildChallenge,
  generateRecordId,
  nextPaymentNonce,
  resolvePaymentTerms,
  parsePaymentHeader,
  verifyPayment,
  type X402Challenge,
} from "../payment/index.js";

export interface PersonalServerReadAuthInput {
  request: Request;
  scope: string;
  grantId?: string;
  fileId?: string;
  /**
   * The `collectedAt` version the read is pinned to (cursor-pinned or
   * `?at=`-pinned reads). Payment-enforcing auth ports use it to bind the
   * x402 challenge/settlement to the exact version served, not the latest.
   */
  at?: string;
  /**
   * The registered data point version the body comes from, when it is not
   * the stored entry of `scope`: a stream view serves a stream head. Taken
   * unchanged from the read decision, so settlement names the head that was
   * validated and served. When present, `fileId` and `at` select no
   * settlement entry.
   */
  servedEntry?: { scope: string; version: number };
  /**
   * The read serves no block values, only a scope's table of contents (block
   * ids, paths, sizes). Grant policy still applies; payment-enforcing auth
   * ports do not charge it, the same way search is free discovery.
   */
  metadataOnly?: boolean;
}

export interface PersonalServerReadAuthResult {
  builder?: `0x${string}` | string;
  grantId?: string;
  /** Frozen grant authority, independent of payment and settlement status. */
  grantRevision?: string;
}

export interface PersonalServerWriteAuthInput {
  request: Request;
  /** Raw scope path param (validated by parseDataScopeContract after auth,
   * same precedence as the owner write path). */
  scope: string;
}

export interface PersonalServerScopeAuthInput {
  request: Request;
  /** Raw scope path param; auth ports that need scope binding validate it. */
  scope: string;
  /** The unsigned grant hint a read also takes; see `authorizeBuilderList`. */
  grantId?: string;
}

/**
 * Result of authorizing a DELEGATED (write-session) write. A void return
 * means the request was authorized as the owner instead — the ingest then
 * proceeds exactly as today, with no attribution stamped.
 */
export interface PersonalServerWriteAuthResult {
  builder: `0x${string}`;
  grantId: string;
  /**
   * The live grant's scope entries (read entries bare, write entries
   * `write:`-prefixed). Consumers that need more than the write permission
   * (the derivative compute layer checks read coverage of source scopes)
   * fail closed when this is absent.
   */
  grantScopes?: string[];
  attribution: WriterAttribution;
  /**
   * Rolls back the per-write proof reservation (replay guard). The handler
   * calls it when the write fails BEFORE the record is committed, so the
   * builder can retry with the same still-valid proof.
   */
  releaseProof?: () => Promise<void>;
}

/**
 * Result of recognizing a delegated caller WITHOUT a scope to authorize
 * against (see `authorizeWriteSession`). Identity only: no grant policy has
 * been evaluated, so this must never gate access to data — it exists so a
 * route can tell "a builder is calling" from "nobody is authenticated" and
 * answer 404 / 400 instead of a misleading 401.
 */
export interface PersonalServerWriteSessionResult {
  builder: `0x${string}`;
  grantId: string;
  /** Rolls back the per-call proof reservation; see the write result. */
  releaseProof?: () => Promise<void>;
}

/** A read the server actually served, or one it refused. */
export type PersonalServerReadOutcome = "served" | "denied";

/** Which surface the read came in on. */
export type PersonalServerReadSource = "mcp" | "api";

/**
 * Stand-in for a grant/grantee that does not exist on a denial — a scope that
 * no grant covers has no grant id and no builder to attribute the read to.
 */
export const READ_FULFILLMENT_NONE = "none";

export interface PersonalServerReadFulfillment {
  /** Grantee address, or `READ_FULFILLMENT_NONE` on a denial. */
  builder: string;
  /** Deny code (e.g. `scope_not_granted`); only set when outcome is denied. */
  denyReason?: string;
  fileId?: string;
  /**
   * Grant id. A denial names the grant the refused call arrived on: the
   * Gateway stores a 32-byte id, so `READ_FULFILLMENT_NONE` is refused there.
   */
  grantId: string;
  /** Absent on surfaces that carry no request metadata (MCP tool calls). */
  ipAddress?: string;
  logId: string;
  outcome: PersonalServerReadOutcome;
  scope: string;
  servedAt: string;
  source: PersonalServerReadSource;
  /** MCP tool name; absent on the plain HTTP read path. */
  tool?: string;
  userAgent?: string;
}

export interface PersonalServerReadFulfillmentReporter {
  report(event: PersonalServerReadFulfillment): Promise<void>;
  /**
   * Optional: reporters that only settle served reads (relay-gated Lite) can
   * omit it and denials are simply not recorded.
   */
  reportDenied?(event: PersonalServerReadFulfillment): Promise<void>;
}

/**
 * What a non-owner caller may see in a data listing: the scope patterns of
 * the grants it holds from this server's owner. Only scopes they cover are
 * listed, and versions of any other scope are refused.
 */
export interface PersonalServerListAuthResult {
  grantedScopes: readonly string[];
}

export interface PersonalServerApiAuthPort {
  authorizeOwner(request: Request): Promise<void>;
  /**
   * Authorize `GET /v1/data` and `GET /v1/data/:scope/versions`.
   *
   * Returning void means a FULL listing: every scope, and versions of any
   * scope, exactly as the owner sees them. Return void only for the owner or
   * an owner-equivalent credential (dev token, control-plane token, owner
   * session token, PS-Lite's bearer `builderToken`, which is owner-equivalent
   * by design). Any other caller must get a result naming its granted scopes
   * (possibly `[]`), or the call must throw.
   * `grantId` is the unsigned hint a read also takes (`?grantId=` /
   * `X-PS-Grant-Id`); a signed `grantId` claim takes precedence.
   */
  authorizeBuilderList(
    request: Request,
    options?: { grantId?: string },
  ): Promise<PersonalServerListAuthResult | void>;
  /**
   * Authorize listing versions for one legacy scope. Optional so auth ports
   * without scoped owner-token support keep the `authorizeBuilderList` gate.
   * Returns what `authorizeBuilderList` does: void is a full listing, a
   * result names the scopes a non-owner may see.
   */
  authorizeScopeVersions?(
    input: PersonalServerScopeAuthInput,
  ): Promise<PersonalServerListAuthResult | void>;
  authorizeBuilderRead(
    input: PersonalServerReadAuthInput,
  ): Promise<PersonalServerReadAuthResult | void>;
  /**
   * Authorize a data ingest (POST /v1/data/:scope). Optional — auth ports
   * that don't support delegated writes omit it and the handler falls back
   * to authorizeOwner, preserving today's owner-only behavior. Ports that DO
   * support write sessions handle BOTH paths here: a recognized session
   * token authorizes as the builder (write policy + attribution proof) and
   * returns the attribution to store; anything else falls through to the
   * owner path and returns void.
   */
  authorizeWrite?(
    input: PersonalServerWriteAuthInput,
  ): Promise<PersonalServerWriteAuthResult | void>;
  /**
   * Recognize a live write session (bearer + `X-Vana-Write-Signature` proof)
   * WITHOUT authorizing a scope. Optional, and identity only: routes use it
   * where there is no scope to authorize against yet — an unknown question
   * id, or a builder list call missing its `?derivedScope=` — so the answer
   * is 404 / 400 rather than the owner gate's 401, which would send every
   * client with a re-handshake-on-401 policy through a pointless handshake.
   * Returns void when the request carries no write-session credential.
   */
  authorizeWriteSession?(
    request: Request,
  ): Promise<PersonalServerWriteSessionResult | void>;
}

export interface PersonalServerApiLogger {
  debug?(payload: Record<string, unknown>, message: string): void;
  info?(payload: Record<string, unknown>, message: string): void;
  warn?(payload: Record<string, unknown>, message: string): void;
  error?(payload: Record<string, unknown>, message: string): void;
}

export interface PersonalServerIngestSyncManager {
  trigger(): Promise<void>;
  notifyNewData?(): void;
  /**
   * Durable scope deletion (gateway tombstone -> storage blobs -> local).
   * When absent the DELETE route deletes the local copy only and reports
   * `durable: false`.
   *
   * `within` is the legacy-write seal's `commit`. The manager runs its delete
   * inside it, AFTER it has taken its own mutation queue: the seal must be the
   * innermost lock (a sync cycle holds the queue and asks for the seal, so
   * asking for the seal first would wait on a cycle that waits on the seal).
   * Pass it on every call that must refuse on a switched account.
   */
  deleteScope?(
    scope: string,
    within?: LegacyWriteSeal["commit"],
  ): Promise<DeleteScopeResult>;
}

/** The read side of stream sync, as the data API uses it. */
export interface StreamSyncReadPort {
  /** A body in memory: the consumers that read it whole take this one. */
  resolve(input: ResolveInput): Promise<ReadDecision>;
  /**
   * For the one consumer that streams the body to a client: the body of a large
   * windowed alias may wait in a file (`SpooledView`). Absent: `resolve`.
   */
  resolveStreaming?(input: ResolveInput): Promise<StreamedReadDecision>;
  /** Per-stream counts and open import problems, for owner diagnostics. */
  status?(): StreamSyncReadStatus;
  listScopes?: LocalListing["listScopes"];
  /**
   * Set by a server that loads sources when a request needs them. Reads then
   * go through it, with the scopes the caller's grant covers.
   */
  onDemand?: OnDemandStreamReads;
}

export interface PersonalServerDataApiDeps {
  /**
   * The account's storage mode: the one answer the write gate and the read
   * selector share (see `account-storage-mode.ts`). Absent = unknown: every
   * legacy write is refused with a retryable 503.
   */
  accountStorageMode?: OwnedAccountStorageMode;
  /**
   * The account's storage mode, sampled once per data request. Switched
   * accounts read stream data from the database. Absent preserves the legacy path.
   */
  accountMode?: StorageModeRead;
  additions?: DurableAdditionsService;
  /** Database history, constructed by the host for this owner and network. */
  history?: LocalHistory;
  storage: DataStoragePort;
  /**
   * Latest bodies of connector scopes the owner collects into the canonical
   * record store. Absent = every scope is read from `storage`, as before.
   * Explicit versions (`fileId`, `at`) always read from `storage`.
   */
  legacyScopeView?: LegacyScopeViewPort;
  /**
   * Stream-sync reads. Absent = every read takes the
   * existing path, unchanged. Present: a latest read of a name a stream view
   * can serve is answered from the view (§2.10); a deleted connector's
   * names are refused at every version.
   */
  streamSyncRead?: StreamSyncReadPort;
  auth: PersonalServerApiAuthPort;
  accessLogWriter: AccessLogWriter;
  syncManager?: PersonalServerIngestSyncManager | null;
  runtimeAvailability?: RuntimeAvailabilityPort;
  readFulfillmentReporter?: PersonalServerReadFulfillmentReporter;
  /**
   * Read-side memory of gateway tombstones (see sync/scope-deletions.ts for
   * the consistency window). Every read consults it before serving or
   * charging: a scope the gateway reports deleted answers 410 DATA_DELETED
   * whether or not a stale local copy still exists, and a local miss on a
   * deleted scope answers 410 instead of 404 so SDK readers can tell
   * "deleted" from "never had it". Without it reads are local-only.
   */
  scopeDeletions?: ScopeDeletionTracker;
  /**
   * Required when payment is on. Powers two things on GET /v1/data/:scope:
   *   - the X402 challenge generation (fee lookup, accessRecord binding)
   *   - the forward of validated X-PAYMENTs to gateway.payForOperation
   *
   * Two channels because the SDK client's payForOperation throws plain
   * Errors on non-2xx and loses the gateway's structured error body — we
   * need that body to map gateway 402/409/400 into fresh challenges.
   */
  gateway?: ReadPaymentGateway;
  /**
   * Gateway base URL. Used for the direct-fetch forwarding of validated
   * X-PAYMENTs to POST /v1/escrow/pay so we can inspect the gateway's
   * structured error body (which the SDK's gateway.payForOperation
   * discards). Required when X402 is enabled.
   */
  gatewayUrl?: string;
  /**
   * Required to construct escrowPaymentDomain + dataRegistryDomain for
   * EIP-712 signature recovery during X-PAYMENT validation.
   */
  gatewayConfig?: DataPortabilityGatewayConfig;
  /**
   * Required for the X402 flow. Signs RECORD_DATA_ACCESS attestations
   * embedded in 402 challenges. Without it, challenges still issue but
   * never include an accessRecord — gateway accepts the resulting payment
   * but the on-chain recordDataAccess won't be scheduled.
   */
  serverSigner?: Pick<ServerSigner, "signRecordDataAccess">;
  serverOwner?: `0x${string}`;
  /**
   * The server's own account address — accessRecord signatures must
   * recover to this for the X-PAYMENT validation to accept them as
   * server-issued.
   */
  serverAddress?: `0x${string}`;
  /**
   * Identifier echoed in the X402 challenge as `accepts[].network`. Pure
   * convention (e.g. "vana-moksha"); the gateway doesn't read it.
   */
  network?: string;
  /**
   * When true, GET /v1/data/:scope enforces the X402 dance: missing /
   * invalid X-PAYMENT → 402 challenge; valid → forward to gateway then
   * serve. When false (default), reads bypass payment entirely.
   */
  paymentEnabled?: boolean;
  /**
   * True while the owner keeps data only on this computer. A read that would
   * be charged is then refused with 403 CLOUD_STORAGE_OFF before a challenge
   * and again before settlement; free reads are unaffected. Asked per check,
   * never cached. Absent = the host has no such setting (Web, hosted).
   */
  cloudStorageOff?: () => boolean;
  /** Operator-selected Account authority. Never taken from a read request. */
  ownAppAccountUrl?: string;
  /**
   * Test seam for the gateway forwarding fetch. Defaults to the global
   * `fetch`; tests inject a mock that returns specific gateway statuses.
   */
  paymentFetch?: typeof fetch;
  /**
   * Test seam for the per-event recordId / paymentNonce / clock. Production
   * leaves these unset and the X402 module generates fresh values via
   * crypto.getRandomValues / Date.now.
   */
  generateRecordId?: () => `0x${string}`;
  generatePaymentNonce?: () => bigint;
  now?: () => Date;
  createLogId?: () => string;
  logger?: PersonalServerApiLogger;
  /**
   * Gateway access for derivative data (docs/derivative-data-api.md): source
   * lookups for lineage validation on write and the signed lineage read
   * behind GET /v1/data/:scope/lineage. Absent = writes with lineage can
   * only cite local scopes and the lineage read answers 503.
   */
  lineageGateway?: LineageGatewayPort;
  /**
   * Called after a write is committed (owner or builder, JSON or binary).
   * The derivative compute layer uses it to mark questions that read the
   * scope stale; the recompute itself waits for a reader (see onDataRead).
   * Best-effort: a throwing hook is swallowed, the write already succeeded.
   */
  onDataWritten?: (event: {
    scope: string;
    collectedAt: string;
    /** The stamped `$lineage.sources` of the written record, if any. */
    lineageSources?: string[];
  }) => void;
  /**
   * Open streamed writes behind `/v1/data/:scope/uploads` (see
   * `scope-uploads.ts`). Absent = those routes answer 501 and owners write
   * a scope as one JSON body.
   */
  scopeUploads?: ScopeUploadRegistry;
  /**
   * Import a locally-ingested envelope into the PDPP record store, when the
   * deployment mounted one.
   *
   * The same importer, the same envelope shape and the same best-effort
   * contract as the download worker's (`sync/workers/download.ts`). It is
   * here because a `$pdpp`-annotated envelope can reach this server two ways
   * — pulled from the gateway by sync, or POSTed to `/v1/data/:scope` by a
   * local owner-authenticated producer — and only the first offered it to the
   * importer. A record that arrived by the second route was stored and
   * indexed but never became readable over the PDPP resource surface, which
   * made a local producer's write silently half-land.
   *
   * Runs AFTER the legacy write and index, never in place of them, and a
   * failure is logged and swallowed: the record is already durable by the
   * time this runs, so throwing would turn a committed write into a 500 and
   * invite a duplicate on retry.
   */
  pdppImporter?: PdppImporter;
  /**
   * Called on GET /v1/data/:scope once the read is authorized (a live grant
   * covering the scope, or the owner) and the scope is not tombstoned, and
   * before anything is served. The derivative compute layer uses it to run
   * a question whose answer is stale just in time: a source refresh only
   * marks the answer stale, and this is the demand that pays for the
   * recompute. Called for every scope — the compute layer decides whether a
   * question is behind it. Best-effort and non-blocking: a throwing hook is
   * swallowed and the read is never delayed by inference.
   */
  onDataRead?: (event: { scope: string }) => void;
}

export interface PersonalServerAccessLogsApiDeps {
  auth: Pick<PersonalServerApiAuthPort, "authorizeOwner">;
  accessLogReader: AccessLogReader;
}

export interface PersonalServerSyncApiDeps {
  auth: Pick<PersonalServerApiAuthPort, "authorizeOwner">;
  syncManager:
    | (Pick<SyncManager, "trigger" | "getStatus"> &
        Partial<Pick<SyncManager, "requestPull">>)
    | null;
  logger?: PersonalServerApiLogger;
}

export interface PersonalServerGrantsApiDeps {
  auth: Pick<PersonalServerApiAuthPort, "authorizeOwner">;
  gateway?: Pick<
    GatewayClient,
    | "getBuilder"
    | "createGrant"
    | "listGrantsByUser"
    | "revokeGrant"
    // Canary RevokeGrantParams requires a monotonic `grantVersion` that
    // strictly exceeds the current value. revokeGrantContract reads the
    // live grant first to know what to bump.
    | "getGrant"
  >;
  gatewayConfig?: DataPortabilityGatewayConfig;
  serverOwner?: `0x${string}`;
  serverSigner?: Pick<ServerSigner, "signGrantRegistration"> &
    Partial<Pick<ServerSigner, "signGrantRevocation">>;
  now?: () => Date;
}

export interface PersonalServerConfigApiDeps {
  auth: Pick<PersonalServerApiAuthPort, "authorizeOwner">;
  readConfig(): Promise<unknown>;
  writeConfig(config: unknown): Promise<void>;
}

export interface PersonalServerOauthTokenApiDeps {
  tokenStore: OAuthTokenStorePort;
  controlPlaneSecret?: string;
  deviceSessions?: OAuthDeviceSessionLookup;
  randomToken(): string;
  now?: () => Date;
  safeCompare?: (left: string, right: string) => boolean;
}

export interface PersonalServerApiDispatchOptions {
  basePath?: string;
  /**
   * In-process only, never set from an HTTP request. A same-process caller
   * that answers a read for itself (the MCP read client) states how the
   * handler treats that read. Absent, the handler behaves as it does for HTTP.
   */
  inProcess?: PersonalServerInProcessRead;
  /**
   * In-process only, never set from an HTTP request. The MCP read client
   * sets it: its grant listings and reads serve a live installed head whose
   * collection is not proven complete (`dataStatus: "incomplete"`), as the
   * owner's own inspection does. Grant, scope and payment checks are
   * unchanged; a scope whose first load is still running is not served.
   */
  includeIncomplete?: boolean;
}

/** A read the handler served, in the terms a fulfilment report needs. */
export interface PersonalServerServedRead {
  scope: string;
  builder: string;
  grantId: string;
  fileId?: string;
  logId: string;
  ipAddress: string;
  servedAt: string;
  userAgent: string;
}

export interface PersonalServerInProcessRead {
  /** Selections of an in-process bounded read that are absent from its URL. */
  paymentQuery?: string;
  /** Ask the auth port for a metadata read: grant policy applies, nothing is charged. */
  metadataOnly?: boolean;
  /** Write the grant-gated access-log line. Defaults to true. */
  logAccess?: boolean;
  /**
   * Receives the served read in place of the HTTP fulfilment report. The
   * caller decides whether the read completes a scope.
   */
  onServed: (served: PersonalServerServedRead) => void;
  /**
   * Checks the body the handler is about to serve, before the read is charged
   * or logged. Throwing refuses the read: nothing is charged, logged or served.
   * `fromStreamView` says whether the body came from a stream view, and
   * `version` which one, when it is registered.
   */
  validateBody?: (
    body: unknown,
    served: { fromStreamView: boolean; version?: number },
  ) => Promise<void>;
  /**
   * Runs once the grant is checked and before the stream view is read into
   * memory. Throwing refuses the read.
   */
  beforeBody?: () => Promise<void>;
  /**
   * Receives the legacy file a raw read selected, before the read is charged.
   * The bytes served are that file's, so its identity is the one to report.
   */
  onRawSelected?: (selected: { fileId?: string; collectedAt: string }) => void;
}

type JsonStatus =
  | 200
  | 201
  | 400
  | 401
  | 403
  | 404
  | 405
  | 409
  | 410
  | 413
  | 429
  | 500
  | 501
  | 502
  | 503;

function jsonResponse(body: unknown, init?: ResponseInit): Response {
  const headers = new Headers(init?.headers);
  headers.set("Content-Type", "application/json");
  return new Response(JSON.stringify(body), { ...init, headers });
}

// X402 spec convention: payment responses are JSON, base64-encoded into a
// single header value. Returns undefined on encode failure so callers can
// just omit the header rather than fail the read. Uses btoa + TextEncoder
// to stay portable across Node and web runtimes.
function encodePaymentResponseHeader(body: unknown): string | undefined {
  try {
    const json = JSON.stringify(body ?? null);
    const bytes = new TextEncoder().encode(json);
    let binary = "";
    for (const b of bytes) binary += String.fromCharCode(b);
    return btoa(binary);
  } catch {
    return undefined;
  }
}

function contractResponse(result: ContractResult): Response {
  return jsonResponse(result.body, { status: result.status });
}

/**
 * Runs after the write committed, so a failure here must not fail the
 * write: it is logged and the response lists no superseded versions.
 */
async function supersedeAfterCommit(
  deps: PersonalServerDataApiDeps,
  scope: string,
  committedAt: string,
): Promise<SupersedeResult> {
  try {
    const result = await supersedeLegacyVersions(
      deps.storage,
      scope,
      committedAt,
    );
    if (result.superseded.length > 0) {
      deps.logger?.info?.(
        { scope, committedAt, superseded: result.superseded },
        "Deleted legacy-form versions superseded by a PDPP write",
      );
    }
    if (result.refused) {
      deps.logger?.info?.(
        { scope, committedAt, refused: result.refused },
        "Kept legacy-form versions; superseding was refused",
      );
    }
    return result;
  } catch (err) {
    deps.logger?.warn?.(
      {
        scope,
        committedAt,
        error: err instanceof Error ? err.message : String(err),
      },
      "Superseding legacy-form versions failed; the write is stored",
    );
    return { superseded: [], refused: "superseding failed" };
  }
}

function contractErrorResponse(
  err: DataContractError,
  notes?: OwnerNotes,
): Response {
  return jsonResponse(withOwnerBody(err.body, notes), {
    status: err.status,
    headers: ownerNoteHeaders(notes),
  });
}

/** What only the owner is told when the existing path answers a stream read. */
function ownerNoteHeaders(
  notes: OwnerNotes | undefined,
): Record<string, string> {
  const headers: Record<string, string> = {};
  if (notes?.withheld?.length) {
    headers["X-Stream-Sync-Withheld"] = withheldReasons(notes.withheld);
  }
  if (notes?.pending) {
    headers["X-Stream-Sync-Pending"] = String(notes.pending.runs);
  }
  if (notes?.awaitingImport) {
    headers["X-Stream-Sync-Awaiting-Import"] = String(
      notes.awaitingImport.runs,
    );
  }
  if (notes?.notReflected) {
    headers["X-Stream-Sync-Not-Reflected"] = String(notes.notReflected.streams);
  }
  return headers;
}

function withOwnerBody<T extends object>(
  body: T,
  notes: OwnerNotes | undefined,
): T | (T & { withheld: readonly WithheldRun[] }) {
  return notes?.withheld?.length ? { ...body, withheld: notes.withheld } : body;
}

function protocolErrorResponse(err: ProtocolError): Response {
  return jsonResponse(err.toJSON(), { status: err.code });
}

function errorResponse(
  status: JsonStatus,
  errorCode: string,
  message: string,
  notes?: OwnerNotes,
): Response {
  return jsonResponse(
    withOwnerBody(
      {
        error: {
          code: status,
          errorCode,
          message,
        },
      },
      notes,
    ),
    { status, headers: ownerNoteHeaders(notes) },
  );
}

type AccountMode = ReturnType<StorageModeRead["read"]>;

function legacyMutationRefusal(mode: AccountMode): Response | undefined {
  if (mode === "unknown") return accountModeUnknownResponse();
  if (mode === "switched") return updateRequiredResponse();
  return undefined;
}

const readAbortedBody = () => ({
  error: {
    code: 503,
    errorCode: "READ_ABORTED",
    message: "This read ended before payment",
  },
});

/** The response for a stream-sync decision that serves nothing; `null` otherwise. */
function streamSyncRefusal(decision: StreamedReadDecision): Response | null {
  switch (decision.kind) {
    case "read_aborted":
      return jsonResponse(readAbortedBody(), { status: 503 });
    case "read_not_registered":
      return jsonResponse(
        {
          error: {
            code: 503,
            errorCode: "READ_NOT_REGISTERED",
            message: "This data has not been registered; retry the read",
          },
        },
        { status: 503, headers: { "Retry-After": "5" } },
      );
    case "invalid_binding":
      return errorResponse(
        503,
        "INVALID_BINDING",
        "This legacy scope has no required stream",
      );
    case "unavailable":
      return decision.reason === "connection_not_found"
        ? errorResponse(
            404,
            "CONNECTION_NOT_FOUND",
            "No connection of this name's connector matches the connection parameter",
            decision,
          )
        : null;
    case "key_mismatch":
      return errorResponse(
        503,
        "KEY_MISMATCH",
        "This data was written with another owner key and cannot be read here",
      );
    case "cursor_stale":
      return errorResponse(
        409,
        "CURSOR_STALE",
        "The cursor names a version this server no longer holds; read again without it",
      );
    case "busy":
      return jsonResponse(
        {
          error: {
            code: 503,
            errorCode: "STREAM_SYNC_READ_BUSY",
            message: "This data is changing; read again shortly",
          },
        },
        {
          status: 503,
          headers: { "Retry-After": String(decision.retryAfterSeconds) },
        },
      );
    case "invalid_cursor":
      return errorResponse(400, "INVALID_CURSOR", "cursor is not valid");
    case "invalid_connection":
      return errorResponse(
        400,
        "INVALID_CONNECTION",
        "connection must be empty or 16 lowercase hex characters",
      );
    case "incomplete":
      // The flag-off refusal (`legacyViewRefusalResponse`), with the rows named.
      return jsonResponse(
        {
          error: "CANONICAL_VIEW_UNAVAILABLE",
          message:
            "The latest data for this scope cannot be served from the owner's connector records (canonical_view_incomplete).",
          status: "incomplete",
          reason: "canonical_view_incomplete",
          diagnostics: decision.diagnostics,
        },
        { status: 503 },
      );
    case "too_large":
      return errorResponse(
        503,
        "TOO_LARGE",
        "This legacy view is larger than this server can build; read its streams instead",
      );
    default:
      return null;
  }
}

/**
 * An in-process stream read is checked against the body it will serve. The
 * view is read in full first, so the check and the served bytes are one body.
 * Without a check the stream passes through unchanged.
 */
async function validateStreamBody<
  D extends Extract<ReadDecision, { kind: "view" }>,
>(decision: D, inProcess: PersonalServerInProcessRead | undefined): Promise<D> {
  if (!inProcess?.validateBody) return decision;
  const text = await new Response(decision.body).text();
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new ProtocolError(
      422,
      "NOT_BLOCK_READABLE",
      "The stream view has no JSON body to read as blocks.",
    );
  }
  await inProcess.validateBody(body, {
    fromStreamView: true,
    version: decision.served?.version,
  });
  return { ...decision, body: new Response(text).body as D["body"] };
}

/** `work`, or a rejection as soon as `signal` is aborted. */
async function untilAborted<T>(
  work: Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  let stop = () => {};
  const aborted = new Promise<never>((_, reject) => {
    stop = () => reject(signal.reason);
  });
  if (signal.aborted) stop();
  else signal.addEventListener("abort", stop, { once: true });
  try {
    return await Promise.race([work, aborted]);
  } finally {
    signal.removeEventListener("abort", stop);
  }
}

/**
 * The body, with its source told to stop when the request is aborted. A
 * response body reaches its source only when its consumer cancels it, and a
 * consumer that has gone away (an aborted fetch, a closed page) may never do
 * so; the abort signal is the one thing it leaves behind.
 */
function cancelOnAbort(
  body: ReadableStream<Uint8Array>,
  signal: AbortSignal,
  authorizeDelivery?: () => Promise<void>,
): ReadableStream<Uint8Array> {
  const reader = body.getReader();
  const stop = () => {
    reader.cancel(signal.reason).catch(() => undefined);
  };
  if (signal.aborted) stop();
  else signal.addEventListener("abort", stop, { once: true });
  return new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        try {
          const next = await reader.read();
          if (next.done) {
            signal.removeEventListener("abort", stop);
            controller.close();
          } else {
            await authorizeDelivery?.();
            signal.throwIfAborted();
            controller.enqueue(next.value);
          }
        } catch (error) {
          signal.removeEventListener("abort", stop);
          controller.error(error);
          await reader.cancel(error).catch(() => undefined);
        }
      },
      cancel(reason) {
        signal.removeEventListener("abort", stop);
        return reader.cancel(reason);
      },
      // Demand owns release. Do not authorize a queued chunk ahead of a pull.
    },
    { highWaterMark: 0 },
  );
}

/**
 * Serve a stream view: the envelope streams part by part. A charged read
 * has already paid (`paymentResponseHeader`).
 */
async function serveStreamSyncView(
  deps: PersonalServerDataApiDeps,
  request: Request,
  input: {
    scope: string;
    grantId: string | undefined;
    authResult: Awaited<
      ReturnType<PersonalServerApiAuthPort["authorizeBuilderRead"]>
    >;
    decision: Extract<StreamedReadDecision, { kind: "view" }>;
    paymentResponseHeader: string | undefined;
    authorizeDelivery?: () => Promise<void>;
    inProcess: PersonalServerInProcessRead | undefined;
  },
): Promise<Response> {
  const { authResult, decision, inProcess } = input;
  const logId = deps.createLogId?.() ?? crypto.randomUUID();
  const timestamp = (deps.now ?? (() => new Date()))().toISOString();
  const ipAddress =
    request.headers.get("x-forwarded-for") ??
    request.headers.get("x-real-ip") ??
    "unknown";
  const userAgent = request.headers.get("user-agent") ?? "unknown";
  if (inProcess?.logAccess !== false) {
    try {
      await deps.accessLogWriter.write({
        logId,
        grantId: authResult?.grantId ?? input.grantId ?? "unknown",
        builder: authResult?.builder ?? "unknown",
        action: "read",
        scope: input.scope,
        timestamp,
        ipAddress,
        userAgent,
      });
    } catch (error) {
      await decision.body.cancel();
      throw error;
    }
  }
  await input.authorizeDelivery?.();
  if (authResult?.grantId && authResult.builder) {
    const served = {
      builder: authResult.builder,
      fileId: undefined,
      grantId: authResult.grantId,
      ipAddress,
      logId,
      outcome: "served" as const,
      scope: input.scope,
      servedAt: timestamp,
      source: "api" as const,
      userAgent,
    };
    // An in-process caller decides completion itself, after any paging.
    if (inProcess) {
      inProcess.onServed({
        scope: input.scope,
        builder: authResult.builder,
        grantId: authResult.grantId,
        fileId: undefined,
        logId,
        ipAddress,
        servedAt: timestamp,
        userAgent,
      });
    } else {
      reportPersonalServerReadFulfillment(deps, served);
    }
  }
  // A projection can fail after the 200 status. The client must then see
  // the connection abort, never a complete shorter body. Chunked framing
  // also keeps @hono/node-server from reading the body ahead of the status:
  // a failure in that read-ahead would end the response with a
  // content-length of the bytes read so far, as if it were whole.
  return new Response(
    cancelOnAbort(decision.body, request.signal, input.authorizeDelivery),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Transfer-Encoding": "chunked",
        "X-Vana-Data-Source": "stream-sync",
        "X-Stream-Sync-Cursor": decision.cursor,
        // Owner only: the service attaches this to no other audience.
        ...(decision.withheld?.length
          ? { "X-Stream-Sync-Withheld": withheldReasons(decision.withheld) }
          : {}),
        // Present only while a first load is still applying parts: the body is
        // the rows applied so far, `<parts applied>/<parts>`. Owner reads only.
        ...(decision.complete === false
          ? { "X-Stream-Sync-Complete": "false" }
          : {}),
        ...(decision.partial
          ? {
              "X-Stream-Sync-Partial": `${decision.partial.partsApplied}/${decision.partial.partsTotal}`,
            }
          : {}),
        ...(input.paymentResponseHeader
          ? { "X-PAYMENT-RESPONSE": input.paymentResponseHeader }
          : {}),
      },
    },
  );
}

/** The distinct reasons of the withheld runs, for the response header. */
function withheldReasons(withheld: readonly WithheldRun[]): string {
  return [...new Set(withheld.map((w) => w.reason))].join(",");
}

function methodNotAllowed(): Response {
  return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed");
}

function notFound(): Response {
  return errorResponse(404, "NOT_FOUND", "Not found");
}

/**
 * What a 500 out of this layer must leave behind.
 *
 * These handlers run INSIDE the Hono app, so an error they catch never
 * reaches the framework's `onError` — which is the one place that used to
 * log. The result was that any unexpected fault on `/v1/data` answered a
 * bare `INTERNAL_ERROR` and left nothing in stdout, nothing in the access
 * log, and nothing for an operator to work from. Diagnosing one meant
 * patching the server.
 *
 * Deliberately no request body, no headers, no query string and no
 * authorization material: the route and method are the diagnostic value, and
 * a grant id or signed header in a log file is a credential at rest. The
 * request id is minted here when the caller did not supply one so the log
 * line and the response can always be correlated.
 */
export interface ApiErrorLogContext {
  logger?: PersonalServerApiLogger;
  /** Stable route label, e.g. `GET /v1/data/:scope`. Never the raw path. */
  route: string;
  /** Correlates the log line with the response. Minted if absent. */
  requestId?: string;
  /** Non-secret route parameters worth having in the line (e.g. scope). */
  detail?: Record<string, string | undefined>;
}

async function withApiErrors(
  handler: () => Promise<Response> | Response,
  context?: ApiErrorLogContext,
): Promise<Response> {
  try {
    const response = await handler();
    // A handled 4xx that means "the index and the disk disagree" is an
    // operator-facing fault even though it is not a 500 — log it once, here,
    // rather than at the contract that cannot see the route.
    if (response.status === 404 && context) {
      await logMissingDataFile(response, context);
    }
    return response;
  } catch (err) {
    if (err instanceof ProtocolError) {
      return protocolErrorResponse(err);
    }
    // A durable step refused by the legacy-write seal (the account switched,
    // or its mode is not known) after the route's early check passed. The
    // answer is the same 426 or 503 the early check gives, never a 500.
    if (err instanceof LegacyWriteRefusedError) {
      return err.response;
    }
    if (context) {
      context.logger?.error?.(
        {
          route: context.route,
          requestId: context.requestId ?? crypto.randomUUID(),
          errorCode: "INTERNAL_ERROR",
          ...stripUndefined(context.detail),
          err: describeError(err),
        },
        "Unhandled error in personal server API",
      );
    }
    return errorResponse(500, "INTERNAL_ERROR", "Internal server error");
  }
}

/**
 * The `DATA_FILE_MISSING` 404 the read contract produces, logged at the one
 * layer that knows which route served it. Peeks at a clone so the response
 * body stays readable by the caller.
 */
async function logMissingDataFile(
  response: Response,
  context: ApiErrorLogContext,
): Promise<void> {
  if (!context.logger?.error) return;
  try {
    const body: unknown = await response.clone().json();
    if (
      typeof body !== "object" ||
      body === null ||
      (body as { error?: unknown }).error !== "DATA_FILE_MISSING"
    ) {
      return;
    }
    context.logger.error(
      {
        route: context.route,
        requestId: context.requestId ?? crypto.randomUUID(),
        errorCode: "DATA_FILE_MISSING",
        ...stripUndefined(context.detail),
      },
      "Indexed data file is missing on disk",
    );
  } catch {
    // A diagnostic log must not change the response sent to the caller.
  }
}

/**
 * An error rendered for a log line — name, message and stack only. Never the
 * whole object: a thrown error can carry a request, a config or a token on an
 * arbitrary property, and a structured logger would serialize all of it.
 */
function describeError(err: unknown): Record<string, unknown> {
  if (err instanceof Error) {
    return {
      name: err.name,
      message: err.message,
      ...("code" in err && { code: (err as { code?: unknown }).code }),
      stack: err.stack,
    };
  }
  return { message: String(err) };
}

function stripUndefined(
  detail: Record<string, string | undefined> | undefined,
): Record<string, string> {
  if (!detail) return {};
  return Object.fromEntries(
    Object.entries(detail).filter(
      (pair): pair is [string, string] => pair[1] !== undefined,
    ),
  );
}

function normalizeLimit(value: string | null, fallback: number): number {
  if (value === null) return fallback;
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : fallback;
}

function stripBasePath(pathname: string, basePath: string | undefined): string {
  if (!basePath || basePath === "/") return pathname;
  if (pathname === basePath) return "/";
  if (pathname.startsWith(`${basePath}/`)) {
    return pathname.slice(basePath.length);
  }
  return pathname;
}

function decodePathPart(value: string | undefined): string {
  return decodeURIComponent(value ?? "");
}

/**
 * The grant the caller nominates for a read: `?grantId=` or the
 * `x-ps-grant-id` header, the SDK's shape on every read route. Exported so
 * the derivatives status route authorizes with exactly the same inputs as
 * a data read — a credential that reads /v1/data/<scope> must not be
 * refused by /v1/derivatives/status.
 */
export function selectedGrantId(
  request: Request,
  url: URL,
): string | undefined {
  return (
    url.searchParams.get("grantId") ??
    request.headers.get("x-ps-grant-id") ??
    undefined
  );
}

function listAuthCovers(
  listAuth: PersonalServerListAuthResult,
  scope: string,
): boolean {
  return (
    !isSystemScope(scope) &&
    scopeCoveredByGrant(scope, [...listAuth.grantedScopes])
  );
}

/** The part of some grant entries (`null`: the owner's all) under a prefix. */
function scopesWithin(
  entries: readonly string[] | null,
  prefix: string,
): readonly string[] | null {
  if (!prefix.endsWith(".")) return entries;
  return (entries ?? ["*"]).flatMap((entry) => {
    const own = entry === "*" ? "" : entry.replace(/\.\*$/, ".");
    if (entry.startsWith(prefix)) return [entry];
    return (entry === "*" || own !== entry) && prefix.startsWith(own)
      ? [`${prefix}*`]
      : [];
  });
}

/**
 * Whether the app reading is the data owner's own app, which is exempt from
 * the read fee. `false` when no Account authority is configured or the read
 * is owner-signalled; a `Response` (503) when eligibility cannot be
 * verified, so a read is never served free on missing evidence.
 */
async function ownAppReadStatus(
  deps: PersonalServerDataApiDeps,
  authResult: Awaited<
    ReturnType<PersonalServerApiAuthPort["authorizeBuilderRead"]>
  >,
): Promise<boolean | Response> {
  const isOwnerSignal =
    authResult?.grantId === "owner" || authResult?.grantId === "policy-bypass";
  const builder = authResult?.builder;
  if (
    !deps.paymentEnabled ||
    isOwnerSignal ||
    !authResult?.grantId ||
    !builder ||
    !deps.ownAppAccountUrl
  ) {
    return false;
  }
  const unavailable = () =>
    errorResponse(
      503,
      "OWN_APP_ELIGIBILITY_UNAVAILABLE",
      "Own-app fee eligibility could not be verified",
    );
  if (!deps.serverOwner || !deps.gatewayConfig) return unavailable();
  try {
    return await isOwnAppRead({
      accountUrl: deps.ownAppAccountUrl,
      appAddress: builder,
      dataOwner: deps.serverOwner,
      chainId: deps.gatewayConfig.chainId,
    });
  } catch {
    return unavailable();
  }
}

type ReadPaymentGateway = Pick<GatewayClient, "getGrant"> &
  Partial<Pick<GatewayClient, "getServer">>;

function assertPaidReadsAllowed(
  deps: Pick<PersonalServerDataApiDeps, "cloudStorageOff">,
): void {
  if (deps.cloudStorageOff?.()) throw new CloudStorageOffError();
}

/** What a charged builder read pays with; see `readCharge`. */
interface ReadCharge {
  grantId: string;
  builder: `0x${string}`;
  gateway: ReadPaymentGateway;
  gatewayConfig: DataPortabilityGatewayConfig;
  gatewayUrl: string;
}

/**
 * Whether a read is charged, and with what. Owner-exempt reads (the grantId
 * sentinels "owner" / "policy-bypass") are never charged: there is no
 * payable op to attach the payment to. The grantId paid against is the one
 * verifyDataReadPolicy resolved from the Web3Signed payload (authoritative
 * source), not the URL / header hint, which may be absent when the payload
 * carries it. `null` = served free.
 */
function readCharge(
  deps: PersonalServerDataApiDeps,
  scope: string,
  authResult: Awaited<
    ReturnType<PersonalServerApiAuthPort["authorizeBuilderRead"]>
  >,
  ownAppRead: boolean,
): ReadCharge | null {
  const isOwnerSignal =
    authResult?.grantId === "owner" || authResult?.grantId === "policy-bypass";
  const builder = authResult?.builder;
  const resolvedGrantId =
    !isOwnerSignal && authResult?.grantId ? authResult.grantId : undefined;
  const willCharge = Boolean(
    deps.paymentEnabled &&
    !isOwnerSignal &&
    !ownAppRead &&
    typeof builder === "string" &&
    builder.startsWith("0x") &&
    resolvedGrantId &&
    deps.gateway &&
    deps.gatewayConfig &&
    deps.gatewayUrl,
  );
  // Diagnostic: makes it explicit why a read is/isn't charged. x402 has
  // many "served free" branches (owner read, payment disabled, missing
  // gateway deps); this surfaces the deciding inputs.
  //
  // Routing: when a logger is wired (the Node server always provides one),
  // log the full detail through it at debug level so the operator's level
  // controls + redaction apply and access metadata (scope/grantId/builder)
  // doesn't unconditionally hit stdout. The browser PS-Lite runtime wires
  // no logger; there we fall back to console but log ONLY the non-identifying
  // decision booleans — never scope/grantId/builder.
  if (deps.logger?.debug) {
    deps.logger.debug(
      {
        scope,
        grantId: authResult?.grantId,
        isOwnerSignal,
        builder,
        resolvedGrantId,
        paymentEnabled: Boolean(deps.paymentEnabled),
        hasGateway: Boolean(deps.gateway),
        hasGatewayConfig: Boolean(deps.gatewayConfig),
        hasGatewayUrl: Boolean(deps.gatewayUrl),
        willCharge,
      },
      "[x402-gate] read",
    );
  } else {
    console.info("[x402-gate] read", {
      isOwnerSignal,
      paymentEnabled: Boolean(deps.paymentEnabled),
      hasGateway: Boolean(deps.gateway),
      hasGatewayConfig: Boolean(deps.gatewayConfig),
      hasGatewayUrl: Boolean(deps.gatewayUrl),
      willCharge,
    });
  }
  if (
    !willCharge ||
    !resolvedGrantId ||
    !deps.gateway ||
    !deps.gatewayConfig ||
    !deps.gatewayUrl
  ) {
    return null;
  }
  return {
    grantId: resolvedGrantId,
    builder: builder as `0x${string}`,
    gateway: deps.gateway,
    gatewayConfig: deps.gatewayConfig,
    gatewayUrl: deps.gatewayUrl,
  };
}

/**
 * The X402 step of a charged read: a response to return instead of the
 * body (a fresh 402 challenge, or the gateway's error relayed verbatim so
 * the builder can dispatch on it), or the X-PAYMENT-RESPONSE value to send
 * with the body once the gateway accepted the payment.
 */
async function payForRead(
  deps: PersonalServerDataApiDeps,
  request: Request,
  charge: ReadCharge,
  read: Pick<
    X402CycleInput,
    | "scope"
    | "fileIdParam"
    | "atParam"
    | "servedEntry"
    | "authorizeDelivery"
    | "finalizedView"
    | "paymentQuery"
  >,
  inProcess?: PersonalServerInProcessRead,
): Promise<
  | { kind: "refused"; response: Response }
  | { kind: "paid"; paymentResponseHeader: string | undefined }
> {
  const x402Result = await handleX402Cycle({
    deps,
    request,
    ...read,
    ...charge,
  });
  if (x402Result.kind === "challenge") {
    return {
      kind: "refused",
      response: inProcess
        ? protocolErrorResponse(
            new ProtocolError(
              402,
              "PAYMENT_REQUIRED",
              "Payment required for this read",
              { challenge: x402Result.body },
            ),
          )
        : jsonResponse(x402Result.body, { status: 402 }),
    };
  }
  if (x402Result.kind === "gateway-error") {
    return {
      kind: "refused",
      response: jsonResponse(x402Result.body, { status: x402Result.status }),
    };
  }
  // The gateway's success body goes back to the builder in
  // X-PAYMENT-RESPONSE (canonical X402 convention) so callers can see
  // breakdown / paidAt / paymentNonce without a second gateway round-trip.
  return {
    kind: "paid",
    paymentResponseHeader: encodePaymentResponseHeader(x402Result.payResponse),
  };
}

export interface X402CycleInput {
  deps: PersonalServerDataApiDeps;
  request: Request;
  scope: string;
  fileIdParam?: string;
  atParam?: string;
  /**
   * The registered data point version the served body comes from, when it
   * is not the stored entry of `scope`: a stream view serves a stream head.
   */
  servedEntry?: { scope: string; version: number };
  authorizeDelivery?: () => Promise<void>;
  /** A payment for this view must echo the original read and challenge. */
  finalizedView?: string;
  paymentQuery?: string;
  grantId: string;
  builder: `0x${string}`;
  gateway: ReadPaymentGateway;
  gatewayConfig: DataPortabilityGatewayConfig;
  gatewayUrl: string;
}

export type X402CycleResult =
  | { kind: "ok"; payResponse: unknown }
  | { kind: "challenge"; body: X402Challenge }
  | { kind: "gateway-error"; status: number; body: unknown };

/**
 * Run the X402 dispatch for one read:
 *
 *   X-PAYMENT absent / malformed / fails local validation
 *     → challenge: fresh 402 with current fee + accessRecord
 *   X-PAYMENT valid, forward to gateway succeeds
 *     → ok: caller proceeds to read the data
 *   X-PAYMENT valid, gateway returns 4xx/5xx
 *     → gateway-error: preserve the gateway's error fields with safe diagnostics so the builder
 *       can dispatch (insufficient balance vs. replay vs. race etc.)
 *
 * The gateway POST goes through `fetch` directly (not `gateway.payForOperation`)
 * because the SDK client throws plain Errors and loses the body — which is
 * exactly what we need to distinguish gateway 402 (insufficient balance) from
 * 409 (replay) from 400 (amount mismatch).
 */
export async function handleX402Cycle(
  input: X402CycleInput,
): Promise<X402CycleResult> {
  const { deps, gateway, gatewayConfig, gatewayUrl, builder, scope } = input;
  assertPaidReadsAllowed(deps);
  // The gateway lowercases opId before EIP-712 recovery — we must do the
  // same in the challenge so the builder signs over the canonical form.
  const opIdLower = input.grantId.toLowerCase() as `0x${string}`;

  // Live grant — re-fetched every cycle. The fee.totalDue is a snapshot
  // (SDK comment: "clients shouldn't cache"); paymentStatus may have just
  // flipped if a concurrent payer paid the registration fee.
  const grant = await gateway.getGrant(opIdLower);
  const headerValue = input.request.headers.get("x-payment");
  const boundView = input.finalizedView;
  const refusedPayment = (
    status: number,
    code: string,
    message: string,
  ): X402CycleResult => ({
    kind: "gateway-error",
    status,
    body: { error: { code: status, errorCode: code, message } },
  });
  const changedPayment = () =>
    refusedPayment(
      409,
      "PAID_READ_CHANGED",
      "The payment does not authorize this exact read",
    );
  const unknownPayment = () =>
    refusedPayment(
      503,
      "PAYMENT_STATUS_UNKNOWN",
      "The payment receipt could not be confirmed",
    );
  if (!grant) {
    if (boundView && headerValue !== null) return changedPayment();
    return {
      kind: "challenge",
      body: {
        x402Version: 1,
        error: "PAYMENT_REQUIRED",
        accepts: [],
      } as unknown as X402Challenge,
    };
  }

  // Bind the accessRecord to the entry being served, if it exists and has
  // been registered with DPv2 yet. Paid database views supply the log
  // identity whose accepted fold the resolver checked before selecting it.
  const entryRow = input.servedEntry
    ? undefined
    : deps.storage.findEntry({
        scope,
        fileId: input.fileIdParam,
        at: input.atParam,
      });
  const entryForChallenge = input.servedEntry
    ? {
        dataPointId: deps.serverOwner
          ? computeDataPointId(deps.serverOwner, input.servedEntry.scope)
          : null,
        scope: input.servedEntry.scope,
        version: input.servedEntry.version,
      }
    : entryRow
      ? {
          dataPointId: entryRow.dataPointId as `0x${string}` | null,
          scope,
          version: entryRow.version,
        }
      : undefined;

  const terms = resolvePaymentTerms({
    grant,
    serverOwner: deps.serverOwner,
    entry: entryForChallenge,
  });
  if (terms.accessRecord && !deps.serverAddress) {
    throw new ServerNotConfiguredError({
      reason: "A server address is required for payment access records",
    });
  }
  // The registry signature authenticates recordId against the physical
  // slot. Gateway can open the logical scope and grant commitment without
  // knowing this server's finalized view, query, or grant projection.
  const readBinding = boundView
    ? {
        scope,
        grantVersion: grant.grantVersion,
        viewDigest: await sha256Hex(
          canonicalJsonBytes([
            deps.serverOwner?.toLowerCase() ?? null,
            gatewayConfig.chainId,
            builder.toLowerCase(),
            dataReadGrantRevision(grant),
            boundView,
            new URL(input.request.url).search,
            input.paymentQuery ?? null,
          ]),
        ),
      }
    : undefined;
  const paymentRecordId = async (
    salt: string,
    asset: string,
    amount: string,
    paymentNonce: string,
    binding: NonNullable<typeof readBinding>,
  ): Promise<`0x${string}`> => {
    const digest = await sha256Hex(
      canonicalJsonBytes([
        "ps-finalized-paid-read-v1",
        salt,
        binding.scope,
        opIdLower,
        binding.grantVersion,
        asset.toLowerCase(),
        amount,
        paymentNonce,
        binding.viewDigest,
      ]),
    );
    return `0x${salt}${digest.slice(2, 34)}`;
  };
  async function buildFreshChallenge(): Promise<X402Challenge> {
    const nonce = boundView
      ? (deps.generatePaymentNonce ?? nextPaymentNonce)()
      : undefined;
    const recordId =
      nonce === undefined || !readBinding
        ? undefined
        : await paymentRecordId(
            (deps.generateRecordId ?? generateRecordId)().slice(2, 34),
            terms.asset,
            terms.amount,
            nonce.toString(),
            readBinding,
          );
    await input.authorizeDelivery?.();
    return buildChallenge({
      builder,
      grantId: opIdLower,
      terms,
      network: deps.network ?? `vana:${gatewayConfig.chainId}`,
      gatewayConfig,
      serverSigner: deps.serverSigner,
      readBinding,
      generateNonce:
        nonce === undefined ? deps.generatePaymentNonce : () => nonce,
      generateRecordIdFn:
        recordId === undefined ? deps.generateRecordId : () => recordId,
      now: deps.now,
    });
  }

  const parsed = parsePaymentHeader(headerValue);
  if (!parsed) {
    if (boundView && headerValue !== null) return changedPayment();
    return { kind: "challenge", body: await buildFreshChallenge() };
  }

  if (!deps.serverAddress) {
    // Can't validate accessRecord recovery without our own address; fail
    // closed by reissuing a challenge.
    deps.logger?.error?.(
      { scope, grantId: opIdLower },
      "X402 enabled but serverAddress is not configured — cannot verify accessRecord",
    );
    return { kind: "challenge", body: await buildFreshChallenge() };
  }

  let verificationTerms = terms;
  if (readBinding) {
    const access = parsed.payload.accessRecord;
    const { asset, amount, paymentNonce } = parsed.payload.message;
    if (
      !access?.readBinding ||
      !terms.accessRecord ||
      access.readBinding.scope !== readBinding.scope ||
      access.readBinding.grantVersion !== readBinding.grantVersion ||
      access.readBinding.viewDigest !== readBinding.viewDigest ||
      access.recordId.toLowerCase() !==
        (await paymentRecordId(
          access.recordId.slice(2, 34).toLowerCase(),
          asset,
          amount,
          paymentNonce,
          readBinding,
        ))
    )
      return changedPayment();
    // The original signed challenge also binds its fee. The Gateway alone
    // decides whether this exact amount can debit or retrieves its receipt.
    verificationTerms = { ...terms, asset, amount };
  }
  const verify = await verifyPayment({
    builder,
    grantId: opIdLower,
    terms: verificationTerms,
    serverAddress: deps.serverAddress,
    gatewayConfig,
    payment: parsed,
    ...(readBinding && {
      isTrustedReceiptIssuer: async (address) => {
        const issuer = await gateway.getServer?.(address);
        return (
          issuer?.revokedAt === null &&
          issuer.serverAddress.toLowerCase() === address.toLowerCase() &&
          issuer.ownerAddress.toLowerCase() === deps.serverOwner?.toLowerCase()
        );
      },
    }),
  });
  if (!verify.ok) {
    if (boundView) return changedPayment();
    deps.logger?.info?.(
      { scope, grantId: opIdLower, reason: verify.reason },
      "X402 payment verification failed; reissuing challenge",
    );
    return { kind: "challenge", body: await buildFreshChallenge() };
  }

  // Forward to gateway via direct fetch (preserves error body). The SDK
  // client wraps the same endpoint but throws away the structured response
  // on non-2xx, which is exactly the info we need to distinguish gateway
  // 402 (insufficient balance) from 409 (replay / race) from 400 (mismatch).
  const doFetch = deps.paymentFetch ?? fetch;
  const body: Record<string, unknown> = {
    payerAddress: verify.payment.payload.message.payerAddress,
    opType: verify.payment.payload.message.opType,
    opId: verify.payment.payload.message.opId,
    asset: verify.payment.payload.message.asset,
    amount: verify.payment.payload.message.amount,
    paymentNonce: verify.payment.payload.message.paymentNonce,
  };
  if (verify.payment.payload.accessRecord) {
    body["accessRecord"] = verify.payment.payload.accessRecord;
  }
  await input.authorizeDelivery?.();
  // Own the final cancellation gate here, after every asynchronous read,
  // projection and signature check and immediately before sending payment.
  if (input.request.signal.aborted) {
    return {
      kind: "gateway-error",
      status: 503,
      body: readAbortedBody(),
    };
  }
  // The owner may have turned storage off while the checks above ran.
  assertPaidReadsAllowed(deps);
  let gatewayRes: Response;
  try {
    gatewayRes = await doFetch(
      `${gatewayUrl.replace(/\/+$/, "")}/v1/escrow/pay`,
      {
        method: "POST",
        signal: input.request.signal,
        headers: {
          "Content-Type": "application/json",
          Authorization: `Web3Signed ${verify.payment.payload.signature}`,
        },
        body: JSON.stringify(body),
      },
    );
  } catch (err) {
    deps.logger?.error?.(
      {
        scope,
        grantId: opIdLower,
        error: (err as Error).message,
      },
      "X402 gateway forward threw",
    );
    if (boundView) return unknownPayment();
    return { kind: "challenge", body: await buildFreshChallenge() };
  }

  if (gatewayRes.ok) {
    // Preserve the gateway's structured success body so the request
    // handler can echo it back via the X-PAYMENT-RESPONSE header (canonical
    // X402 convention). Empty/malformed body → propagate as null; the
    // header still gets set so builders can tell payment succeeded.
    let payResponseBody: unknown = null;
    try {
      payResponseBody = await gatewayRes.json();
    } catch {
      // Body unreadable but status was 2xx — treat as success with no payload.
    }
    if (boundView && payResponseBody === null) return unknownPayment();
    return { kind: "ok", payResponse: payResponseBody };
  }

  // Read the gateway's structured error body if there is one.
  let errorBody: unknown;
  try {
    errorBody = await gatewayRes.json();
  } catch {
    errorBody = { error: gatewayRes.statusText };
  }

  const reasonCode = gatewayPaymentReasonCode(errorBody);
  deps.logger?.info?.(
    { scope, grantId: opIdLower, status: gatewayRes.status, reasonCode },
    "Gateway rejected X-PAYMENT",
  );

  // 409 (replay or race) and 400 (amount mismatch / shape error) are
  // recoverable with a fresh challenge — the builder re-signs with the
  // new state and retries. 402 (insufficient balance) retains its error fields
  // because the builder needs to fix their escrow, not their signature.
  // 5xx is treated like 402-relayed since the personal server can't
  // distinguish "transient" from "permanent" without more info.
  if (!boundView && (gatewayRes.status === 409 || gatewayRes.status === 400)) {
    return {
      kind: "challenge",
      body: {
        ...(await buildFreshChallenge()),
        gatewayStatus: gatewayRes.status,
        gatewayReasonCode: reasonCode,
      },
    };
  }
  return {
    kind: "gateway-error",
    status: gatewayRes.status,
    body: {
      ...(errorBody && typeof errorBody === "object" ? errorBody : {}),
      gatewayStatus: gatewayRes.status,
      gatewayReasonCode: reasonCode,
    },
  };
}

const pendingIngestStamps = new WeakMap<
  DataStoragePort,
  Map<string, Set<number>>
>();

function reserveIngestStamp(
  now: () => Date,
  storage: DataStoragePort,
  scope: string,
): { collectedAt: string; release(): void } | undefined {
  // Bound allocation to 60 millisecond slots per scope, anchored to wall time.
  // Failed requests release their slot; neither failures nor other scopes
  // advance this scope's clock. The durable head protects restart/clock rollback.
  const wall = now().getTime();
  const latest = Date.parse(storage.findEntry({ scope })?.collectedAt ?? "");
  let scopes = pendingIngestStamps.get(storage);
  const pending = scopes?.get(scope) ?? new Set<number>();
  for (let stamp = wall; stamp < wall + 60; stamp += 1) {
    if ((Number.isFinite(latest) && stamp <= latest) || pending.has(stamp)) {
      continue;
    }
    if (!scopes) {
      scopes = new Map();
      pendingIngestStamps.set(storage, scopes);
    }
    scopes.set(scope, pending);
    pending.add(stamp);
    const reservations = scopes;
    return {
      collectedAt: new Date(stamp).toISOString(),
      release() {
        pending.delete(stamp);
        if (pending.size === 0) reservations.delete(scope);
      },
    };
  }
  return undefined;
}

function parseLegacyPrecondition(
  request: Request,
): LegacyPrecondition | Response | undefined {
  const none = request.headers.get("if-none-match");
  const match = request.headers.get("if-match");
  if (none !== null && match !== null) {
    return errorResponse(
      400,
      "INVALID_PRECONDITION",
      "Supply only one precondition",
    );
  }
  if (none !== null) {
    return none === "*"
      ? { kind: "none" }
      : errorResponse(400, "INVALID_PRECONDITION", "If-None-Match must be *");
  }
  if (match !== null) {
    const parsed = /^"([1-9]\d*)"$/.exec(match);
    const version = parsed ? Number(parsed[1]) : NaN;
    return Number.isSafeInteger(version)
      ? { kind: "match", version }
      : errorResponse(
          400,
          "INVALID_PRECONDITION",
          "If-Match must be a quoted positive version",
        );
  }
  return undefined;
}

function parseProducerHeader(
  request: Request,
): { producer?: LegacyProducer; encodedProvenance?: string } | Response {
  const producer = request.headers.get("vana-producer");
  const encodedProvenance =
    request.headers.get("vana-producer-provenance") ?? undefined;
  if (producer === null && !encodedProvenance) return {};
  if (producer !== "pdpp-projector" && producer !== "pdpp-import-projection") {
    return errorResponse(
      400,
      "INVALID_PRODUCER",
      "Vana-Producer is unrecognized or missing",
    );
  }
  if (
    encodedProvenance &&
    (encodedProvenance.length > 8192 ||
      !/^[A-Za-z0-9_-]+$/.test(encodedProvenance))
  ) {
    return errorResponse(
      400,
      "INVALID_PROVENANCE",
      "Vana-Producer-Provenance is malformed",
    );
  }
  return { producer, encodedProvenance };
}

async function parseProducerProvenance(
  encoded: string | undefined,
  body: Record<string, unknown>,
): Promise<LegacyProducerProvenance | Response | undefined> {
  if (!encoded) return undefined;
  try {
    const value = JSON.parse(
      decodeBase64UrlUtf8(encoded),
    ) as LegacyProducerProvenance;
    if (
      !value ||
      typeof value !== "object" ||
      typeof value.projector_version !== "string" ||
      !value.projector_version ||
      typeof value.declaration_digest !== "string" ||
      !value.declaration_digest ||
      !Array.isArray(value.inputs) ||
      !value.inputs.every(
        (input) =>
          input &&
          typeof input.stream === "string" &&
          input.stream &&
          typeof input.changes_since_token === "string" &&
          input.changes_since_token,
      ) ||
      typeof value.payload_sha256 !== "string" ||
      !/^(?:0x)?[0-9a-fA-F]{64}$/.test(value.payload_sha256)
    ) {
      return errorResponse(
        400,
        "INVALID_PROVENANCE",
        "Producer provenance has invalid fields",
      );
    }
    const actual = (await sha256Hex(canonicalJsonBytes(body))).slice(2);
    if (actual !== value.payload_sha256.replace(/^0x/, "").toLowerCase()) {
      return errorResponse(
        400,
        "PAYLOAD_HASH_MISMATCH",
        "Provenance payload_sha256 does not match the JSON body",
      );
    }
    return value;
  } catch {
    return errorResponse(
      400,
      "INVALID_PROVENANCE",
      "Vana-Producer-Provenance is not base64url JSON",
    );
  }
}

/**
 * The deletion that applies to a read of `scope`, or null when the read may
 * be served. `entry` is the local version the read would serve (undefined
 * on a local miss).
 *
 * - A local copy is refused when the gateway holds a tombstone that covers
 *   it (see `isEntryCoveredByTombstone`: registry versions and the ingest
 *   marker, never clocks). A local re-add on top of the tombstone is served.
 * - A local miss asks the tracker to consult the gateway (bounded by its
 *   per-scope verdict cache and failure back-off): the local index cannot
 *   tell "deleted long ago" from "never had it".
 * Gateway unreachability never fails the read: the tracker answers from its
 * last known state, which is the documented offline behaviour.
 */
export async function resolveReadDeletion(
  deps: Pick<PersonalServerDataApiDeps, "scopeDeletions" | "serverOwner">,
  scope: string,
  entry: ReadDeletionEntry | null | undefined,
  body: "file" | "canonical" = "file",
  gatewayTimeoutMs?: number,
): Promise<{
  scope: string;
  dataPointId: string | null;
  deletedAt: string;
} | null> {
  if (!deps.scopeDeletions) return null;
  const verdict = await deps.scopeDeletions.resolve(scope, {
    consultGateway: entry ? "if-stale" : "always",
    ...(gatewayTimeoutMs === undefined ? {} : { gatewayTimeoutMs }),
  });
  // A live DPv2 file cannot establish that a different canonical body was
  // re-added. Keep this refusal until a genuine canonical re-add seam exists.
  const tombstone =
    body === "canonical"
      ? (deps.scopeDeletions.deletionHistory?.get(scope) ??
        (verdict.deleted ? verdict : null))
      : verdict.deleted
        ? verdict
        : null;
  if (!tombstone) return null;
  if (
    body === "file" &&
    entry &&
    !isEntryCoveredByTombstone(entry, tombstone)
  ) {
    return null;
  }
  return {
    scope,
    dataPointId: deps.serverOwner
      ? computeDataPointId(deps.serverOwner, scope)
      : null,
    deletedAt: tombstone.deletedAt,
  };
}

/**
 * Throw 410 DATA_DELETED when `resolveReadDeletion` says the read must not be
 * served. Call it before any payment step: a builder must never be charged
 * for a scope the owner deleted.
 */
export async function assertScopeNotDeleted(
  deps: Pick<PersonalServerDataApiDeps, "scopeDeletions" | "serverOwner">,
  scope: string,
  entry: ReadDeletionEntry | null | undefined,
  body: "file" | "canonical" = "file",
): Promise<void> {
  const deletion = await resolveReadDeletion(deps, scope, entry, body);
  if (deletion) throw new DataDeletedError(deletion);
}

/**
 * Discovery filter for the scope and version listings: an entry a read would
 * refuse with 410 is not listed either. Undefined (no filtering) when no
 * deletion tracker is wired.
 */
function discoveryVisibility(
  deps: Pick<PersonalServerDataApiDeps, "scopeDeletions" | "serverOwner">,
): ((scope: string, entry: ReadDeletionEntry) => Promise<boolean>) | undefined {
  if (!deps.scopeDeletions) return undefined;
  return async (scope, entry) =>
    (await resolveReadDeletion(deps, scope, entry)) === null;
}

/**
 * Discovery filter for the scope listing: the deletion filter, and a
 * canonical scope is listed only when the view could serve it.
 */
function listingVisibility(
  deps: Pick<
    PersonalServerDataApiDeps,
    "scopeDeletions" | "serverOwner" | "legacyScopeView"
  >,
  deadlineAtMs: number,
): ((scope: string, entry: ReadDeletionEntry) => Promise<boolean>) | undefined {
  const deletion = deps.scopeDeletions
    ? async (scope: string, entry: ReadDeletionEntry) =>
        (await resolveReadDeletion(
          deps,
          scope,
          entry,
          "file",
          Math.max(0, deadlineAtMs - Date.now()),
        )) === null
    : undefined;
  const view = deps.legacyScopeView;
  if (!view) return deletion;
  return async (scope, entry) => {
    const listing = view.listingFor(scope);
    if (listing.kind === "refused") return false;
    const canonicalOwned = deletionHistoryOf(listing) === "canonical";
    // A file's re-add marker cannot revive the canonical body this row
    // describes. Canonical re-adds have no registered version yet.
    return (
      (await resolveReadDeletion(
        deps,
        scope,
        canonicalOwned ? undefined : entry,
        canonicalOwned ? "canonical" : "file",
        Math.max(0, deadlineAtMs - Date.now()),
      )) === null
    );
  };
}

/**
 * Bound scopes served only from canonical records, for the listing: no
 * legacy write is needed to discover them. A gateway deletion hides them
 * the way it hides a stored scope.
 */
function canonicalOnlyScopes(
  deps: Pick<
    PersonalServerDataApiDeps,
    "scopeDeletions" | "serverOwner" | "legacyScopeView"
  >,
  deadlineAtMs: number,
):
  | ((
      scopePrefix: string | undefined,
      stored: ReadonlySet<string>,
    ) => Promise<ScopeSummary[]>)
  | undefined {
  const view = deps.legacyScopeView;
  if (!view) return undefined;
  return async (scopePrefix, stored) => {
    const listed: ScopeSummary[] = [];
    for (const { scope, collectedAt } of view.listCanonicalScopes(
      scopePrefix,
    )) {
      if (stored.has(scope)) continue;
      if (
        (await resolveReadDeletion(
          deps,
          scope,
          undefined,
          "canonical",
          Math.max(0, deadlineAtMs - Date.now()),
        )) !== null
      ) {
        continue;
      }
      // No legacy version exists to count or to ask `/versions` for.
      listed.push({ scope, latestCollectedAt: collectedAt, versionCount: 0 });
    }
    return listed;
  };
}

/**
 * A canonical scope's listing row carries the canonical freshness. The
 * legacy head's size and block readiness describe a file the latest read
 * does not serve, so they are dropped.
 */
function withCanonicalListing(
  deps: Pick<PersonalServerDataApiDeps, "legacyScopeView">,
  summary: ScopeSummary,
): ScopeSummary {
  const listing = deps.legacyScopeView?.listingFor(summary.scope);
  if (listing?.kind !== "canonical") return summary;
  return {
    scope: summary.scope,
    latestCollectedAt: listing.collectedAt,
    versionCount: summary.versionCount,
  };
}

/**
 * X402 binds a payment to a registered data point version
 * (`RecordDataAccess`). A canonical body has none, and the legacy entry's
 * would attest a different body, so a charged canonical read is refused
 * before any challenge until a real binding exists.
 */
type PaidCanonicalReadRefusal = {
  status: "unavailable";
  reason: "paid_read_unsupported";
};

/**
 * 409 when the owner must choose between connections, 503 otherwise. The
 * body names the reason and stream names only: no instance id, no row data,
 * no legacy content.
 */
function legacyViewRefusalResponse(
  scope: string,
  refusal: LegacyScopeRefusal | PaidCanonicalReadRefusal,
): Response {
  const status = refusal.reason === "ambiguous_connection" ? 409 : 503;
  return jsonResponse(
    {
      error: "CANONICAL_VIEW_UNAVAILABLE",
      message: `The latest data for scope "${scope}" cannot be served from the owner's connector records (${refusal.reason}).`,
      status: refusal.status,
      reason: refusal.reason,
      ...("detail" in refusal ? { detail: refusal.detail } : {}),
      ...("streams" in refusal ? { streams: refusal.streams } : {}),
      ...("stream" in refusal ? { stream: refusal.stream } : {}),
      ...("candidates" in refusal ? { candidates: refusal.candidates } : {}),
    },
    { status },
  );
}

/** The index fields the deletion gate needs from the entry a read would serve. */
export type ReadDeletionEntry = Pick<
  IndexEntry,
  "version" | "dataPointId" | "afterTombstoneVersion"
>;

/**
 * The causal marker a fresh ingest carries: the tombstone version this
 * replica currently knows for the scope, if any, so the new entry is a
 * deliberate re-add that survives that deletion (and only that one). Uses
 * the same verdict path as reads, so it costs a gateway lookup only when the
 * tracker's view is stale. An unknown or unsafe version leaves the marker
 * null: the entry is then covered, never resurrected on a guess.
 */
async function ingestTombstoneMarker(
  deps: Pick<PersonalServerDataApiDeps, "scopeDeletions">,
  scope: string,
): Promise<number | null> {
  if (!deps.scopeDeletions) return null;
  const verdict = await deps.scopeDeletions.resolve(scope);
  if (!verdict.deleted || verdict.version === null) return null;
  const version = Number(verdict.version);
  return Number.isSafeInteger(version) ? version : null;
}

// The delete worker wants a full Logger; the API logger is all-optional.
function apiLoggerAsLogger(logger: PersonalServerApiLogger | undefined) {
  return {
    debug: (payload: unknown, message?: string) =>
      logger?.debug?.(payload as Record<string, unknown>, message ?? ""),
    info: (payload: unknown, message?: string) =>
      logger?.info?.(payload as Record<string, unknown>, message ?? ""),
    warn: (payload: unknown, message?: string) =>
      logger?.warn?.(payload as Record<string, unknown>, message ?? ""),
    error: (payload: unknown, message?: string) =>
      logger?.error?.(payload as Record<string, unknown>, message ?? ""),
  };
}

function notifyDataWritten(
  deps: Pick<PersonalServerDataApiDeps, "onDataWritten" | "logger">,
  event: { scope: string; collectedAt: string; lineageSources?: string[] },
): void {
  if (!deps.onDataWritten) return;
  try {
    deps.onDataWritten(event);
  } catch (err) {
    deps.logger?.warn?.(
      {
        scope: event.scope,
        error: err instanceof Error ? err.message : String(err),
      },
      "onDataWritten hook failed; record already stored",
    );
  }
}

/**
 * Offer a just-ingested envelope to the PDPP importer.
 *
 * The local-ingest twin of the download worker's `importIntoPdpp`, and
 * deliberately the same shape: same `ImportableEnvelope`, same total handling
 * of every outcome, same permanent-vs-transient logging split. Keeping the
 * two symmetric is the point — a `$pdpp` envelope must mean the same thing
 * and reach the same store whether the gateway handed it over or a local
 * producer POSTed it, otherwise "imported" would depend on which door the
 * bytes came through.
 *
 * `skipped` is the ordinary legacy case (no `$pdpp` block) and stays silent.
 * A rejection is a WARNING, not an error: it means the producer sent
 * something this deployment could not verify — actionable, but not a failure
 * of the write, which has already committed.
 */
async function importIngestedIntoPdpp(
  deps: Pick<PersonalServerDataApiDeps, "pdppImporter" | "logger">,
  envelope: { scope: string; collectedAt: string; data: unknown },
): Promise<void> {
  if (!deps.pdppImporter) return;
  try {
    const outcome = await deps.pdppImporter.importEnvelope(envelope);
    if (outcome.status === "rejected") {
      const permanent = isPermanentRejection(outcome.rejection);
      deps.logger?.warn?.(
        {
          scope: envelope.scope,
          collectedAt: envelope.collectedAt,
          code: outcome.rejection.code,
          message: outcome.rejection.message,
          permanent,
        },
        permanent
          ? "Ingested data point was refused by the PDPP importer and will not be retried"
          : "PDPP import unavailable for this ingested data point",
      );
    }
  } catch (err) {
    // A throwing importer is infrastructure failing, not the envelope being
    // wrong. The record is stored and indexed already, so this must never
    // turn a committed write into a 500.
    deps.logger?.warn?.(
      {
        scope: envelope.scope,
        error: err instanceof Error ? err.message : String(err),
      },
      "PDPP import threw on ingest; record already stored and indexed",
    );
  }
}

function notifyDataRead(
  deps: Pick<PersonalServerDataApiDeps, "onDataRead" | "logger">,
  event: { scope: string },
): void {
  if (!deps.onDataRead) return;
  try {
    deps.onDataRead(event);
  } catch (err) {
    deps.logger?.warn?.(
      {
        scope: event.scope,
        error: err instanceof Error ? err.message : String(err),
      },
      "onDataRead hook failed; the read is unaffected",
    );
  }
}

function notifyNewData(
  syncManager: PersonalServerDataApiDeps["syncManager"],
): void {
  if (!syncManager) return;
  if (syncManager.notifyNewData) {
    syncManager.notifyNewData();
    return;
  }
  void syncManager.trigger().catch(() => undefined);
}

function shouldReportReadFulfillment(grantId: string): boolean {
  return (
    grantId !== "unknown" && grantId !== "owner" && grantId !== "policy-bypass"
  );
}

/** Everything the fulfillment reporters need; see the MCP tool wrapper. */
export type PersonalServerReadReporterDeps = Pick<
  PersonalServerDataApiDeps,
  "logger" | "readFulfillmentReporter"
>;

function warnReadFulfillmentReporterFailed(
  deps: PersonalServerReadReporterDeps,
  event: PersonalServerReadFulfillment,
  err: unknown,
): void {
  deps.logger?.warn?.(
    {
      builder: event.builder,
      error: err instanceof Error ? err.message : String(err),
      grantId: event.grantId,
      logId: event.logId,
      scope: event.scope,
    },
    "Read fulfillment reporter failed",
  );
}

export function reportPersonalServerReadFulfillment(
  deps: PersonalServerReadReporterDeps,
  event: PersonalServerReadFulfillment,
): void {
  const reporter = deps.readFulfillmentReporter;
  if (!reporter || !shouldReportReadFulfillment(event.grantId)) {
    return;
  }
  fireReadReport(deps, event, reporter.report.bind(reporter));
}

/**
 * Denials mirror fulfillments but skip the grant filter: a refused read has no
 * grant to filter on, and the record is what proves the refusal happened.
 */
export function reportPersonalServerReadDenial(
  deps: PersonalServerReadReporterDeps,
  event: PersonalServerReadFulfillment,
): void {
  const reporter = deps.readFulfillmentReporter;
  if (!reporter?.reportDenied) return;
  fireReadReport(deps, event, reporter.reportDenied.bind(reporter));
}

/** Fire-and-forget: reporting must never fail or delay the read it describes. */
function fireReadReport(
  deps: PersonalServerReadReporterDeps,
  event: PersonalServerReadFulfillment,
  send: (event: PersonalServerReadFulfillment) => Promise<void>,
): void {
  try {
    void Promise.resolve(send(event)).catch((err) =>
      warnReadFulfillmentReporterFailed(deps, event, err),
    );
  } catch (err) {
    warnReadFulfillmentReporterFailed(deps, event, err);
  }
}

/**
 * Validate a write's caller-supplied `lineage` (JSON body top level, or the
 * binary metadata object) into the `$lineage` record to stamp. `undefined`
 * (or null) means a root record. Throws ProtocolErrors; the write handler
 * lets them propagate before anything is stored.
 */
async function prepareWriteLineage(
  deps: PersonalServerDataApiDeps,
  scope: string,
  field: unknown,
): Promise<StoredLineage | undefined> {
  if (field === undefined || field === null) return undefined;
  return prepareLineage({
    scope,
    field,
    serverOwner: deps.serverOwner,
    storage: deps.storage,
    gateway: deps.lineageGateway,
    now: deps.now ?? (() => new Date()),
  });
}

/**
 * The lineage view a read auth result entitles the caller to. The auth port
 * answers an owner read with no result or with the "owner" / "policy-bypass"
 * sentinels (see api-auth): those get the full view. A builder read carries
 * the grant the read policy resolved, and that grant names the view. A
 * builder result with no resolved grant (or an "unknown" one) proves
 * nothing and is refused: a missing grantId must never widen to the full
 * view.
 */
function resolveLineageGrantView(
  authResult: PersonalServerReadAuthResult | void,
): { grantId: string | undefined } {
  if (
    authResult === undefined ||
    authResult.grantId === "owner" ||
    authResult.grantId === "policy-bypass"
  ) {
    return { grantId: undefined };
  }
  const grantId = authResult.grantId;
  if (typeof grantId !== "string" || grantId === "" || grantId === "unknown") {
    throw new GrantRequiredError({
      reason: "a lineage read by a builder needs a resolved grant",
    });
  }
  return { grantId };
}

/**
 * True when a read auth result entitles the caller to the owner's view of a
 * record — the same convention as resolveLineageGrantView: no result, or the
 * "owner" / "policy-bypass" sentinels. Everything else is a grantee.
 */
export function isOwnerView(
  authResult: PersonalServerReadAuthResult | void,
): boolean {
  return (
    authResult === undefined ||
    authResult.grantId === "owner" ||
    authResult.grantId === "policy-bypass"
  );
}

/**
 * The envelope view a grantee read is entitled to. The server-stamped
 * `$writtenBy` (writing builder's address, grantId, signature) and
 * `$lineage` (the owner's source data-point ids, dictionary-attackable back
 * to scopes since dataPointId = keccak(owner, scope)) never leave the server
 * on a grantee read: the owner reads them from storage, and grantees get the
 * graph only through the grant-redacted lineage endpoint. When `$lineage` is
 * present, the caller-supplied lineage field it mirrors (top-level `lineage`
 * on a JSON record, `metadata.lineage` on a binary one) carries the same ids
 * and is dropped with it; without the stamp such a field is ordinary user
 * data and stays. Redaction is at serve time only — the stored envelope, its
 * dataHash commitment, and the owner's view are unchanged.
 */
export function redactEnvelopeForGrantee(
  envelope: DataFileEnvelope,
): DataFileEnvelope {
  const {
    [WRITER_ATTRIBUTION_KEY]: attribution,
    [LINEAGE_KEY]: storedLineage,
    ...rest
  } = envelope.data;
  if (attribution === undefined && storedLineage === undefined) {
    return envelope;
  }
  let data: Record<string, unknown> = rest;
  if (storedLineage !== undefined) {
    if (isBinaryEnvelope(envelope)) {
      const metadata = data["metadata"];
      if (
        metadata !== null &&
        typeof metadata === "object" &&
        !Array.isArray(metadata)
      ) {
        const { lineage: _consumed, ...metadataRest } = metadata as Record<
          string,
          unknown
        >;
        if (Object.keys(metadataRest).length === 0) {
          // The lineage was the whole metadata object; leaving `{}` behind
          // would still disclose that a metadata object existed.
          const { metadata: _emptied, ...dataRest } = data;
          data = dataRest;
        } else {
          data = { ...data, metadata: metadataRest };
        }
      }
    } else {
      const { lineage: _consumed, ...dataRest } = data;
      data = dataRest;
    }
  }
  return { ...envelope, data };
}

export { redactJsonEnvelopeBytesForGrantee } from "./raw-envelope.js";
export { holdReadRecords, type HeldReadRecords } from "./held-read-records.js";
export {
  ACCOUNT_MODE_RETRY_AFTER_SECONDS,
  ACCOUNT_MODE_UNKNOWN_CODE,
  ACCOUNT_MODE_UNKNOWN_STATUS,
  accountModeUnknownResponse,
  accountStorageModeFor,
  selectAccountStorageMode,
  type AccountStorageMode,
  type AccountStorageModeValue,
  type OwnedAccountStorageMode,
  type StorageSelection,
  type StorageSelectionDeps,
} from "./account-storage-mode.js";
export {
  USE_CONNECTOR_DELETE_CODE,
  USE_CONNECTOR_DELETE_MESSAGE,
  USE_CONNECTOR_DELETE_STATUS,
  switchedDeleteRefusalResponse,
} from "./switched-delete-refusal.js";
export {
  STREAM_SYNC_CLIENT_HEADER,
  UPDATE_REQUIRED_CODE,
  UPDATE_REQUIRED_MESSAGE,
  UPDATE_REQUIRED_STATUS,
  LegacyWriteRefusedError,
  legacyWriteRefusedErrorFor,
  refuseLegacyWrite,
  updateRequiredResponse,
  type LegacyWriteMode,
  type LegacyWriteVerdict,
} from "./legacy-write-gate.js";

export {
  decideScopeDeletion,
  type ScopeDeletionReceipt,
  type ScopeDeletionStepName,
  type ScopeDeletionVerdict,
} from "./scope-delete-verdict.js";

export {
  deleteCanonicalSource,
  type CanonicalSourceDeleteDeps,
} from "./canonical-source-delete.js";
export {
  handleOwnerConnectorDelete,
  handleOwnerConnectorLifetime,
  ownerConnectorRefusal,
  type ConnectionDeletePort,
  type OwnerConnectorDeleteDeps,
  type StorageModeRead,
} from "./owner-connector-delete.js";

/**
 * `/v1/data/:scope/uploads...`: an owner writes one new version of a scope as
 * a sequence of record batches. The protocol and its guarantees are in
 * `scope-uploads.ts`; this adds HTTP, owner auth and the post-commit hooks.
 */
async function handleScopeUploadRequest(
  request: Request,
  deps: PersonalServerDataApiDeps,
  parts: string[],
  prepared?: PreparedScopeUploadBatch,
  mode: AccountMode = deps.accountStorageMode?.read() ??
    deps.accountMode?.read(deps.serverOwner) ??
    "unknown",
): Promise<Response> {
  const route = (() => {
    if (parts.length === 2) return { kind: "begin", method: "POST" } as const;
    if (parts.length === 3) return { kind: "abort", method: "DELETE" } as const;
    if (parts.length === 4 && parts[3] === "commit")
      return { kind: "commit", method: "POST" } as const;
    if (parts.length === 5 && parts[3] === "batches")
      return { kind: "append", method: "PUT" } as const;
    return undefined;
  })();
  if (!route) {
    return errorResponse(404, "NOT_FOUND", "Unknown upload route");
  }
  if (request.method !== route.method) return methodNotAllowed();
  await deps.auth.authorizeOwner(request);
  // A switched account cannot mutate legacy import state, including abort.
  const modeRefusal = legacyMutationRefusal(mode);
  if (modeRefusal) return modeRefusal;
  if (route.kind !== "abort") {
    const refusal = refuseLegacyWrite(deps.accountStorageMode);
    if (refusal) return refusal;
  }
  const scopeResult = parseDataScopeContract(decodePathPart(parts[0]));
  if (!scopeResult.ok) return contractErrorResponse(scopeResult);
  const scope = scopeResult.scope;
  const uploads = deps.scopeUploads;
  if (!uploads) {
    return errorResponse(
      501,
      "UPLOAD_UNSUPPORTED",
      "This server cannot stream a scope version",
    );
  }
  const readBody = async (): Promise<unknown> => {
    const text = await request.text();
    if (text.trim() === "") return {};
    try {
      return JSON.parse(text) as unknown;
    } catch {
      throw new ScopeUploadError(
        400,
        "INVALID_UPLOAD",
        "Request body must be valid JSON",
      );
    }
  };

  try {
    switch (route.kind) {
      case "begin": {
        const body = await readBody();
        const stamp = reserveIngestStamp(
          deps.now ?? (() => new Date()),
          deps.storage,
          scope,
        );
        if (!stamp) {
          return errorResponse(
            429,
            "INGEST_CAPACITY",
            "Too many writes for this scope; retry when the clock advances",
          );
        }
        const begun = await uploads.begin({
          storage: deps.storage,
          scope,
          collectedAt: stamp.collectedAt,
          release: stamp.release,
          body,
        });
        return jsonResponse(
          { ...begun, scope, maxBatchBytes: uploads.maxBatchBytes },
          { status: 201 },
        );
      }
      case "append": {
        const seqText = decodePathPart(parts[4]);
        const input = {
          scope,
          uploadId: decodePathPart(parts[2]),
          seq: /^\d{1,9}$/.test(seqText) ? Number(seqText) : Number.NaN,
        };
        let appended: { seq: number; items: number; replay: boolean };
        if (prepared) {
          if (!uploads.appendPrepared) {
            throw new ScopeUploadError(
              501,
              "UPLOAD_UNSUPPORTED",
              "This server cannot append prepared batches",
            );
          }
          // Authenticate the small commitment on EVERY append, with the
          // existing owner gate. Bulk bytes never cross a Request boundary.
          const body = await readBody();
          if (
            body === null ||
            typeof body !== "object" ||
            Array.isArray(body) ||
            Object.keys(body).length !== 1 ||
            (body as { bodySha256?: unknown }).bodySha256 !==
              prepared.bodySha256
          ) {
            throw new ScopeUploadError(
              400,
              "INVALID_UPLOAD",
              "Prepared batch commitment does not match",
            );
          }
          appended = await uploads.appendPrepared({
            ...input,
            batch: prepared,
          });
        } else {
          appended = await uploads.append({
            ...input,
            text: await request.text(),
          });
        }
        return jsonResponse(appended, {
          status: appended.replay ? 200 : 201,
        });
      }
      case "commit": {
        const body = await readBody();
        const committed = await uploads.commit({
          scope,
          uploadId: decodePathPart(parts[2]),
          body,
          afterTombstoneVersion: await ingestTombstoneMarker(deps, scope),
        });
        deps.logger?.info?.(
          {
            scope,
            collectedAt: committed.collectedAt,
            path: committed.writeResult.relativePath,
            records: committed.records,
          },
          "Streamed data file committed",
        );
        // Block sidecars and the first-seen ledger are not built here: both
        // need the whole envelope in memory, which is what an upload avoids.
        // Both are caches: a scope with no block manifest is read whole, and
        // the owner's `/additions` read folds the version into the ledger.
        notifyNewData(deps.syncManager);
        notifyDataWritten(deps, { scope, collectedAt: committed.collectedAt });
        return jsonResponse(
          {
            scope,
            collectedAt: committed.collectedAt,
            status: deps.syncManager ? "syncing" : "stored",
            records: committed.records,
            sizeBytes: committed.writeResult.sizeBytes,
          },
          { status: 201 },
        );
      }
      case "abort": {
        await uploads.abort({ scope, uploadId: decodePathPart(parts[2]) });
        return new Response(null, { status: 204 });
      }
    }
  } catch (err) {
    if (err instanceof ScopeUploadError) {
      return errorResponse(err.status, err.code, err.message);
    }
    throw err;
  }
}

/**
 * In-process bulk transport, deliberately not dispatched by the HTTP router.
 * The Request carries only a signed digest commitment, not the item envelope.
 * It authenticates the same method, URI and owner as a remote append.
 */
export async function handlePersonalServerScopeUploadAppend(
  request: Request,
  deps: PersonalServerDataApiDeps,
  batch: PreparedScopeUploadBatch,
): Promise<Response> {
  return withApiErrors(async () => {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/v1/data/")) {
      return errorResponse(404, "NOT_FOUND", "Unknown upload route");
    }
    const pathname = stripBasePath(url.pathname, "/v1/data");
    const parts = pathname.split("/").filter(Boolean);
    if (
      parts.length !== 5 ||
      parts[1] !== "uploads" ||
      parts[3] !== "batches"
    ) {
      return errorResponse(404, "NOT_FOUND", "Unknown upload route");
    }
    return handleScopeUploadRequest(request, deps, parts, batch);
  });
}

/**
 * Receives the grantee label of an authorized data read: the first 12 hex
 * chars of sha256(lowercased builder address), "owner" for owner reads, or
 * undefined. This is a pseudonym, not an anonymous id: builders are a small
 * public set, so anyone holding their addresses can map it back.
 */
export type PersonalServerReadGranteeObserver = (
  granteeRef: Promise<string | undefined>,
) => void;

// Symbol.for, not a module-local symbol: a bundle that loads two copies of
// core must still find the observer. Nothing on the wire can set it.
const READ_GRANTEE_OBSERVER = Symbol.for(
  "@opendatalabs/personal-server-ts-core/read-grantee-observer",
);

/**
 * In-process only: asks the data read handler to report the grantee label
 * for this exact Request object. Used by the PS-Lite relay for telemetry; the
 * Node server never attaches one, so no requester can switch it on.
 */
export function attachPersonalServerReadGranteeObserver(
  request: Request,
  observer: PersonalServerReadGranteeObserver,
): void {
  Object.defineProperty(request, READ_GRANTEE_OBSERVER, {
    value: observer,
    configurable: true,
  });
}

function readGranteeObserverOf(
  request: Request,
): PersonalServerReadGranteeObserver | undefined {
  const observer = (request as unknown as Record<symbol, unknown>)[
    READ_GRANTEE_OBSERVER
  ];
  return typeof observer === "function"
    ? (observer as PersonalServerReadGranteeObserver)
    : undefined;
}

async function granteeRefFor(
  authResult: PersonalServerReadAuthResult | void,
): Promise<string | undefined> {
  if (
    authResult?.grantId === "owner" ||
    authResult?.grantId === "policy-bypass"
  ) {
    return "owner";
  }
  const builder = authResult?.builder;
  if (typeof builder !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(builder)) {
    return undefined;
  }
  const digest = await sha256Hex(
    new TextEncoder().encode(builder.toLowerCase()),
  );
  return digest.slice(2, 14);
}

/**
 * Hands the grantee label to an attached observer without blocking or
 * failing the read: hashing runs off the response path and every error is
 * swallowed.
 */
function notifyReadGrantee(
  request: Request,
  authResult: PersonalServerReadAuthResult | void,
): void {
  const observer = readGranteeObserverOf(request);
  if (!observer) return;
  try {
    observer(granteeRefFor(authResult).catch(() => undefined));
  } catch {
    // Telemetry only: an observer fault never affects the read.
  }
}

function historyInteger(
  value: string | null,
  fallback: number,
  name: string,
): number {
  if (value === null) return fallback;
  const parsed = /^\d+$/.test(value) ? Number(value) : Number.NaN;
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new ProtocolError(
      400,
      "invalid_request",
      name + " must be a safe non-negative decimal integer",
    );
  }
  return parsed;
}

/**
 * One owner-listed scope. A `ScopeSummary` satisfies it; a stream listing row
 * is mapped to it. `dataStatus: "ready"` means bounded read can serve it.
 */
export interface OwnerScopeSummary {
  scope: string;
  latestCollectedAt?: string;
  dataStatus?: "ready" | "indexing" | "incomplete";
}

/** The account's storage mode as one request freezes it before any read. */
function readAccountStorageMode(deps: PersonalServerDataApiDeps) {
  return (
    deps.accountStorageMode?.read() ??
    deps.accountMode?.read(deps.serverOwner) ??
    "unknown"
  );
}

/**
 * One page of every scope this server holds data for, under the filters the
 * `GET /v1/data` listing applies (tombstones, canonical-only scopes, system
 * scopes) but with no grant filter. In-process only: the caller must itself
 * decide who may see the result (MCP exposes it only through `notShared`).
 *
 * It takes the same account-mode decision as that listing: a switched account
 * lists from the stream port and never touches legacy storage; an unknown
 * account, or a switched one with no stream listing, throws rather than
 * answering with an empty page.
 */
export async function listOwnerVisibleScopes(
  deps: PersonalServerDataApiDeps,
  page: { limit: number; offset: number },
): Promise<{ scopes: OwnerScopeSummary[]; total: number }> {
  const mode = readAccountStorageMode(deps);
  if (mode === "unknown") {
    throw new Error("Owner scope listing unavailable: account mode unknown");
  }
  if (mode === "switched") {
    const listScopes = deps.streamSyncRead?.listScopes;
    if (!listScopes) {
      throw new Error("Owner scope listing unavailable: no stream listing");
    }
    const listed = await listScopes({
      canRead: (scope) => !isSystemScope(scope),
      includeLoading: true,
      includeIncomplete: true,
    });
    return {
      // The stream listing applies the resolver's own selection rule, so a
      // listed scope is one a read can serve: that is its readiness.
      scopes: listed
        .slice(page.offset, page.offset + page.limit)
        .map((row) => ({
          scope: row.scope,
          ...(row.latestCollectedAt && {
            latestCollectedAt: row.latestCollectedAt,
          }),
          // A scope whose first load is running serves the rows applied so far.
          dataStatus: row.dataStatus ?? ("ready" as const),
        })),
      total: listed.length,
    };
  }
  const deletionDeadlineAtMs = Date.now() + 250;
  const result = await listDataScopesContract({
    storage: deps.storage,
    limit: page.limit,
    offset: page.offset,
    isVisible: listingVisibility(deps, deletionDeadlineAtMs),
    isListable: (scope) => !isSystemScope(scope),
    extraScopes: canonicalOnlyScopes(deps, deletionDeadlineAtMs),
  });
  return {
    scopes: result.response.scopes.map((summary) =>
      withCanonicalListing(deps, summary),
    ),
    total: result.response.total,
  };
}

/** What the handlers that change stored data get from the dispatch. */
interface DataMutationContext {
  readonly request: Request;
  readonly deps: PersonalServerDataApiDeps;
  readonly url: URL;
  readonly mode: ReturnType<typeof readAccountStorageMode>;
}

type ScopeMutationContext = DataMutationContext & {
  readonly scopeParam: string;
};

/** `PUT /:scope/imports/:operation`. */
async function importDataVersion({
  request,
  deps,
  url,
  mode,
  parts,
}: DataMutationContext & { readonly parts: string[] }): Promise<Response> {
  await deps.auth.authorizeOwner(request);
  const modeRefusal = legacyMutationRefusal(mode);
  if (modeRefusal) return modeRefusal;
  // Owner-only: a builder has no durable-import route, so a signature
  // header earns no exemption here. This runs on the normalized path, so
  // `/imports/<op>/` and repeated slashes land here too.
  const refusal = refuseLegacyWrite(deps.accountStorageMode);
  if (refusal) return refusal;
  const scopeResult = parseDataScopeContract(decodePathPart(parts[0]));
  if (!scopeResult.ok) return contractErrorResponse(scopeResult);
  const operation = decodePathPart(parts[2]);
  if (!/^[a-f0-9]{64}$/.test(operation)) {
    return errorResponse(
      400,
      "INVALID_IMPORT_OPERATION",
      "operation must be 64 lowercase hexadecimal characters",
    );
  }
  if (!deps.storage.commitVersion) {
    throw new ProtocolError(
      501,
      "IMPORT_UNSUPPORTED",
      "This storage backend does not support durable owner imports",
    );
  }
  if (!deps.serverOwner)
    throw new ServerNotConfiguredError({
      reason: "serverOwner is required for durable owner imports",
    });
  if (!isJsonContentType(request) || url.search.length > 0) {
    return errorResponse(
      400,
      "INVALID_IMPORT",
      "Owner imports accept JSON root writes without query parameters",
    );
  }
  const parsed = await parseJsonObjectBody(
    request,
    "Request body must be valid JSON",
  );
  if (!parsed.ok) return contractResponse(parsed.result);
  if ("lineage" in parsed.body || "$binary" in parsed.body) {
    return errorResponse(
      400,
      "INVALID_IMPORT",
      "Owner imports do not accept binary or lineage writes",
    );
  }
  const bodySha256 = await sha256Hex(canonicalJsonBytes(parsed.body));
  const authority = deps.gatewayConfig
    ? `${deps.gatewayConfig.chainId}:${deps.gatewayConfig.contracts.dataRegistry.toLowerCase()}`
    : "local";
  const result = await ingestDataContract({
    storage: deps.storage,
    scopeParam: scopeResult.scope,
    body: parsed.body,
    collectedAt: (deps.now ?? (() => new Date()))().toISOString(),
    status: deps.syncManager ? "syncing" : "stored",
    afterTombstoneVersion: await ingestTombstoneMarker(deps, scopeResult.scope),
    import: {
      operation,
      bodySha256,
      owner: deps.serverOwner.toLowerCase(),
      authority,
    },
  });
  if (!result.ok) return contractErrorResponse(result);
  notifyNewData(deps.syncManager);
  if (!result.replay)
    notifyDataWritten(deps, {
      scope: result.scope,
      collectedAt: result.collectedAt,
    });
  return jsonResponse(result.response, {
    status: result.replay ? 200 : 201,
  });
}

/** `POST /:scope`. */
async function ingestDataRequest({
  request,
  deps,
  url,
  mode,
  scopeParam,
}: ScopeMutationContext): Promise<Response> {
  // Delegated writes: an auth port that supports write sessions handles
  // both paths in authorizeWrite (builder session token -> write policy +
  // attribution; anything else -> owner path). Ports without it keep
  // today's owner-only gate.
  let writeAuth: PersonalServerWriteAuthResult | undefined;
  if (deps.auth.authorizeWrite) {
    writeAuth =
      (await deps.auth.authorizeWrite({ request, scope: scopeParam })) ??
      undefined;
  } else {
    await deps.auth.authorizeOwner(request);
  }
  const modeRefusal = legacyMutationRefusal(mode);
  if (modeRefusal) {
    await writeAuth?.releaseProof?.();
    return modeRefusal;
  }
  // `?supersede=legacy`: once this write commits, delete the scope's
  // older legacy-form versions (see supersedeLegacyVersions). It deletes
  // data, so only the owner may ask for it.
  const supersede = url.searchParams.get("supersede");
  if (supersede !== null && supersede !== "legacy") {
    await writeAuth?.releaseProof?.();
    return errorResponse(
      400,
      "INVALID_SUPERSEDE",
      'supersede must be "legacy" or absent',
    );
  }
  if (supersede !== null && writeAuth) {
    await writeAuth.releaseProof?.();
    return errorResponse(
      403,
      "FORBIDDEN",
      "Only the owner can supersede stored versions",
    );
  }
  // A write that fails before commit hands the proof back (replay guard)
  // so the builder's retry with the same still-valid proof is accepted;
  // after commit the proof stays consumed (a retry would be a duplicate).
  let committed = false;
  let ingestStamp: ReturnType<typeof reserveIngestStamp>;
  const failWrite = async <T>(response: T): Promise<T> => {
    await writeAuth?.releaseProof?.();
    return response;
  };
  try {
    const scopeResult = parseDataScopeContract(scopeParam);
    if (!scopeResult.ok) return failWrite(contractErrorResponse(scopeResult));
    const parsedPrecondition = parseLegacyPrecondition(request);
    if (parsedPrecondition instanceof Response)
      return failWrite(parsedPrecondition);
    const producerHeader = parseProducerHeader(request);
    if (producerHeader instanceof Response) return failWrite(producerHeader);
    if (writeAuth && producerHeader.producer) {
      return failWrite(
        errorResponse(403, "NOT_OWNER", "Only the owner may assert a producer"),
      );
    }
    ingestStamp = reserveIngestStamp(
      deps.now ?? (() => new Date()),
      deps.storage,
      scopeResult.scope,
    );
    if (!ingestStamp) {
      return failWrite(
        errorResponse(
          429,
          "INGEST_CAPACITY",
          "Too many writes for this scope; retry when the clock advances",
        ),
      );
    }
    const collectedAtValue = ingestStamp.collectedAt;
    const status = deps.syncManager ? "syncing" : "stored";
    const afterTombstoneVersion = await ingestTombstoneMarker(
      deps,
      scopeResult.scope,
    );

    // Builder writes land in the same access log as builder reads, so the
    // owner sees who wrote what under which grant.
    // Best-effort: it runs AFTER the record is committed, so a log failure
    // must not turn a successful write into a 500 (the builder would retry
    // and store a duplicate). The ingest log line above still names the
    // builder; the failure itself is logged for the owner.
    const logBuilderWrite = async (): Promise<void> => {
      if (!writeAuth) return;
      try {
        await deps.accessLogWriter.write({
          logId: deps.createLogId?.() ?? crypto.randomUUID(),
          grantId: writeAuth.grantId,
          builder: writeAuth.builder,
          action: "write",
          scope: scopeResult.scope,
          timestamp: (deps.now ?? (() => new Date()))().toISOString(),
          ipAddress:
            request.headers.get("x-forwarded-for") ??
            request.headers.get("x-real-ip") ??
            "unknown",
          userAgent: request.headers.get("user-agent") ?? "unknown",
        });
      } catch (err) {
        deps.logger?.warn?.(
          {
            scope: scopeResult.scope,
            builder: writeAuth.builder,
            grantId: writeAuth.grantId,
            error: err instanceof Error ? err.message : String(err),
          },
          "Builder write access-log entry failed; record already stored",
        );
      }
    };

    // Binary / unstructured data (e.g. a PDF): the body is raw bytes. DPv2
    // data points are scope-addressed and carry no schemaId, so unstructured
    // data needs no schema at all — we ingest it schemaless. (Structured JSON
    // below still resolves a schema for validation/metadata.)
    if (!isJsonContentType(request)) {
      if (producerHeader.producer) {
        return failWrite(
          errorResponse(
            400,
            "INVALID_PRODUCER",
            "Producer attribution requires a JSON body",
          ),
        );
      }
      if (supersede !== null) {
        return failWrite(
          errorResponse(
            400,
            "INVALID_SUPERSEDE",
            "supersede applies to JSON writes only",
          ),
        );
      }
      const bytes = new Uint8Array(await request.arrayBuffer());
      const metadata = parseMetadataHeader(
        request.headers.get("x-vana-metadata"),
      );
      // A binary derivative names its sources inside the metadata
      // object; the validated mirror lands at the top of the record.
      const lineage = await prepareWriteLineage(
        deps,
        scopeResult.scope,
        extractLineageField(metadata),
      );
      const result = await ingestBinaryDataContract({
        storage: deps.storage,
        scopeParam: scopeResult.scope,
        bytes,
        mimeType: binaryMimeType(request),
        filename: binaryFilename(request),
        metadata,
        collectedAt: collectedAtValue,
        status,
        attribution: writeAuth?.attribution,
        lineage,
        afterTombstoneVersion,
        precondition: parsedPrecondition,
      });
      if (!result.ok) return failWrite(contractErrorResponse(result));
      committed = true;
      deps.logger?.info?.(
        {
          scope: scopeResult.scope,
          collectedAt: collectedAtValue,
          path: result.writeResult.relativePath,
          mimeType: binaryMimeType(request),
          sizeBytes: bytes.length,
          ...(writeAuth ? { builder: writeAuth.builder } : {}),
        },
        "Binary data file ingested",
      );
      await logBuilderWrite();
      notifyNewData(deps.syncManager);
      notifyDataWritten(deps, {
        scope: scopeResult.scope,
        collectedAt: collectedAtValue,
        lineageSources: lineage?.sources,
      });
      return jsonResponse(result.response, { status: 201 });
    }

    const parsed = await parseJsonObjectBody(
      request,
      "Request body must be valid JSON",
    );
    if (!parsed.ok) return failWrite(contractResponse(parsed.result));
    const provenance = await parseProducerProvenance(
      producerHeader.encodedProvenance,
      parsed.body,
    );
    if (provenance instanceof Response) return failWrite(provenance);
    // Derivative writes: validate the caller's `lineage` before anything
    // is stored (a failure here throws, releasing the builder's proof).
    const lineage = await prepareWriteLineage(
      deps,
      scopeResult.scope,
      extractLineageField(parsed.body),
    );
    // DPv2 is scope-addressed and the gateway records no schemas, so JSON
    // ingest is schemaless too — no lookup, no schemaId/$schema stamped.
    const result = await ingestDataContract({
      storage: deps.storage,
      scopeParam: scopeResult.scope,
      body: parsed.body,
      collectedAt: collectedAtValue,
      status,
      attribution: writeAuth?.attribution,
      lineage,
      afterTombstoneVersion,
      precondition: parsedPrecondition,
      producer: producerHeader.producer,
      producerProvenance: provenance,
    });
    if (!result.ok) return failWrite(contractErrorResponse(result));
    if (result.replay) throw new Error("Ordinary POST cannot replay an import");
    committed = true;
    deps.logger?.info?.(
      {
        scope: scopeResult.scope,
        collectedAt: collectedAtValue,
        path: result.writeResult.relativePath,
        ...(writeAuth ? { builder: writeAuth.builder } : {}),
      },
      "Data file ingested",
    );
    await logBuilderWrite();
    const supersedeResult =
      supersede === "legacy"
        ? await supersedeAfterCommit(deps, scopeResult.scope, collectedAtValue)
        : undefined;
    notifyNewData(deps.syncManager);
    // The parsed body is the envelope's `data`, which is where a producer
    // stamps `$pdpp`. Offered here rather than inside the ingest contract
    // so the import stays strictly after the record is durable.
    await importIngestedIntoPdpp(deps, {
      scope: scopeResult.scope,
      collectedAt: collectedAtValue,
      data: parsed.body,
    });
    notifyDataWritten(deps, {
      scope: scopeResult.scope,
      collectedAt: collectedAtValue,
      lineageSources: lineage?.sources,
    });
    return jsonResponse(
      supersedeResult
        ? {
            ...result.response,
            superseded: supersedeResult.superseded,
            ...(supersedeResult.refused
              ? { supersedeRefused: supersedeResult.refused }
              : {}),
          }
        : result.response,
      { status: 201 },
    );
  } catch (err) {
    // An envelope that reached storage before indexing failed is
    // persisted (a re-index surfaces it): keep the proof consumed so a
    // retry cannot store it twice; the builder needs a fresh proof.
    if (err instanceof IngestPersistedError) {
      deps.logger?.error?.(
        {
          scope: scopeParam,
          path: err.relativePath,
          error:
            err.cause instanceof Error ? err.cause.message : String(err.cause),
        },
        "Envelope write incomplete after durable commit; boot recovery may finish it",
      );
    } else if (!committed) {
      await writeAuth?.releaseProof?.();
    }
    throw err;
  } finally {
    ingestStamp?.release();
  }
}

/** `DELETE /:scope`. */
async function deleteDataRequest({
  request,
  deps,
  url,
  mode,
  scopeParam,
}: ScopeMutationContext): Promise<Response> {
  await deps.auth.authorizeOwner(request);
  // A data set is not a connection, and mapping one to streams needs the
  // bindings (C2). Once the account is switched the connection delete is
  // the way to erase data, so this refuses every client, one that declares
  // stream sync included.
  if (mode === "unknown") return accountModeUnknownResponse();
  if (mode === "switched") {
    const control = /^pdpp\.[^.~]+~[0-9a-f]{16}$/.test(scopeParam);
    if (!control) return switchedDeleteRefusalResponse();
    const response = errorResponse(
      409,
      "STREAM_SYNC_CONTROL_SCOPE",
      "Delete the connection instead of an individual data scope",
    );
    response.headers.set("cache-control", "no-store");
    return response;
  }
  const cascade = url.searchParams.get("cascade");
  if (cascade !== null && cascade !== "lineage") {
    throw new InvalidCascadeError({ cascade });
  }
  // Parse the scope first so an invalid scope still 400s without a
  // wasted remote call.
  const parsed = parseDataScopeContract(scopeParam);
  if (!parsed.ok) return contractErrorResponse(parsed);
  if (cascade === "lineage") {
    // Specified (docs/derivative-data-api.md, "Delete") but not
    // implemented here. The durable per-scope delete below is what a
    // cascade node needs; the missing part is the lineage walk itself
    // (owner view of the gateway graph, deepest derivatives first,
    // truncation and cross-owner handling, all-or-nothing before the
    // first tombstone). Until that lands the only honest answer is 501.
    throw new LineageCascadeUnavailableError({ scope: parsed.scope });
  }

  // A canonical-owned scope's latest body is its connection's rows. No
  // store seam deletes one legacy scope's rows (streams can be shared,
  // and the account and its generation are the unit of erasure), so a
  // 200 here would leave the data readable. Refuse before any gateway or
  // file change; the connection's own delete erases its rows.
  if (deps.legacyScopeView?.ownsScope(parsed.scope)) {
    return jsonResponse(
      {
        error: "CANONICAL_DELETE_UNSUPPORTED",
        message: `Scope "${parsed.scope}" has connector records that this route cannot delete. Nothing was deleted; delete the connection to erase its records.`,
        scope: parsed.scope,
      },
      { status: 409 },
    );
  }

  // Durable order: gateway tombstone -> storage blobs -> local copy. The
  // sync manager owns the remote ports; without one (sync disabled or
  // no owner key material) only the local copy goes and the result says
  // so (`durable: false`) rather than pretending.
  //
  // The mode decision and the delete are one `commit`: on a switched
  // account a legacy-only delete would report "deleted" while the stream
  // rows stay readable, so it is refused (409) and the connector delete is
  // the way to erase. An unknown mode (or a storage with no seal) is a
  // retryable 503. An On cannot land between the decision and the delete.
  const seal = deps.storage.legacyWriteSeal;
  if (!seal) return accountModeUnknownResponse();
  let result: DeleteScopeResult;
  try {
    result = deps.syncManager?.deleteScope
      ? await deps.syncManager.deleteScope(parsed.scope, seal.commit.bind(seal))
      : await seal.commit((hold) =>
          deleteScopeLocally(
            {
              storage: deps.storage,
              serverOwner: deps.serverOwner,
              deleteData: null,
              logger: apiLoggerAsLogger(deps.logger),
            },
            parsed.scope,
            { hold },
          ),
        );
  } catch (err) {
    if (err instanceof LegacyWriteRefusedError) {
      return err.verdict === "switched"
        ? switchedDeleteRefusalResponse()
        : err.response;
    }
    throw err;
  }

  if (result.steps.gateway.status === "failed") {
    // Nothing was deleted: the local copy is kept on purpose so sync
    // cannot resurrect a half-deleted scope. Surface it as an upstream
    // failure with the per-step result attached.
    throw new DeleteTombstoneFailedError({
      scope: parsed.scope,
      result,
    });
  }

  // Audit entry, best-effort: the deletion above is irreversible and
  // already done, so a failed log write must not turn it into an error
  // response that invites a misleading retry. The failure is logged.
  try {
    await deps.accessLogWriter.write({
      logId: deps.createLogId?.() ?? crypto.randomUUID(),
      grantId: "owner",
      builder: deps.serverOwner ?? "owner",
      action: "delete",
      scope: parsed.scope,
      timestamp: (deps.now ?? (() => new Date()))().toISOString(),
      ipAddress:
        request.headers.get("x-forwarded-for") ??
        request.headers.get("x-real-ip") ??
        "unknown",
      userAgent: request.headers.get("user-agent") ?? "unknown",
    });
  } catch (err) {
    deps.logger?.warn?.(
      {
        scope: parsed.scope,
        error: err instanceof Error ? err.message : String(err),
      },
      "Delete access-log entry failed; scope already deleted",
    );
  }
  deps.logger?.info?.(
    {
      scope: parsed.scope,
      durable: result.durable,
      gateway: result.steps.gateway.status,
      storage: result.steps.storage.status,
      local: result.steps.local.status,
      deletedCount: result.steps.local.deletedCount,
    },
    "Scope deleted",
  );
  return jsonResponse(result, { status: 200 });
}

/**
 * Everything on the data route that changes stored data, in one table, so a
 * program that only reads can be built without any of it: see
 * `handlePersonalServerDataRead`.
 */
const DATA_MUTATIONS = {
  payForRead,
  scopeUpload: handleScopeUploadRequest,
  importVersion: importDataVersion,
  ingest: ingestDataRequest,
  deleteScope: deleteDataRequest,
};

/** The data route: reads, and writes, imports, uploads and deletes. */
export function handlePersonalServerDataRequest(
  request: Request,
  deps: PersonalServerDataApiDeps,
  options: PersonalServerApiDispatchOptions = {},
): Promise<Response> {
  return dispatchDataRequest(request, deps, options, DATA_MUTATIONS);
}

/** The data route of a caller that only reads: any other method is a 405. */
export function handlePersonalServerDataRead(
  request: Request,
  deps: PersonalServerDataApiDeps,
  options: PersonalServerApiDispatchOptions = {},
): Promise<Response> {
  if (deps.paymentEnabled) throw new Error("Paid reads need the full data API");
  return dispatchDataRequest(request, deps, options);
}

async function dispatchDataRequest(
  request: Request,
  deps: PersonalServerDataApiDeps,
  options: PersonalServerApiDispatchOptions,
  mutations?: typeof DATA_MUTATIONS,
): Promise<Response> {
  // Filled in as the dispatch narrows, so a 500 thrown deep in a read is
  // logged against the route that served it rather than a generic label. It
  // is mutable for exactly that reason: the route is not known until the path
  // has been parsed, and by then we are already inside the try.
  const logContext: ApiErrorLogContext = {
    logger: deps.logger,
    route: `${request.method} ${options.basePath ?? "/v1/data"}`,
    requestId: crypto.randomUUID(),
  };
  return withApiErrors(async () => {
    // Freeze the routing decision before consulting any data source.
    const mode = readAccountStorageMode(deps);
    const url = new URL(request.url);
    const pathname = stripBasePath(url.pathname, options.basePath);

    // The account's storage mode, decided once before any list, version,
    // lineage or body branch. No read site acts on the decision yet (they are
    // routed through it one by one), so a switched account still reads as
    // before; it is recorded with every error this request logs.
    if (request.method === "GET") {
      logContext.detail = {
        storageSelection: mode,
      };
    }

    if (pathname === "/" || pathname === "") {
      if (request.method !== "GET") return methodNotAllowed();
      const listAuth = await deps.auth.authorizeBuilderList(request, {
        grantId: selectedGrantId(request, url),
      });
      if (mode === "unknown") return accountModeUnknownResponse();
      if (mode === "switched") {
        if (!deps.streamSyncRead?.listScopes)
          return errorResponse(
            503,
            "STREAM_LIST_UNAVAILABLE",
            "Stream scope listing is not available",
          );
        const ownerInspection =
          !listAuth && url.searchParams.get("publicScopes") !== "true";
        const { listScopes, onDemand } = deps.streamSyncRead;
        const prefix = url.searchParams.get("scopePrefix") ?? "";
        const input: Parameters<typeof listScopes>[0] = {
          canRead: (scope) =>
            !isSystemScope(scope) &&
            (!listAuth || listAuthCovers(listAuth, scope)),
          includeLoading: ownerInspection,
          includeIncomplete:
            ownerInspection || options.includeIncomplete === true,
        };
        const { scopes, sources } = onDemand
          ? await onDemand
              .forGrant(
                scopesWithin(listAuth ? listAuth.grantedScopes : null, prefix),
              )
              .list(input)
          : { scopes: await listScopes(input), sources: undefined };
        const filtered = scopes.filter((row) => row.scope.startsWith(prefix));
        const offset = normalizeLimit(url.searchParams.get("offset"), 0);
        const limit = normalizeLimit(url.searchParams.get("limit"), 20);
        return jsonResponse({
          listingStore: "stream-sync",
          scopes: filtered.slice(offset, offset + limit),
          total: filtered.length,
          limit,
          offset,
          ...(sources && { sources }),
        });
      }
      // One budget for every stored and canonical-only scope, not per row.
      const deletionDeadlineAtMs = Date.now() + 250;
      const result = await listDataScopesContract({
        storage: deps.storage,
        scopePrefix: url.searchParams.get("scopePrefix") ?? undefined,
        limit: normalizeLimit(url.searchParams.get("limit"), 20),
        offset: normalizeLimit(url.searchParams.get("offset"), 0),
        isVisible: listingVisibility(deps, deletionDeadlineAtMs),
        isListable: (scope) =>
          !isSystemScope(scope) &&
          (!listAuth || listAuthCovers(listAuth, scope)),
        extraScopes: canonicalOnlyScopes(deps, deletionDeadlineAtMs),
      });
      return jsonResponse({
        ...result.response,
        listingStore: "legacy",
        scopes: result.response.scopes.map((summary) =>
          withCanonicalListing(deps, summary),
        ),
      });
    }

    // Reserved streams have one dedicated owner API, never ordinary body,
    // version, lineage or write routes (including raw/stored views).
    const targetScope = decodePathPart(
      pathname.split("/").filter(Boolean)[0] ?? "",
    );
    if (isReservedSystemScope(targetScope))
      return errorResponse(403, "RESERVED_SCOPE", "System streams are private");

    // "additions" has no dot, so it can never be a real scope name (scopes are
    // "source.dataset"); handle it before the single-segment scope path.
    if (pathname === "/additions") {
      if (request.method !== "GET") return methodNotAllowed();
      // The counts span every scope, so only the owner may read them.
      await deps.auth.authorizeOwner(request);
      if (mode === "unknown") return accountModeUnknownResponse();

      const daysRaw = url.searchParams.get("days");
      const timezone = url.searchParams.get("tz") ?? "UTC";
      // Digits only: Number() would also accept "", "1e1", "0x7" and " 7".
      const days =
        daysRaw === null
          ? 7
          : /^\d{1,3}$/.test(daysRaw)
            ? Number(daysRaw)
            : Number.NaN;
      if (!Number.isInteger(days) || days < 1 || days > 31) {
        if (mode === "unswitched")
          return contractErrorResponse({
            ok: false,
            status: 400,
            body: {
              error: "INVALID_QUERY",
              message: "days must be an integer between 1 and 31",
            },
          });
        return errorResponse(
          400,
          "invalid_request",
          "days must be an integer from 1 to 31",
        );
      }
      if (mode === "unswitched") {
        // Preserve the legacy query error contract before any storage access.
        const result = await summarizeDataAdditionsContract({
          additions: deps.additions,
          storage: deps.storage,
          isVisible: discoveryVisibility(deps),
          timezone,
          days,
          now: (deps.now ?? (() => new Date()))(),
        });
        if ("ok" in result) return contractErrorResponse(result);
        return jsonResponse(result);
      }
      if (!deps.history) {
        return errorResponse(
          503,
          "STREAM_SYNC_UNAVAILABLE",
          "Local history is not available on this server.",
        );
      }
      return jsonResponse(await deps.history.additions({ timezone, days }));
    }

    const parts = pathname.split("/").filter(Boolean);
    if (parts.length >= 2 && parts[1] === "uploads") {
      if (!mutations) return notFound();
      return await mutations.scopeUpload(request, deps, parts, undefined, mode);
    }
    if (parts.length === 3 && parts[1] === "imports") {
      if (request.method !== "PUT" || !mutations) return methodNotAllowed();
      return await mutations.importVersion({ request, deps, url, mode, parts });
    }
    if (parts.length === 2 && parts[1] === "versions") {
      if (request.method !== "GET") return methodNotAllowed();
      const versionsScopeParam = decodePathPart(parts[0]);
      const versionsGrantId = selectedGrantId(request, url);
      const listAuth = deps.auth.authorizeScopeVersions
        ? await deps.auth.authorizeScopeVersions({
            request,
            scope: versionsScopeParam,
            grantId: versionsGrantId,
          })
        : await deps.auth.authorizeBuilderList(request, {
            grantId: versionsGrantId,
          });
      // A scope's version history is as much its data as its content is, so
      // a non-owner needs a grant covering it, exactly like a read.
      // Switched history reads the stream-sync stream the read route names
      // (`pdpp.<connector>.<stream>`), so it uses the read rule; legacy history
      // keeps the strict rule.
      const scopeResult =
        mode === "switched"
          ? parseDataReadScopeContract(versionsScopeParam)
          : parseDataScopeContract(versionsScopeParam);
      if (
        scopeResult.ok &&
        listAuth &&
        !listAuthCovers(listAuth, scopeResult.scope)
      ) {
        throw new GrantRequiredError({
          reason: "No grant covers this scope",
          requestedScope: scopeResult.scope,
        });
      }
      if (mode !== "switched" && mode !== "unswitched") {
        return accountModeUnknownResponse();
      }
      const limit = Math.min(
        historyInteger(url.searchParams.get("limit"), 20, "limit"),
        HISTORY_PAGE_LIMIT,
      );
      const offset = historyInteger(
        url.searchParams.get("offset"),
        0,
        "offset",
      );
      const cursorRaw = url.searchParams.get("cursor");
      const cursor =
        cursorRaw === null ? undefined : historyInteger(cursorRaw, 0, "cursor");
      if (
        limit < 1 ||
        cursor === 0 ||
        (mode === "switched" && offset !== 0) ||
        (mode === "unswitched" && cursor !== undefined)
      ) {
        return errorResponse(
          400,
          "invalid_request",
          "Use a positive limit; switched history continues with cursor, not offset",
        );
      }
      if (mode === "switched") {
        if (!scopeResult.ok) return contractErrorResponse(scopeResult);
        const history =
          deps.streamSyncRead?.onDemand?.forGrant([scopeResult.scope])
            .history ?? deps.history;
        if (!history) {
          return errorResponse(
            503,
            "STREAM_SYNC_UNAVAILABLE",
            "Local history is not available on this server.",
          );
        }
        const result = await history.versions({
          scope: scopeResult.scope,
          limit,
          offset,
          ...(cursor === undefined ? {} : { cursor }),
        });
        if (!result.ok) {
          if (result.reason === "deleted") {
            throw new DataDeletedError({ scope: scopeResult.scope });
          }
          return errorResponse(
            404,
            "NOT_FOUND",
            `Scope "${scopeResult.scope}" has no history`,
          );
        }
        return jsonResponse(result.value);
      }
      const result = await listDataVersionsContract({
        storage: deps.storage,
        scopeParam: decodePathPart(parts[0]),
        limit,
        offset,
        isVisible: discoveryVisibility(deps),
      });
      if (!result.ok) return contractErrorResponse(result);
      if (result.response.total === 0) {
        // Nothing visible: answer 410 rather than an empty list when that is
        // because the scope is tombstoned, exactly as a read would.
        await assertScopeNotDeleted(deps, result.scope, undefined);
      }
      return jsonResponse(result.response);
    }

    if ((parts.length === 2 || parts.length === 3) && parts[1] === "lineage") {
      if (request.method !== "GET") return methodNotAllowed();
      // Like versions: switched lineage names the streams the read route does.
      const scopeResult =
        mode === "switched"
          ? parseDataReadScopeContract(decodePathPart(parts[0]))
          : parseDataScopeContract(decodePathPart(parts[0]));
      if (!scopeResult.ok) return contractErrorResponse(scopeResult);
      // The version is a PATH segment (/v1/data/:scope/lineage/:version), so
      // it is inside the signed request uri: a builder's signature for one
      // version cannot be replayed to read another. The grant view is the
      // signed grantId claim the read auth already honours. Query
      // parameters would be unsigned inputs to the view and are refused.
      if (url.searchParams.has("version")) {
        return errorResponse(
          400,
          "INVALID_VERSION",
          "version is a path segment (/v1/data/:scope/lineage/:version), not a query parameter",
        );
      }
      if (url.search.length > 0) {
        return errorResponse(
          400,
          "INVALID_QUERY",
          "lineage reads take no query parameters; the version is a path segment and the grant view is the signed grantId claim",
        );
      }
      const version = parts.length === 3 ? decodePathPart(parts[2]) : undefined;
      if (version !== undefined && !/^[1-9]\d*$/.test(version)) {
        return errorResponse(
          400,
          "INVALID_VERSION",
          "version must be a positive decimal integer",
        );
      }
      // Same gate as a read of the scope: the owner, or a builder whose grant
      // covers it. The gateway then attests the view that grant sees, so a
      // builder only learns the scopes of nodes its grant covers.
      const authResult = await deps.auth.authorizeBuilderRead({
        request,
        scope: scopeResult.scope,
        grantId: selectedGrantId(request, url),
        // A hosted server refuses to look up a file of a switched account.
        ...(mode === "switched" &&
          deps.streamSyncRead?.onDemand && { metadataOnly: true }),
      });
      if (mode !== "switched" && mode !== "unswitched") {
        return accountModeUnknownResponse();
      }
      if (mode === "switched") {
        resolveLineageGrantView(authResult);
        const historyVersion =
          version === undefined ? undefined : Number(version);
        if (
          historyVersion !== undefined &&
          !Number.isSafeInteger(historyVersion)
        ) {
          return errorResponse(
            400,
            "INVALID_VERSION",
            "version must be a safe positive decimal integer",
          );
        }
        const history =
          deps.streamSyncRead?.onDemand?.forGrant([scopeResult.scope])
            .history ?? deps.history;
        if (!history) {
          return errorResponse(
            503,
            "STREAM_SYNC_UNAVAILABLE",
            "Local history is not available on this server.",
          );
        }
        const result = await history.lineage({
          scope: scopeResult.scope,
          version: historyVersion,
        });
        if (!result.ok) {
          if (result.reason === "deleted") {
            throw new DataDeletedError({ scope: scopeResult.scope });
          }
          return errorResponse(
            404,
            "NOT_FOUND",
            `Scope "${scopeResult.scope}" has no history`,
          );
        }
        await deps.accessLogWriter.write({
          logId: deps.createLogId?.() ?? crypto.randomUUID(),
          grantId: authResult?.grantId ?? "owner",
          builder: authResult?.builder ?? "unknown",
          action: "lineage",
          scope: scopeResult.scope,
          timestamp: (deps.now ?? (() => new Date()))().toISOString(),
          ipAddress:
            request.headers.get("x-forwarded-for") ??
            request.headers.get("x-real-ip") ??
            "unknown",
          userAgent: request.headers.get("user-agent") ?? "unknown",
        });
        const { proof, ...data } = result.value;
        return jsonResponse({ data, proof });
      }
      if (!deps.serverOwner) {
        throw new ServerNotConfiguredError({
          reason: "serverOwner is required to resolve the data point id",
        });
      }
      if (!deps.lineageGateway) throw new LineageUnavailableError();
      const { grantId } = resolveLineageGrantView(authResult);
      let result: Awaited<ReturnType<LineageGatewayPort["getLineage"]>>;
      try {
        result = await deps.lineageGateway.getLineage({
          dataPointId: computeDataPointId(deps.serverOwner, scopeResult.scope),
          version,
          grantId,
        });
      } catch (err) {
        // Transport failures (DNS, refused, timeout) are gateway errors to
        // the caller, not internal ones: same 502 as a gateway error body.
        if (err instanceof ProtocolError) throw err;
        throw new LineageGatewayError({
          status: 0,
          body: { error: err instanceof Error ? err.message : String(err) },
        });
      }
      if (!result.ok) {
        if (result.status === 404) {
          return errorResponse(
            404,
            "NOT_FOUND",
            version
              ? `Scope "${scopeResult.scope}" has no registered version ${version}`
              : `Scope "${scopeResult.scope}" is not registered at the gateway`,
          );
        }
        if (result.status === 403) {
          throw new ProtocolError(
            403,
            "LINEAGE_FORBIDDEN",
            "The gateway refused the lineage view for this grant",
            { gateway: result.body },
          );
        }
        throw new LineageGatewayError({
          status: result.status,
          body: result.body,
        });
      }
      // A lineage view discloses the derivation graph, so a served view is
      // logged like a data read (refusals above return without an entry).
      await deps.accessLogWriter.write({
        logId: deps.createLogId?.() ?? crypto.randomUUID(),
        grantId: authResult?.grantId ?? "owner",
        builder: authResult?.builder ?? "unknown",
        action: "lineage",
        scope: scopeResult.scope,
        timestamp: (deps.now ?? (() => new Date()))().toISOString(),
        ipAddress:
          request.headers.get("x-forwarded-for") ??
          request.headers.get("x-real-ip") ??
          "unknown",
        userAgent: request.headers.get("user-agent") ?? "unknown",
      });
      return jsonResponse({ data: result.data, proof: result.proof });
    }

    if (parts.length !== 1) return notFound();
    const scopeParam = decodePathPart(parts[0]);
    logContext.route = `${request.method} ${options.basePath ?? "/v1/data"}/:scope`;

    if (request.method === "GET") {
      // The account mode chooses the read surface, not reader availability.
      const scopeResult =
        mode === "switched"
          ? parseDataReadScopeContract(scopeParam)
          : parseDataScopeContract(scopeParam);
      if (!scopeResult.ok) return contractErrorResponse(scopeResult);
      logContext.detail = {
        ...logContext.detail,
        scope: scopeResult.scope,
      };
      // An empty `fileId=` or `at=` selects no version: it is the latest
      // read, as storage already treats it.
      const fileIdParam = url.searchParams.get("fileId") || undefined;
      const atParam = url.searchParams.get("at") || undefined;
      // `?view=stored` returns the body as stored, without the read-time
      // legacy projection. Owner only; checked after auth below.
      const view = url.searchParams.get("view");
      if (view !== null && view !== "stored") {
        return errorResponse(
          400,
          "INVALID_VIEW",
          'view must be "stored" or absent',
        );
      }
      const selectedEntry =
        mode === "unswitched"
          ? deps.storage.findEntry({
              scope: scopeResult.scope,
              fileId: fileIdParam,
              at: atParam,
            })
          : undefined;
      // Holds the base64-encoded gateway payForOperation response body when
      // X402 succeeds — emitted on the final read response as X-PAYMENT-RESPONSE.
      let paymentResponseHeader: string | undefined;
      const grantId = selectedGrantId(request, url);
      const wantsRawContent = url.searchParams.get("content") === "raw";
      const inProcess = options.inProcess;
      // Check the grant without charging before resolving a switched read.
      // Settlement receives the exact served head, never a legacy lookup.
      // In-process legacy reads also settle only after their refusal gates.
      const settleLast =
        (mode === "switched" || inProcess !== undefined) &&
        !inProcess?.metadataOnly;
      const authInput = {
        request,
        scope: scopeResult.scope,
        grantId,
        // Only a file id that resolved inside this scope reaches policy. A
        // wrong-scope id and a nonexistent one both resolve to nothing, so
        // neither takes a different path and no foreign id leaves the process.
        fileId: selectedEntry?.fileId ?? undefined,
        at: atParam,
      };
      const authResult = await deps.auth.authorizeBuilderRead({
        ...authInput,
        ...(mode === "unknown" || inProcess?.metadataOnly || settleLast
          ? { metadataOnly: true }
          : {}),
      });
      notifyReadGrantee(request, authResult);
      if (mode === "unknown") return accountModeUnknownResponse();
      // Payments and resumed reads must still hold the same grant after
      // asynchronous resolution, without re-entering payment settlement.
      const reauthorize =
        authResult?.grantId && !isOwnerView(authResult)
          ? async () => {
              const live = await deps.auth.authorizeBuilderRead({
                ...authInput,
                metadataOnly: true,
              });
              if (
                live?.grantId !== authResult.grantId ||
                live?.builder !== authResult.builder ||
                live?.grantRevision !== authResult.grantRevision
              )
                throw new GrantRequiredError({
                  reason: "The read grant changed during delivery",
                });
            }
          : undefined;
      // `served` is the stream head the read decision chose and validated.
      // It is passed through as is: settlement never looks the head up again.
      const settle = async (
        served?: { scope: string; version: number } | null,
      ): Promise<void> => {
        if (!settleLast) return;
        const settled = deps.auth.authorizeBuilderRead(
          served ? { ...authInput, servedEntry: served } : authInput,
        );
        // The body is in memory here: a caller that gave up must not keep it.
        await (inProcess ? untilAborted(settled, request.signal) : settled);
      };

      // Select the body after auth and before deletion or payment. A file's
      // version and re-add marker authorize that file, not canonical rows.
      // `?view=stored` asks for the stored file's body, so it never reads the
      // canonical view either.
      const latest =
        mode === "unswitched" &&
        fileIdParam === undefined &&
        atParam === undefined &&
        view === null
          ? await deps.legacyScopeView?.readLatest(scopeResult.scope)
          : undefined;
      // On serves database stream views or a refusal, including historical
      // selectors. Only Off reaches the separate legacy body path below.
      const latestRead =
        fileIdParam === undefined && atParam === undefined && view === null;
      if (mode === "switched") {
        let ownerNotes: OwnerNotes | undefined;
        if (!deps.streamSyncRead) {
          return errorResponse(
            503,
            "STREAM_READ_UNAVAILABLE",
            "Stream reads are not available",
          );
        }
        // No older version has a body to serve: the connection log keeps
        // none per stream. A selector (`fileId`, `at`, `view=stored`) reads
        // nothing; a read without one serves the installed records.
        if (!latestRead)
          return errorResponse(
            410,
            "STREAM_HISTORY_UNAVAILABLE",
            "Older versions are not available",
          );
        const ownApp = await ownAppReadStatus(deps, authResult);
        const charge =
          ownApp instanceof Response || inProcess?.metadataOnly
            ? null
            : readCharge(deps, scopeResult.scope, authResult, ownApp);
        // Before the body is resolved: data never uploaded has no registered
        // head, and would otherwise be reported as missing.
        if (charge) assertPaidReadsAllowed(deps);
        const readInput = {
          scope: scopeResult.scope,
          connection: url.searchParams.get("connection"),
          cursor: url.searchParams.get("cursor"),
          legacyFile: false,
          isOwnerView: isOwnerView(authResult),
          includeIncomplete:
            options.includeIncomplete === true ||
            (!inProcess && isOwnerView(authResult)),
          requireComplete: url.searchParams.get("requireComplete") === "true",
          requireRegistered: charge !== null,
          signal: request.signal,
        };
        // An in-process caller (MCP) reads the body whole, to check or parse
        // it: it takes the body in memory, and a large alias is refused as it
        // was before alias paging. Only a read answered to a client streams a
        // body that waits in a file.
        const onDemand = deps.streamSyncRead.onDemand?.forGrant([
          scopeResult.scope,
        ]);
        const streamReads = onDemand ?? deps.streamSyncRead;
        // A view has no raw bytes. Refused before any charge, log or
        // fulfilment, so a caller never pays for a read it cannot use.
        const notRaw = () =>
          jsonResponse(
            {
              error: "STREAM_VIEW_NOT_RAW",
              message: `Scope "${scopeResult.scope}" is served from its stream view, which has no raw binary content.`,
              scope: scopeResult.scope,
            },
            { status: 409 },
          );
        if (inProcess && wantsRawContent && onDemand) {
          // Its body would fill a server that has little memory for nothing.
          const { scopes } = await onDemand.list({
            canRead: (scope) => scope === scopeResult.scope,
            includeIncomplete: options.includeIncomplete === true,
          });
          if (scopes.length > 0) return notRaw();
        }
        await inProcess?.beforeBody?.();
        const decision: StreamedReadDecision =
          !inProcess && streamReads.resolveStreaming
            ? await streamReads.resolveStreaming(readInput)
            : await streamReads.resolve(readInput);
        if (decision.kind === "local_pending") {
          await decision.body.cancel();
          return errorResponse(
            404,
            "STREAM_DATA_NOT_FOUND",
            "No complete stream data is available for this scope",
            decision,
          );
        }
        if (decision.kind === "unavailable" && decision.reason === "deleted") {
          throw new DataDeletedError({ scope: scopeResult.scope });
        }
        if (
          decision.kind === "pass" ||
          decision.kind === "legacy" ||
          decision.kind === "unavailable"
        ) {
          ownerNotes = decision;
        }
        const refusal = streamSyncRefusal(decision);
        if (refusal) return refusal;
        if (inProcess && wantsRawContent && decision.kind === "view") {
          await decision.body.cancel();
          return notRaw();
        }
        if (decision.kind === "view") {
          const authorizeDelivery =
            charge ||
            request.headers.has("x-payment") ||
            readInput.cursor !== null ||
            decision.assertCurrent
              ? async () => {
                  await reauthorize?.();
                  await decision.assertCurrent?.();
                }
              : undefined;
          if (ownApp instanceof Response) {
            await decision.body.cancel();
            return ownApp;
          }
          if (
            !charge &&
            (!inProcess || deps.paymentEnabled) &&
            !isOwnerView(authResult) &&
            request.headers.has("x-payment")
          ) {
            await decision.body.cancel();
            return errorResponse(
              409,
              "PAID_READ_CHANGED",
              "This read no longer accepts the original payment",
            );
          }
          notifyDataRead(deps, { scope: scopeResult.scope });
          let paymentResponseHeader: string | undefined;
          // Cancel the selected body on refusal, including a prepared alias
          // whose bytes are waiting in a file.
          let checked = decision;
          try {
            if (!decision.spooled) {
              checked = await validateStreamBody(decision, inProcess);
            }
            if (charge) {
              if (!decision.served) {
                await checked.body.cancel();
                return streamSyncRefusal({ kind: "read_not_registered" })!;
              }
              const paid = await mutations!.payForRead(
                deps,
                request,
                charge,
                {
                  scope: scopeResult.scope,
                  servedEntry: decision.served,
                  authorizeDelivery,
                  finalizedView: decision.finalizedView,
                  paymentQuery: inProcess?.paymentQuery,
                },
                inProcess,
              );
              if (paid.kind === "refused") {
                await checked.body.cancel();
                return paid.response;
              }
              paymentResponseHeader = paid.paymentResponseHeader;
            }
            await settle(decision.served);
            return await serveStreamSyncView(deps, request, {
              scope: scopeResult.scope,
              grantId,
              authResult,
              decision: checked,
              paymentResponseHeader,
              authorizeDelivery,
              inProcess,
            });
          } catch (error) {
            // A body already read or locked rejects the cancel: it has ended.
            await checked.body.cancel().catch(() => undefined);
            if (paymentResponseHeader && error instanceof ProtocolError) {
              const refused = protocolErrorResponse(error);
              refused.headers.set("X-PAYMENT-RESPONSE", paymentResponseHeader);
              return refused;
            }
            throw error;
          }
        }
        return errorResponse(
          404,
          "STREAM_DATA_NOT_FOUND",
          "No complete stream data is available for this scope",
          ownerNotes,
        );
      }

      // The deletion history comes with the body the view chose, never from
      // a later ownership query a concurrent write could change.
      const canonicalOwned =
        latest !== undefined && deletionHistoryOf(latest) === "canonical";

      // Deletion gate, after auth (so unauthenticated callers learn nothing)
      // and before payment (so nobody is charged for deleted data). Covers
      // both a stale local copy of a tombstoned scope and a local miss.
      await assertScopeNotDeleted(
        deps,
        scopeResult.scope,
        canonicalOwned ? undefined : selectedEntry,
        canonicalOwned ? "canonical" : "file",
      );

      if (view === "stored" && !isOwnerView(authResult)) {
        return errorResponse(
          403,
          "FORBIDDEN",
          "Only the owner can read the stored view",
        );
      }

      // Refused here, before the demand below: a read the owner's storage
      // choice refuses must not start a recompute either.
      const ownApp = await ownAppReadStatus(deps, authResult);
      const charge =
        ownApp instanceof Response
          ? null
          : readCharge(deps, scopeResult.scope, authResult, ownApp);
      if (charge) assertPaidReadsAllowed(deps);

      // Demand: this authorized read is what pays for a recompute of a
      // derivative whose sources have moved on. It runs after the gates
      // above (an unauthenticated or refused read must never spend an
      // inference call) and before the payment dance, because the status
      // route grants the same caller the same trigger for free — gating it
      // on payment would buy nothing and would leave a never-computed
      // answer unreachable through this route. Nothing here blocks: a
      // previous version is served now, the fresh one lands in a later read.
      notifyDataRead(deps, { scope: scopeResult.scope });

      // A canonical scope's latest body is the canonical view, and only it:
      // a refusal is answered, never replaced by the legacy file. Explicit
      // versions stay legacy history. Read before payment, so a builder is
      // never challenged or charged for a read that is then refused.
      if (latest?.kind === "refused") {
        return legacyViewRefusalResponse(scopeResult.scope, latest.refusal);
      }

      // X402 payment dance for builder reads (see `readCharge`).
      if (ownApp instanceof Response) return ownApp;
      if (charge && latest?.kind === "canonical") {
        return legacyViewRefusalResponse(scopeResult.scope, {
          status: "unavailable",
          reason: "paid_read_unsupported",
        });
      }
      if (charge) {
        const paid = await mutations!.payForRead(deps, request, charge, {
          scope: scopeResult.scope,
          fileIdParam,
          atParam,
        });
        if (paid.kind === "refused") return paid.response;
        paymentResponseHeader = paid.paymentResponseHeader;
      }

      const headers: Record<string, string> = {};
      if (ownApp) headers["X-Vana-Payment-Exemption"] = "own-app";
      headers["X-Vana-Data-Source"] =
        latest?.kind === "canonical" ? "canonical" : "legacy";
      let envelope: DataFileEnvelope;
      let servedFileId: string | undefined;
      if (latest?.kind === "canonical") {
        envelope = latest.envelope;
        headers.ETag = `"${latest.revision}"`;
      } else {
        const result = await readDataContract({
          storage: deps.storage,
          scopeParam: scopeResult.scope,
          // An in-process read names the version it selected above, so the
          // body served is the version the payment and fulfilment name.
          fileId: inProcess
            ? (fileIdParam ?? selectedEntry?.fileId ?? undefined)
            : fileIdParam,
          at: atParam,
          ...(view === "stored" ? { view } : {}),
        });
        if (!result.ok) {
          if (result.status === 404) {
            // The entry selected above can vanish before the read (a sync
            // reconcile applying a tombstone concurrently); answer 410, not
            // 404, when that is why.
            await assertScopeNotDeleted(deps, scopeResult.scope, undefined);
          }
          return contractErrorResponse(result);
        }
        envelope = result.envelope;
        servedFileId = fileIdParam ?? selectedEntry?.fileId ?? undefined;
      }

      const servedEnvelope = isOwnerView(authResult)
        ? envelope
        : redactEnvelopeForGrantee(envelope);
      // An in-process raw read is refused, or decoded, before it pays or logs.
      // HTTP keeps its order: the same checks run after the access log.
      let rawBinary: ReturnType<typeof decodeBinaryEnvelope> | undefined;
      if (inProcess && wantsRawContent) {
        if (!isBinaryEnvelope(servedEnvelope)) {
          return jsonResponse(
            {
              error: "NOT_BINARY_SCOPE",
              message: `Scope "${scopeResult.scope}" does not expose raw binary content.`,
            },
            { status: 400, headers },
          );
        }
        rawBinary = decodeBinaryEnvelope(servedEnvelope);
        inProcess.onRawSelected?.({
          fileId: servedFileId,
          collectedAt: envelope.collectedAt,
        });
      }
      // A JSON read is checked against the body it will serve, before it pays.
      if (inProcess && !wantsRawContent) {
        await inProcess.validateBody?.(servedEnvelope, {
          fromStreamView: false,
        });
      }
      // Every refusal above has run; only a read that will be served pays.
      await settle();

      const logId = deps.createLogId?.() ?? crypto.randomUUID();
      const timestamp = (deps.now ?? (() => new Date()))().toISOString();
      const ipAddress =
        request.headers.get("x-forwarded-for") ??
        request.headers.get("x-real-ip") ??
        "unknown";
      const userAgent = request.headers.get("user-agent") ?? "unknown";
      const loggedGrantId = authResult?.grantId ?? grantId ?? "unknown";
      const loggedBuilder = authResult?.builder ?? "unknown";
      if (options.inProcess?.logAccess !== false) {
        await deps.accessLogWriter.write({
          logId,
          grantId: loggedGrantId,
          builder: loggedBuilder,
          action: "read",
          scope: scopeResult.scope,
          timestamp,
          ipAddress,
          userAgent,
        });
      }
      const reportReadFulfillment = () => {
        if (!authResult?.grantId || !authResult.builder) return;
        if (options.inProcess) {
          options.inProcess.onServed({
            scope: scopeResult.scope,
            builder: authResult.builder,
            grantId: authResult.grantId,
            fileId: servedFileId,
            logId,
            ipAddress,
            servedAt: timestamp,
            userAgent,
          });
          return;
        }
        reportPersonalServerReadFulfillment(deps, {
          builder: authResult.builder,
          fileId: servedFileId,
          grantId: authResult.grantId,
          ipAddress,
          logId,
          outcome: "served",
          scope: scopeResult.scope,
          servedAt: timestamp,
          source: "api",
          userAgent,
        });
      };

      if (paymentResponseHeader) {
        headers["X-PAYMENT-RESPONSE"] = paymentResponseHeader;
      }

      // `?content=raw` streams the decoded bytes of a binary envelope with its
      // original media type, so a builder can download the file directly. The
      // X-PAYMENT-RESPONSE header (if any) rides along on the raw response too.
      if (wantsRawContent) {
        if (!isBinaryEnvelope(servedEnvelope)) {
          return jsonResponse(
            {
              error: "NOT_BINARY_SCOPE",
              message: `Scope "${scopeResult.scope}" does not expose raw binary content.`,
            },
            { status: 400, headers },
          );
        }
        const decoded = rawBinary ?? decodeBinaryEnvelope(servedEnvelope);
        headers["Content-Type"] = decoded.mimeType;
        headers["Content-Length"] = String(decoded.bytes.length);
        if (decoded.filename) {
          headers["Content-Disposition"] = binaryContentDisposition(
            decoded.filename,
          );
        }
        if (decoded.metadata !== undefined) {
          headers["X-Vana-Metadata"] = stringifyMetadataHeader(
            decoded.metadata,
          );
        }
        const response = new Response(decoded.bytes as unknown as BodyInit, {
          status: 200,
          headers,
        });
        return response;
      }
      const response = jsonResponse(servedEnvelope, {
        headers,
      });
      reportReadFulfillment();
      return response;
    }

    if (request.method === "POST" && mutations) {
      return await mutations.ingest({ request, deps, url, mode, scopeParam });
    }

    if (request.method === "DELETE" && mutations) {
      return await mutations.deleteScope({
        request,
        deps,
        url,
        mode,
        scopeParam,
      });
    }

    return methodNotAllowed();
  }, logContext);
}

export async function handlePersonalServerAccessLogsRequest(
  request: Request,
  deps: PersonalServerAccessLogsApiDeps,
  options: PersonalServerApiDispatchOptions = {},
): Promise<Response> {
  return withApiErrors(async () => {
    const url = new URL(request.url);
    const pathname = stripBasePath(url.pathname, options.basePath);
    if (pathname !== "/" && pathname !== "") return notFound();
    if (request.method !== "GET") return methodNotAllowed();
    await deps.auth.authorizeOwner(request);
    return contractResponse(
      await listAccessLogsContract({
        accessLogReader: deps.accessLogReader,
        cursor: url.searchParams.get("cursor"),
        limit: url.searchParams.get("limit"),
        offset: url.searchParams.get("offset"),
      }),
    );
  });
}

export async function handlePersonalServerSyncRequest(
  request: Request,
  deps: PersonalServerSyncApiDeps,
  options: PersonalServerApiDispatchOptions = {},
): Promise<Response> {
  return withApiErrors(
    async () => {
      const url = new URL(request.url);
      const pathname = stripBasePath(url.pathname, options.basePath);

      if (pathname === "/trigger") {
        if (request.method !== "POST") return methodNotAllowed();
        await deps.auth.authorizeOwner(request);
        return contractResponse(
          await triggerSyncContract(deps.syncManager, {
            whenChanged: url.searchParams.get("when") === "changed",
          }),
        );
      }

      if (pathname === "/status") {
        if (request.method !== "GET") return methodNotAllowed();
        await deps.auth.authorizeOwner(request);
        return contractResponse(getSyncStatusContract(deps.syncManager));
      }

      if (pathname.startsWith("/file/")) {
        if (request.method !== "POST") return methodNotAllowed();
        await deps.auth.authorizeOwner(request);
        const fileId = decodeURIComponent(pathname.slice("/file/".length));
        deps.logger?.info?.(
          { fileId },
          "File sync requested, triggering full sync",
        );
        return contractResponse(
          await syncFileContract({
            fileId,
            syncManager: deps.syncManager,
          }),
        );
      }

      return notFound();
    },
    {
      logger: deps.logger,
      route: `${request.method} ${options.basePath ?? "/v1/sync"}`,
    },
  );
}

export async function handlePersonalServerGrantsRequest(
  request: Request,
  deps: PersonalServerGrantsApiDeps,
  options: PersonalServerApiDispatchOptions = {},
): Promise<Response> {
  return withApiErrors(async () => {
    const url = new URL(request.url);
    const pathname = stripBasePath(url.pathname, options.basePath);

    if (pathname === "/" || pathname === "") {
      await deps.auth.authorizeOwner(request);
      if (!deps.gateway) {
        return errorResponse(
          500,
          "SERVER_NOT_CONFIGURED",
          "Gateway is not configured",
        );
      }
      if (request.method === "GET") {
        return contractResponse(
          await listGrantsContract({
            gateway: deps.gateway,
            serverOwner: deps.serverOwner,
          }),
        );
      }
      if (request.method === "POST") {
        const parsed = await parseJsonObjectBody(request);
        if (!parsed.ok) return contractResponse(parsed.result);
        // Canary createGrant doesn't need a clock — grantVersion defaults
        // to "1" and callers re-registering pass a strictly higher value.
        return contractResponse(
          await createGrantContract({
            gateway: deps.gateway,
            serverOwner: deps.serverOwner,
            serverSigner: deps.serverSigner,
            body: parsed.body,
          }),
        );
      }
      return methodNotAllowed();
    }

    if (pathname === "/verify") {
      if (request.method !== "POST") return methodNotAllowed();
      const parsed = await parseJsonObjectBody(request);
      if (!parsed.ok) return contractResponse(parsed.result);
      return contractResponse(
        await verifyGrantContract({
          body: parsed.body,
          gatewayConfig: deps.gatewayConfig,
        } satisfies VerifyGrantContractInput),
      );
    }

    if (pathname.startsWith("/")) {
      if (request.method !== "DELETE") return methodNotAllowed();
      await deps.auth.authorizeOwner(request);
      if (!deps.gateway) {
        return errorResponse(
          500,
          "SERVER_NOT_CONFIGURED",
          "Gateway is not configured",
        );
      }
      return contractResponse(
        await revokeGrantContract({
          gateway: deps.gateway,
          serverOwner: deps.serverOwner,
          serverSigner: deps.serverSigner,
          grantId: decodeURIComponent(pathname.slice(1)),
        }),
      );
    }

    return notFound();
  });
}

export async function handlePersonalServerConfigRequest(
  request: Request,
  deps: PersonalServerConfigApiDeps,
): Promise<Response> {
  return withApiErrors(async () => {
    await deps.auth.authorizeOwner(request);
    if (request.method === "GET") {
      try {
        return jsonResponse(await deps.readConfig());
      } catch (err) {
        const kind =
          err instanceof Error &&
          "code" in err &&
          (err as { code?: string }).code === "ENOENT"
            ? "not-found"
            : "read";
        return contractResponse(configReadErrorContract(kind));
      }
    }
    if (request.method === "PUT") {
      const parsed = await parseJsonObjectBody(request);
      if (!parsed.ok) return contractResponse(parsed.result);
      const result = validateServerConfigContract(parsed.body);
      if (!result.ok) return contractResponse(result);
      try {
        await deps.writeConfig((result.body as { config: unknown }).config);
      } catch {
        return contractResponse(configWriteErrorContract());
      }
      return contractResponse(result);
    }
    return methodNotAllowed();
  });
}

export async function handlePersonalServerOauthTokenRequest(
  request: Request,
  deps: PersonalServerOauthTokenApiDeps,
): Promise<Response> {
  return withApiErrors(async () => {
    if (request.method !== "POST") return methodNotAllowed();
    const contentType = request.headers.get("content-type") ?? "";
    if (!contentType.includes("application/x-www-form-urlencoded")) {
      return jsonResponse(
        {
          error: "invalid_request",
          error_description:
            "Content-Type must be application/x-www-form-urlencoded",
        },
        { status: 400 },
      );
    }
    const result = await oauthTokenContract({
      body: new URLSearchParams(await request.text()),
      authorizationHeader: request.headers.get("authorization"),
      tokenStore: deps.tokenStore,
      controlPlaneSecret: deps.controlPlaneSecret,
      deviceSessions: deps.deviceSessions,
      randomToken: deps.randomToken,
      now: deps.now,
      safeCompare: deps.safeCompare,
    });
    return jsonResponse(result.body, {
      status: result.status,
      headers: result.headers,
    });
  });
}

export type { DataReadPolicyPorts };

export {
  handleOuraCollectionRequirementsRequest,
  readOuraCollectionRequirements,
  OURA_LEGACY_TAKEOVER_CONTRACT,
} from "./oura-collection-requirements.js";

export {
  createScopeUploadRegistry,
  ScopeUploadError,
  SCOPE_UPLOAD_MAX_BATCH_BYTES,
  SCOPE_UPLOAD_IDLE_TIMEOUT_MS,
  type ScopeUploadRegistry,
  type ScopeUploadRegistryOptions,
} from "./scope-uploads.js";

export {
  prepareScopeUploadBatches,
  type PreparedScopeUploadBatch,
} from "./scope-upload-batches.js";
export * from "./pdpp-records-list.js";
export type {
  OnDemandGrantReads,
  OnDemandRequestReads,
  OnDemandStreamReads,
  StreamSourceNotice,
} from "./on-demand-reads.js";
export { parseRecordQuery } from "./pdpp-record-query.js";
export * from "./pdpp-cursor-seal.js";
