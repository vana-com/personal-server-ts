import { withStrictMcpGrantRegistration } from "@opendatalabs/personal-server-ts-core/mcp";
import { grantBlobStore } from "./localdb/grant-blobs.js";
import type {
  LocalSync,
  LocalHistory,
  RecordQuery,
  ConnectionLink,
  ViewChanges,
} from "@opendatalabs/personal-server-ts-core/localdb";
import { ouraRoutes } from "./routes/oura.js";
import {
  streamSyncSeedRoutes,
  type StreamSyncSeedRouteDeps,
} from "./routes/stream-sync-seed.js";
import { streamSyncRunsRoutes } from "./routes/stream-sync-runs.js";
import {
  streamSyncReadStatusRoutes,
  type StreamSyncReadStatusRouteDeps,
} from "./routes/stream-sync-read-status.js";
import { ownerConnectorsRoutes } from "./routes/owner-connectors.js";
import { accountModeRoutes } from "./routes/account-mode.js";
import { drkStanzaRoutes } from "./routes/drk-stanza.js";
import type { DrkStanzaService } from "./drk/stanza.js";
import type { DrkStatus } from "./drk/live-owner-keys.js";
import { randomUUID } from "node:crypto";
import type { DurableAdditionsService } from "@opendatalabs/personal-server-ts-core/additions";
import { Hono } from "hono";
import type { Context } from "hono";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import { PdppError } from "@opendatalabs/personal-server-ts-core/errors/pdpp";
import type { RunIntake } from "@opendatalabs/personal-server-ts-core/stream-sync";
import type { IndexManager } from "@opendatalabs/personal-server-ts-core/storage/index";
import type { HierarchyManagerOptions } from "@opendatalabs/personal-server-ts-core/storage/hierarchy";
import {
  createLegacyWriteSeal,
  type LegacyWriteSeal,
} from "@opendatalabs/personal-server-ts-core/storage/legacy-write-seal";
import { unwiredLegacyWriteSeal } from "./storage/unwired-legacy-write-seal.js";
import type {
  DataPortabilityGatewayConfig,
  GatewayClient,
} from "@opendatalabs/vana-sdk/node";
import type { ServerConfig } from "@opendatalabs/personal-server-ts-core/schemas";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import type { AccessLogReader } from "@opendatalabs/personal-server-ts-core/logging/access-reader";
import type {
  ConnectionDeletePort,
  PersonalServerReadFulfillmentReporter,
  StreamSyncReadPort,
} from "@opendatalabs/personal-server-ts-core/api";
import {
  accountStorageModeFor,
  deleteCanonicalSource,
  holdReadRecords,
  type CanonicalSourceDeleteDeps,
} from "@opendatalabs/personal-server-ts-core/api";
import type { StreamScopeResolver } from "@opendatalabs/personal-server-ts-core/stream-sync-read";
import {
  accountStorageModeOf,
  type ModeAuthority,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { healthRoute, type HealthDeps } from "./routes/health.js";
import { createServerApiAuth } from "./api-auth.js";
import { corsMiddleware } from "./middleware/cors.js";
import { hostedReads } from "./middleware/hosted-reads.js";
import {
  arrivedOnLoopbackListener,
  isSameOriginLoopbackRequest,
  requireLoopbackListener,
} from "./middleware/local-listener.js";
import { dataRoutes } from "./routes/data.js";
import { writeSessionRoutes } from "./routes/write-session.js";
import {
  createInMemoryWriteProofReplayStore,
  createInMemoryWriteSessionStore,
  type WriteProofReplayStore,
  type WriteSessionStore,
} from "@opendatalabs/personal-server-ts-core/write";
import { derivativesRoutes } from "./routes/derivatives.js";
import { grantsRoutes } from "./routes/grants.js";
import { accessLogsRoutes } from "./routes/access-logs.js";
import { syncRoutes, type SyncRouteDeps } from "./routes/sync.js";
import {
  executeMcpConnectionRequest,
  mcpActivityRoutes,
  mcpConnectionsRoutes,
  mcpOAuthRoutes,
  mcpStreamableHttpRoutes,
} from "./routes/mcp.js";
import { enclaveMcpRoutes } from "./routes/enclave-mcp.js";
import { enclaveFleetRoutes } from "./routes/enclave-fleet.js";
import {
  McpActivityRecorder,
  requestedDataScopes,
  searchScopeLimit,
  createInMemoryMcpConnectionStore,
  createInMemoryMcpOAuthAuthorizationStore,
  isMcpHandshake,
  type McpConnectionStore,
  type McpOAuthAuthorizationStore,
  type McpOAuthClientStore,
  type McpScopeRequestApprovalUrlHook,
} from "@opendatalabs/personal-server-ts-core/mcp";
import { uiConfigRoutes } from "./routes/ui-config.js";
import { uiRegistrationRoutes } from "./routes/ui-registration.js";
import { uiRoute } from "./routes/ui.js";
import {
  authDeviceRoutes,
  createDeviceSessionLookup,
} from "./routes/auth-device.js";
import { oauthTokenRoutes } from "./routes/oauth-token.js";
import {
  pdppAsMetadataHandler,
  pdppAuthRoutes,
  type PdppAuthRouteDeps,
} from "./routes/pdpp-auth.js";
import { pdppDeclarationRoutes } from "./routes/pdpp-declarations.js";
import type { MutableDeclarationRegistry } from "./pdpp/declaration-registry.js";
import type {
  HydrateScopesOptions,
  PdppImporter,
  ScopeDeletionTracker,
  SyncManager,
  ScopeLoad,
} from "@opendatalabs/personal-server-ts-core/sync";
import {
  failedLoad,
  scopePatternCovers,
} from "@opendatalabs/personal-server-ts-core/sync";
import type { ServerSigner } from "@opendatalabs/personal-server-ts-core/signing";
import type { LineageGatewayPort } from "@opendatalabs/personal-server-ts-core/lineage";
import type {
  QuestionStore,
  RecomputeScheduler,
} from "@opendatalabs/personal-server-ts-core/derivatives";
import type {
  DataStoragePort,
  RuntimeAvailabilityPort,
} from "@opendatalabs/personal-server-ts-core/ports";
import type { TokenStore } from "./token-store.js";
import type { Logger } from "pino";
import { enclaveJobRoutes } from "./routes/enclave-jobs.js";
import type { JobRequestEnvelope } from "@opendatalabs/vana-sdk/protocol/jobs";
import type { JobExecuteResponse } from "./jobs/types.js";
import {
  pdppRecordsRoutes,
  type PdppChainEnforcementPort,
} from "./routes/pdpp-records.js";
import { pdppInstanceBindingRoutes } from "./routes/pdpp-instance-bindings.js";
import {
  pdppConnectionRoutes,
  type PdppConnectionRouteDeps,
} from "./routes/pdpp-connections.js";
import { pdppBlobsRoutes } from "./routes/pdpp-blobs.js";
import { pdppWellKnownRoutes } from "./routes/pdpp-well-known.js";
import type { createSqliteRecordStore } from "./storage/pdpp-records-sqlite-store.js";
import type { PdppAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import type { LegacyScopeViewPort } from "@opendatalabs/personal-server-ts-core/storage/legacy-scope-view";
import type {
  PdppRecordStore,
  PdppReplicaReads,
  StreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";

export interface IdentityInfo {
  address: `0x${string}`;
  publicKey: `0x${string}`;
  serverId: string | null;
}

export interface AppDeps {
  additions?: DurableAdditionsService;
  logger: Logger;
  version: string;
  startedAt: Date;
  indexManager: IndexManager;
  hierarchyOptions: HierarchyManagerOptions;
  serverOrigin: string | (() => string);
  localApprovalOrigin?: string | (() => string | undefined);
  serverOwner?: `0x${string}`;
  identity?: IdentityInfo;
  gateway: GatewayClient;
  gatewayConfig?: DataPortabilityGatewayConfig & { url?: string };
  config?: ServerConfig;
  accessLogWriter: AccessLogWriter;
  accessLogReader: AccessLogReader;
  readFulfillmentReporter?: PersonalServerReadFulfillmentReporter;
  cloudMode?: boolean;
  devToken?: string;
  /**
   * Port of the loopback-only auth listener. The dev UI subtree and the
   * signature-free device-login approval are served only to connections
   * that arrived on it (never via the tunnel).
   */
  localApprovalPort?: number;
  /**
   * Main server port; a loopback-port collision disables the dev UI and the
   * signature-free device-login approval.
   */
  serverPort?: number;
  /** Dev UI only: present when the server holds the raw owner signature. */
  ownerSignature?: `0x${string}`;
  ownerPrivateKey?: `0x${string}`;
  /** `PUT /v1/owner/drk-stanza`; mounted only when set (spec 4.9). */
  drkStanza?: DrkStanzaService;
  /** The DRK this server holds, for `/health`; null on the signature only. */
  drkStatus?: () => DrkStatus | null;
  accessToken?: string;
  configPath?: string;
  syncManager?: SyncManager | null;
  /** Desktop seed intake (§2.9); Account mode gates the host database capability. */
  streamSyncSeed?: StreamSyncSeedRouteDeps["streamSyncSeed"];
  /** Last finished legacy store import report, for `read-status?audit=1`. */
  legacyStoreImport?: StreamSyncReadStatusRouteDeps["legacyStoreImport"];
  /** Run intake (V2 §2); absent when stream sync writing is off. */
  streamSyncIntake?: RunIntake;
  localSync?: () => Promise<LocalSync>;
  /** The recorder the database is opened with (`GET /v1/sync/events`). */
  viewChanges?: ViewChanges;
  localFile?: SyncRouteDeps["localFile"];
  history?: LocalHistory;
  /** The stream-sync writer's connection delete (`DELETE /v1/owner/connectors/:id`). */
  streamSyncConnectionDelete?: ConnectionDeletePort | null;
  /** Verified manifest ownership for canonical source deletion. */
  streamScopeResolver?: () => StreamScopeResolver;
  /**
   * False once the host is shutting down: stream-sync requests then answer
   * 503 before they start a file operation, so the home can close and drain.
   */
  streamSyncAdmitting?: () => boolean;
  /** Read-side tombstone memory; reads of a deleted scope answer 410. */
  scopeDeletions?: ScopeDeletionTracker;
  serverSigner?: ServerSigner;
  tokenStore?: TokenStore;
  runtimeAvailability?: RuntimeAvailabilityPort;
  dataStorage?: DataStoragePort;
  /**
   * The seal legacy writes through the routes here become durable behind. The
   * host passes the seal of its one account-mode authority (the same one its
   * storage was built with). Without it the app derives one from
   * `accountModeAuthority`, and with neither it refuses every legacy write as
   * unknown. Only matters to a route that builds its own fallback storage or
   * finalizes a chunked import; a given `dataStorage` carries its own seal.
   */
  legacyWriteSeal?: LegacyWriteSeal;
  /** Canonical latest bodies for GET /v1/data; absent = file reads only. */
  legacyScopeView?: LegacyScopeViewPort;
  canonicalSourceDelete?: CanonicalSourceDeleteDeps;
  /** Stream-sync reads; absent = reads as before. */
  streamSyncRead?: StreamSyncReadPort;
  /**
   * Gateway base URL — wired into the data route so the GET handler can
   * forward validated X-PAYMENTs to POST /v1/escrow/pay via direct fetch.
   */
  gatewayUrl?: string;
  /**
   * When true, GET /v1/data/:scope enforces X402 payment on every read.
   * Off-by-default to keep dev / test setups frictionless.
   */
  paymentEnabled?: boolean;
  ownAppAccountUrl?: string;
  /**
   * Lifetime in seconds of grants the server signs itself for MCP
   * connections (OAuth approve, scope-request approve with no live grant).
   * Unset or 0 signs perpetual grants (the default).
   */
  mcpGrantTtlSeconds?: number;
  /** Derivative data: gateway lineage access for the data routes. */
  lineageGateway?: LineageGatewayPort;
  /**
   * Derivative compute layer (docs/derivative-data-api.md, "Compute").
   * Absent = /v1/derivatives answers 503 and writes trigger no recompute.
   */
  derivativeCompute?: {
    store: QuestionStore;
    scheduler: RecomputeScheduler;
  } | null;
  /**
   * PDPP record importer for locally-ingested envelopes. The bootstrap passes
   * the same stable delegate it gives the sync download worker, so both
   * arrival routes — gateway sync and local owner-authenticated POST —
   * import through one importer into one store. Absent = no PDPP mounted,
   * and `$pdpp` envelopes are stored and indexed exactly as before.
   */
  pdppImporter?: PdppImporter;
  /**
   * The account-mode module: the only source of the account's storage mode.
   * The legacy write gate, the data routes and every MCP engine read the port
   * derived from it, and no option supplies a mode separately. When wired, the
   * owner-authenticated `POST /v1/account-mode/evidence` and
   * `POST /v1/account-mode/import-done` routes mount. Absent = unknown: every
   * legacy write answers a retryable 503.
   */
  accountModeAuthority?: ModeAuthority;
  /**
   * An always-on server: establish the mode as of now. Never rejects: a failed
   * check leaves the mode unknown. Absent = the mode stays unknown.
   */
  refreshAccountMode?: () => Promise<void>;
  getTunnelStatus?: HealthDeps["getTunnelStatus"];
  /**
   * Invoked when the /ui/api registration route confirms the server is
   * registered with the gateway (fresh or pre-existing), so a
   * registration-gated tunnel can start immediately instead of waiting for
   * the bootstrap's gateway poll (BUI-611).
   */
  onServerRegistered?: (serverId: string | null) => void;
  /**
   * MCP connection store shared between the `/mcp/:token` Streamable HTTP
   * endpoint and the owner `/v1/mcp/connections` management surface. Defaults
   * to an in-memory store so the routes are wired up out of the box; pass an
   * IndexedDB-backed (or persistent) store for production.
   */
  mcpConnectionStore?: McpConnectionStore;
  mcpOAuthAuthorizationStore?: McpOAuthAuthorizationStore;
  /** DCR client names; defaults to in-memory (lost on restart). */
  mcpOAuthClientStore?: McpOAuthClientStore;
  mcpOAuthApprovalUrl?: string | (() => string);
  /**
   * PDPP Core v0.1 Authorization Server. Absent = the `/pdpp/v1` surface is
   * not mounted, and existing OAuth/MCP behavior is unchanged. This is a
   * separate authority from `tokenStore`: PDPP tokens are grant-bound and
   * live in their own store (spec §8 forbids a second grant authority behind
   * one enforcement path).
   */
  pdppAuth?: PdppAuthRouteDeps;
  /** Connection registry routes can run with canonical record routes off. */
  pdppConnections?: PdppConnectionRouteDeps;
  /**
   * Operator-authenticated declaration submission. Absent (or with no
   * operator token) leaves the route unmounted and the declaration set
   * exactly as config made it — the pre-existing behavior.
   */
  pdppDeclarations?: {
    registry: MutableDeclarationRegistry;
    supportedConnectors: string[];
    /** Absent = the route is not mounted at all. */
    operatorToken?: string;
  };
  /** See `CreateServerOptions.mcpScopeRequestApprovalUrl`. */
  mcpScopeRequestApprovalUrl?: McpScopeRequestApprovalUrlHook;
  mcpScopeRequestReviewHint?: string;
  /** See `CreateServerOptions.mcpExposeUnsharedScopes`. */
  mcpExposeUnsharedScopes?: boolean;
  /** See `CreateServerOptions.mcpScopeRequestGuidance`. */
  mcpScopeRequestGuidance?: boolean;
  /** Allow the owner to narrow connection scopes; default off. */
  mcpOwnerAccessEdit?: boolean;
  /** See `CreateServerOptions.mcpRequestableScopes`. */
  mcpRequestableScopes?: string[];
  mcpActivityRecorder?: McpActivityRecorder;
  /**
   * An always-on server: load scopes for one request, and say what each came
   * to. Checks the account mode first, with a check made after the call.
   * Absent = nothing can be loaded (sync is off).
   */
  mcpHydrateScopes?: (
    scopes: string[],
    options?: HydrateScopesOptions,
  ) => Promise<ScopeLoad[]>;
  /**
   * The storage of one request on a server whose files are old downloads: only
   * what `loads` verified. `dataStorage` then answers for no scope at all.
   */
  loadedStorage?: (loads: readonly ScopeLoad[]) => DataStoragePort;
  /**
   * Write API session store shared between POST /v1/write/session (which
   * mints tokens) and the ingest endpoint (which redeems them). Defaults to
   * an in-memory store, mirroring the MCP connection store default.
   */
  writeSessionStore?: WriteSessionStore;
  /**
   * Replay guard for per-write proofs on delegated ingest. Defaults to an
   * in-memory store (api-auth); hosts may supply a shared one.
   */
  writeProofReplayStore?: WriteProofReplayStore;
  /**
   * `enclave` is an always-on server: its files are old downloads, so
   * `middleware/hosted-reads.ts` runs before the routes, every read loads its
   * scopes first, and every write is refused.
   */
  profile?: "standard" | "enclave";
  jobWorker?: (envelope: JobRequestEnvelope) => Promise<JobExecuteResponse>;
  /**
   * PDPP §4/§8 record model + Resource Server query surface. Absent = the
   * PDPP routes are not mounted; existing deployments are unaffected. When
   * present, all three must be present together (record store, token
   * resolution, and stream declarations are mutually required).
   */
  pdpp?: {
    connectionLink?: ConnectionLink;
    store: PdppRecordStore;
    /**
     * Required reader capability for every canonical-derived response:
     * record streams, pages, point reads, change feeds and blobs. The app
     * selects the reader from the authenticated token class. A host without
     * a replica receiver passes the canonical store for every reader; one
     * with a receiver passes `receiver.readStore`. The legacy `/v1/data` view
     * is composed by the host from the same capability
     * (`legacyScopeRecords`).
     */
    reads: PdppReplicaReads;
    bindingStore: ReturnType<typeof createSqliteRecordStore>;
    configuredMethods: Map<string, string[]>;
    auth: PdppAuthorizationService;
    declarations: StreamDeclarationRegistry;
    instancesForSubject?: (subjectId: string) => string[];
    instancesForSource?: (subjectId: string, sourceId: string) => string[];
    /** See `PdppRecordsDeps.readableInstancesForSource`. */
    readableInstancesForSource?: (
      subjectId: string,
      sourceId: string,
    ) => string[];
    /** See `PdppRecordsDeps.refreshHeldSources`. */
    refreshHeldSources?: () => Promise<void>;
    /** See `PdppRecordsDeps.heldStreamsOf`. */
    heldStreamsOf?: (instance: string) => readonly string[];
    sourceIdForConnector?: (connector: string) => string | undefined;
    readBlobBytes?: (
      blobId: string,
    ) => Promise<Uint8Array<ArrayBuffer> | undefined>;
    /** This resource server's own identifier, RFC 9728 `resource` member. */
    resource: string | (() => string);
    authorizationServers?: string[] | (() => string[]);
    /** Seals RS page cursors and `changes_since` tokens (RS item 21). */
    cursorSealKey?: Uint8Array;
    /** Design 2: client reads must hold a live chain entry (Vana-6.1). */
    chainEnforcement?: PdppChainEnforcementPort;
    /** A verified connector artifact digest, for an owner delete run. */
    artifactDigestFor?: (
      connector: string,
      version: string | null,
    ) => string | undefined;
  };
}

/** MCP endpoint and its OAuth discovery documents, served on both listeners. */
const MCP_PATH = "/mcp";
const MCP_WELL_KNOWN_PATHS = new Set([
  "/.well-known/oauth-protected-resource/mcp",
  "/.well-known/oauth-authorization-server",
]);

function isMcpPath(path: string): boolean {
  return (
    path === MCP_PATH ||
    path.startsWith(`${MCP_PATH}/`) ||
    MCP_WELL_KNOWN_PATHS.has(path)
  );
}

function streamSyncClosing(): ProtocolError {
  return new ProtocolError(
    503,
    "STREAM_SYNC_CLOSING",
    "Stream sync is shutting down on this server",
  );
}

export function createApp(deps: AppDeps): Hono {
  const app = new Hono();
  // One mode for every read and legacy write this server serves, derived
  // from the account-mode module and nothing else; with no module, the mode
  // is unknown and legacy writes refuse. Bound to this server's owner once,
  // here: every consumer below receives the bound view, which cannot be asked
  // about another account.
  const accountStorageMode = accountStorageModeFor(
    deps.accountModeAuthority
      ? accountStorageModeOf(deps.accountModeAuthority)
      : { read: () => "unknown" },
    deps.serverOwner,
  );
  const localSync = deps.localSync;
  const history: LocalHistory | undefined =
    deps.history ??
    (localSync
      ? {
          additions: async (input) =>
            (await localSync()).history.additions(input),
          versions: async (input) =>
            (await localSync()).history.versions(input),
          lineage: async (input) => (await localSync()).history.lineage(input),
        }
      : undefined);
  const onDemand = localSync ? undefined : deps.streamSyncRead?.onDemand;
  /**
   * `mcpHydrateScopes` loads files. For an account that reads streams it says
   * so, having checked the mode: then `onDemand` is what loads.
   */
  const loadsStreams = (loads: readonly ScopeLoad[]) =>
    onDemand !== undefined &&
    loads.some(
      (load) =>
        load.state === "failed" && load.reason === "stream_sync_unavailable",
    );
  // Absence is a missing host capability, not an unresolved connection.
  // Leave the query absent so switched routes use their typed refusal.
  const connectionLink = deps.pdpp?.connectionLink;
  const linkedQuery = async () => {
    const local = await localSync!();
    return local.recordsFor(connectionLink!);
  };
  const recordQuery: RecordQuery | undefined =
    localSync && connectionLink
      ? {
          listRecords: async (input) =>
            (await linkedQuery()).listRecords(input),
          getRecord: async (input) => (await linkedQuery()).getRecord(input),
          changesSince: async (input) =>
            (await linkedQuery()).changesSince(input),
          async *streamRecords(connection, stream) {
            yield* (await linkedQuery()).streamRecords(connection, stream);
          },
        }
      : undefined;
  const streamSyncRead: StreamSyncReadPort | undefined = localSync
    ? {
        resolve: async (input) => (await localSync()).resolver.resolve(input),
        resolveStreaming: async (input) =>
          (await localSync()).resolver.resolveStreaming(input),
        listScopes: async (input) =>
          (await localSync()).listing.listScopes(input),
      }
    : deps.streamSyncRead;
  // The one seal for the legacy writes these routes make durable: the host's
  // own, else one over the host's authority, else a seal that refuses (no
  // authority wired is unknown, never permission).
  // Source deletions this host has audited (`scope@tombstone version`), so a
  // retry or a sibling connector's follow-up delete writes no second entry.
  const legacyWriteSeal =
    deps.legacyWriteSeal ??
    deps.dataStorage?.legacyWriteSeal ??
    (deps.accountModeAuthority
      ? createLegacyWriteSeal({
          authority: deps.accountModeAuthority,
          owner: deps.serverOwner,
        })
      : unwiredLegacyWriteSeal());
  // One store for mint (POST /v1/write/session) and redeem (data ingest and
  // derivative question registration), and one replay guard for the proofs
  // both redeeming routes verify.
  const writeSessionStore =
    deps.writeSessionStore ?? createInMemoryWriteSessionStore();
  const writeProofReplayStore =
    deps.writeProofReplayStore ?? createInMemoryWriteProofReplayStore();

  // CORS — allow all origins for browser-based clients. Registered first so
  // OPTIONS preflights are answered before any route or auth code runs
  // (route sub-apps only register their real methods).
  // Dev UI gate — registered BEFORE the permissive global CORS so a
  // cross-origin preflight for /ui/* is refused rather than answered with
  // `Access-Control-Allow-Origin: *`. The whole /ui subtree is served only to
  // connections on the loopback auth listener: the tunnel forwards the main
  // server port, so without this gate the page (and the dev token it
  // carries, which is a full owner/policy bypass) is reachable by anyone who
  // knows the public tunnel URL.
  const uiLoopbackOnly = requireLoopbackListener({
    localApprovalPort: deps.localApprovalPort,
    serverPort: deps.serverPort,
  });
  app.use("/ui", uiLoopbackOnly);
  app.use("/ui/*", uiLoopbackOnly);

  // Local MCP gate. On the loopback listener, MCP answers only a loopback
  // Host with no foreign browser origin (DNS rebinding, another page probing
  // the port), and skips the wildcard CORS below: native clients need none.
  // Tunnel requests on the main listener pass untouched.
  const listeners = {
    localApprovalPort: deps.localApprovalPort,
    serverPort: deps.serverPort,
  };
  const isLoopbackMcp = (c: Context) =>
    isMcpPath(c.req.path) && arrivedOnLoopbackListener(c, listeners);
  app.use("*", async (c, next) => {
    if (isLoopbackMcp(c) && !isSameOriginLoopbackRequest(c)) {
      return c.notFound();
    }
    await next();
  });

  // The whole /auth/device subtree stays out of the wildcard CORS: no other
  // origin may read the approval page or the approve/initiate responses
  // (which carry session ids). That includes /auth/device/token (the
  // control-plane POST and the CLI logout DELETE). No browser cross-origin
  // caller of any of these exists: the CLI and control plane use server-side
  // fetch (unaffected by CORS) and the approval page calls its own origin,
  // so a cross-origin preflight for them must fail.
  const cors = corsMiddleware();
  app.use("*", (c, next) =>
    c.req.path === "/auth/device" ||
    c.req.path.startsWith("/auth/device/") ||
    isLoopbackMcp(c)
      ? next()
      : cors(c, next),
  );

  const loadScopes: NonNullable<AppDeps["mcpHydrateScopes"]> =
    deps.mcpHydrateScopes ??
    (async (scopes) =>
      scopes.map((scope) => failedLoad(scope, "gateway_unavailable")));
  if (deps.profile === "enclave") {
    app.use(
      "*",
      hostedReads({
        auth: createServerApiAuth({
          serverOrigin: deps.serverOrigin,
          serverOwner: deps.serverOwner,
          gateway: deps.gateway,
          devToken: deps.devToken,
          accessToken: deps.accessToken,
          tokenStore: deps.tokenStore,
          runtimeAvailability: deps.runtimeAvailability,
        }),
        accountStorageMode,
        refreshAccountMode: deps.refreshAccountMode ?? (async () => {}),
        deadlineOf: (startedAt) => onDemand?.since(startedAt).deadlineAt,
        loadScopes: (scopes, { startedAt, ...asked }) =>
          loadScopes(scopes, {
            ...asked,
            checkWithinMs:
              onDemand && onDemand.since(startedAt).deadlineAt - Date.now(),
          }),
        serveData: async (c, loads, startedAt) => {
          const onDemandReads = onDemand?.since(startedAt);
          const { take, ...records } = holdReadRecords(dataRouteDeps);
          const reads = new Hono();
          reads.route(
            "/v1/data",
            dataRoutes({
              ...dataRouteDeps,
              ...records,
              dataStorage: deps.loadedStorage?.(loads) ?? deps.dataStorage,
              legacyScopeView: undefined,
              ...(streamSyncRead &&
                onDemandReads && {
                  streamSyncRead: {
                    ...streamSyncRead,
                    onDemand: onDemandReads,
                  },
                }),
              onDataRead: undefined,
            }),
          );
          reads.onError(onError);
          return {
            response: await reads.fetch(c.req.raw, c.env),
            isNewest: () => onDemandReads?.isNewest() ?? true,
            againUntil: onDemandReads?.deadlineAt,
            takeRecords: take,
          };
        },
      }),
    );
  }

  const legacyScopeView = deps.legacyScopeView;

  // Mount health route
  app.route(
    "/",
    healthRoute({
      version: deps.version,
      startedAt: deps.startedAt,
      serverOrigin: deps.serverOrigin,
      serverOwner: deps.serverOwner,
      identity: deps.identity,
      gateway: deps.gateway,
      gatewayConfig: deps.gatewayConfig,
      logger: deps.logger,
      getTunnelStatus: deps.getTunnelStatus,
      runtimeAvailability: deps.runtimeAvailability,
      drkStatus: deps.drkStatus,
    }),
  );

  // PDPP §4 record model + §8 Resource Server query surface. Independent of
  // the legacy DPP fileId/scope routes above; mounted only when a pdpp deps
  // bundle is supplied.
  if (deps.pdppConnections) {
    app.route("/", pdppConnectionRoutes(deps.pdppConnections));
  }

  if (deps.pdpp) {
    // The absolute URLs the resource surface hands out (401 challenge, blob
    // `fetch_url`) name the public origin, so they stay `https://` behind a
    // TLS-terminating proxy or tunnel where the request URL says `http://`.
    // A caller on the loopback listener keeps the origin it used, as MCP
    // discovery does.
    const pdppPublicOrigin = (c: Context): string =>
      arrivedOnLoopbackListener(c, listeners)
        ? new URL(c.req.url).origin
        : typeof deps.serverOrigin === "function"
          ? deps.serverOrigin()
          : deps.serverOrigin;
    // Not a reader surface: `empty` is the binding precondition the
    // store itself enforces (no canonical row or history), so it reads the
    // store, never `reads`. A pending or conflict-hidden row does not change it.
    app.route(
      "/",
      pdppInstanceBindingRoutes({
        store: deps.pdpp.bindingStore,
        auth: deps.pdpp.auth,
        ownerSubjectId: deps.serverOwner!,
        instancesForSubject: deps.pdpp.instancesForSubject!,
        instancesForSource: deps.pdpp.instancesForSource,
        configuredMethods: deps.pdpp.configuredMethods,
      }),
    );
    app.route(
      "/v1",
      pdppRecordsRoutes({
        store: deps.pdpp.store,
        accountStorageMode,
        recordQuery,
        recordHistory:
          localSync && connectionLink
            ? async (stream, options) =>
                (await localSync()).changesFor(connectionLink)(stream, options)
            : undefined,
        reads: deps.pdpp.reads,
        auth: deps.pdpp.auth,
        declarations: deps.pdpp.declarations,
        cursorSealKey: deps.pdpp.cursorSealKey,
        chainEnforcement: deps.pdpp.chainEnforcement,
        // spec-core §8 "Delete a record" on a switched account: a run, so the
        // removal reaches every device (core localdb/owner-delete.ts).
        switchedDelete:
          localSync && connectionLink && deps.pdpp.artifactDigestFor
            ? async (input) =>
                (await localSync()).ownerRecordDelete(
                  connectionLink,
                  deps.pdpp!.artifactDigestFor!,
                )(input)
            : undefined,
        ownerSubjectId: deps.serverOwner,
        instancesForSubject: deps.pdpp.instancesForSubject,
        instancesForSource:
          deps.pdpp.readableInstancesForSource ?? deps.pdpp.instancesForSource,
        sourceIdForConnector: deps.pdpp.sourceIdForConnector,
        refreshHeldSources: deps.pdpp.refreshHeldSources,
        bindingStore: deps.pdpp.bindingStore,
        configuredMethods: deps.pdpp.configuredMethods,
        publicOrigin: pdppPublicOrigin,
        // An `api_error` on the resource surface is a server fault and must
        // leave a correlatable line behind; the route never reaches the
        // global onError below, because it maps its own errors.
        logger: deps.logger,
        // PDPP reads land in the SAME owner access feed as legacy
        // `/v1/data/{scope}` reads. Adopting PDPP must not make an owner's
        // access history less complete than it was before.
        //
        // The legacy entry shape is per-scope and per-builder, so the PDPP
        // fields map on rather than extend it: `grantId` is the PDPP grant,
        // `builder` is the PDPP client, and `scope` carries the stream. A
        // denied or failed read is recorded too, which the legacy middleware
        // cannot do — it only fires on 2xx.
        accessLog: {
          record: async (entry) => {
            await deps.accessLogWriter.write({
              logId: randomUUID(),
              grantId: entry.grantId,
              builder: entry.clientId,
              action: "read",
              scope: entry.stream,
              timestamp: new Date().toISOString(),
              ipAddress: entry.ipAddress,
              userAgent: entry.userAgent,
              ...(entry.outcome !== "completed" && {
                outcome: entry.outcome,
              }),
            } as Parameters<typeof deps.accessLogWriter.write>[0]);
          },
        },
      }),
    );
    app.route(
      "/v1/blobs",
      pdppBlobsRoutes({
        store: deps.pdpp.store,
        prepareReads: async (context, blobId) => {
          const mode = accountStorageMode.read();
          if (mode === "unknown")
            throw new PdppError(
              "ACCOUNT_MODE_UNKNOWN",
              "Account mode is unavailable",
            );
          if (mode === "unswitched")
            return deps.pdpp!.reads(
              context.tokenKind === "owner" ? "owner" : "grant",
            );
          if (!localSync || !connectionLink)
            throw new PdppError(
              "STREAM_READ_UNAVAILABLE",
              "Database is unavailable",
            );
          const subject = context.subjectId ?? "";
          return grantBlobStore({
            local: await localSync(),
            link: connectionLink,
            context,
            blobId,
            declarations: deps.pdpp!.declarations,
            ownerInstances: context.sourceId
              ? ((
                  deps.pdpp!.readableInstancesForSource ??
                  deps.pdpp!.instancesForSource
                )?.(subject, context.sourceId) ?? [])
              : (deps.pdpp!.instancesForSubject?.(subject) ?? []),
            heldStreamsOf: deps.pdpp!.heldStreamsOf,
          });
        },
        reads: (reader) => {
          const mode = accountStorageMode.read();
          if (mode !== "unswitched")
            throw new PdppError(
              mode === "unknown"
                ? "ACCOUNT_MODE_UNKNOWN"
                : "STREAM_READ_UNAVAILABLE",
              "Blob authorization is unavailable for this storage mode",
            );
          return deps.pdpp!.reads(reader);
        },
        auth: deps.pdpp.auth,
        declarations: deps.pdpp.declarations,
        instancesForSubject: deps.pdpp.instancesForSubject,
        instancesForSource: deps.pdpp.instancesForSource,
        readableInstancesForSource: deps.pdpp.readableInstancesForSource,
        ownerSubjectId: deps.serverOwner,
        refreshHeldSources: deps.pdpp.refreshHeldSources,
        isConnectionAvailable: (instance) => {
          const binding = deps.pdpp!.bindingStore.getInstanceBinding(instance);
          return binding.sourceId !== null && binding.deletedAt === null;
        },
        readBlobBytes: deps.pdpp.readBlobBytes,
        chainEnforcement: deps.pdpp.chainEnforcement,
        publicOrigin: pdppPublicOrigin,
      }),
    );
    app.route(
      "/.well-known",
      pdppWellKnownRoutes({
        resource: deps.pdpp.resource,
        coreQueryBase: "/v1",
        authorizationServers: deps.pdpp.authorizationServers,
      }),
    );
  }

  if (deps.profile === "enclave" && deps.jobWorker && deps.accessToken) {
    app.route(
      "/enclave/v1/jobs",
      enclaveJobRoutes({
        accessToken: deps.accessToken,
        executeJob: deps.jobWorker,
      }),
    );
  }

  app.route(
    "/v1/import/oura-browser",
    ouraRoutes({ ...deps, legacyWriteSeal, accountStorageMode }),
  );

  if (deps.accountModeAuthority) {
    app.route(
      "/v1/account-mode",
      accountModeRoutes({
        serverOrigin: deps.serverOrigin,
        serverOwner: deps.serverOwner,
        gateway: deps.gateway,
        devToken: deps.devToken,
        accessToken: deps.accessToken,
        tokenStore: deps.tokenStore,
        accountModeAuthority: deps.accountModeAuthority,
        serverSigner: deps.serverSigner,
      }),
    );
  }

  if (deps.drkStanza) {
    app.route(
      "/v1/owner/drk-stanza",
      drkStanzaRoutes({
        serverOrigin: deps.serverOrigin,
        serverOwner: deps.serverOwner,
        gateway: deps.gateway,
        devToken: deps.devToken,
        accessToken: deps.accessToken,
        tokenStore: deps.tokenStore,
        drkStanza: deps.drkStanza,
      }),
    );
  }

  app.use("/v1/stream-sync/*", async (_c, next) => {
    if (deps.streamSyncAdmitting && !deps.streamSyncAdmitting()) {
      throw streamSyncClosing();
    }
    await next();
  });

  app.route(
    "/v1/owner/connectors",
    ownerConnectorsRoutes({
      serverOrigin: deps.serverOrigin,
      serverOwner: deps.serverOwner,
      gateway: deps.gateway,
      devToken: deps.devToken,
      accessToken: deps.accessToken,
      tokenStore: deps.tokenStore,
      connectionDelete: deps.streamSyncConnectionDelete ?? null,
      mode: accountStorageMode,
      // An unswitched account's connector delete of a source a connector took
      // over (without the record store or a data storage it stays refused).
      deleteTakenOverSource: deps.canonicalSourceDelete
        ? (connector, request) =>
            deleteCanonicalSource(
              {
                ...deps.canonicalSourceDelete!,
                audit: async (scope) => {
                  try {
                    await deps.accessLogWriter.write({
                      logId: randomUUID(),
                      grantId: "owner",
                      builder: deps.serverOwner ?? "owner",
                      action: "delete",
                      scope,
                      timestamp: new Date().toISOString(),
                      ipAddress:
                        request.headers.get("x-forwarded-for") ??
                        request.headers.get("x-real-ip") ??
                        "unknown",
                      userAgent: request.headers.get("user-agent") ?? "unknown",
                    } as Parameters<typeof deps.accessLogWriter.write>[0]);
                  } catch (err) {
                    deps.logger.warn(
                      { scope, error: String(err) },
                      "Delete access-log entry failed; scope already deleted",
                    );
                  }
                },
              },
              connector,
            )
        : undefined,
      // Checked by the route after owner authorization.
      assertAdmitting: () => {
        if (deps.streamSyncAdmitting && !deps.streamSyncAdmitting()) {
          throw streamSyncClosing();
        }
      },
    }),
  );

  app.route(
    "/v1/stream-sync/seed",
    streamSyncSeedRoutes({
      serverOrigin: deps.serverOrigin,
      serverOwner: deps.serverOwner,
      gateway: deps.gateway,
      devToken: deps.devToken,
      accessToken: deps.accessToken,
      tokenStore: deps.tokenStore,
      streamSyncSeed: deps.streamSyncSeed ?? null,
    }),
  );

  app.route(
    "/v1/stream-sync/read-status",
    streamSyncReadStatusRoutes({
      serverOrigin: deps.serverOrigin,
      serverOwner: deps.serverOwner,
      gateway: deps.gateway,
      devToken: deps.devToken,
      accessToken: deps.accessToken,
      tokenStore: deps.tokenStore,
      streamSyncRead,
      localSync,
      accountStorageMode,
      legacyStoreImport: deps.legacyStoreImport,
    }),
  );

  if (deps.streamSyncIntake) {
    app.route(
      "/v1/stream-sync/runs",
      streamSyncRunsRoutes({
        serverOrigin: deps.serverOrigin,
        serverOwner: deps.serverOwner,
        gateway: deps.gateway,
        devToken: deps.devToken,
        accessToken: deps.accessToken,
        tokenStore: deps.tokenStore,
        intake: deps.streamSyncIntake,
        blobs: localSync
          ? {
              put: async (input) => (await localSync()).blobs.put(input),
              get: async (id) => (await localSync()).blobs.get(id),
            }
          : undefined,
      }),
    );
  }

  // Mount data routes (ingest + read + delete)
  const dataRouteDeps: Parameters<typeof dataRoutes>[0] = {
    additions: deps.additions,
    indexManager: deps.indexManager,
    hierarchyOptions: deps.hierarchyOptions,
    logger: deps.logger,
    serverOrigin: deps.serverOrigin,
    serverOwner: deps.serverOwner,
    gateway: deps.gateway,
    accessLogWriter: deps.accessLogWriter,
    readFulfillmentReporter: deps.readFulfillmentReporter,
    devToken: deps.devToken,
    accessToken: deps.accessToken,
    tokenStore: deps.tokenStore,
    syncManager: deps.syncManager ?? null,
    scopeDeletions: deps.scopeDeletions,
    runtimeAvailability: deps.runtimeAvailability,
    dataStorage: deps.dataStorage,
    legacyWriteSeal,
    legacyScopeView,
    streamSyncRead,
    history,
    // The account's storage mode (see the top of createApp).
    accountStorageMode,
    // Powers the RECORD_DATA_ACCESS attestation embedded in X402 challenges.
    serverSigner: deps.serverSigner,
    serverAddress: deps.identity?.address,
    // Required for X402: gatewayConfig provides the EIP-712 domain for
    // payment signature recovery; gatewayUrl is the forward target for
    // POST /v1/escrow/pay (direct fetch — bypasses the SDK client to
    // preserve the gateway's structured error bodies).
    gatewayConfig: deps.gatewayConfig,
    gatewayUrl:
      deps.gatewayUrl ?? deps.config?.gateway.url ?? deps.gatewayConfig?.url,
    paymentEnabled: deps.paymentEnabled,
    ownAppAccountUrl: deps.ownAppAccountUrl,
    lineageGateway: deps.lineageGateway,
    writeSessionStore,
    writeProofReplayStore,
    pdppOwnerBearer: deps.pdpp
      ? {
          auth: deps.pdpp.auth,
          configuredMethods: deps.pdpp.configuredMethods,
          ownerSubjectId: deps.serverOwner,
          instancesForSubject: deps.pdpp.instancesForSubject,
          instancesForSource: deps.pdpp.instancesForSource,
        }
      : undefined,
    // A new local version of a scope marks every question that reads it
    // stale; the recompute waits for a reader.
    onDataWritten: deps.derivativeCompute
      ? (event) =>
          deps.derivativeCompute?.scheduler.markSourceChanged(event.scope, {
            lineageSources: event.lineageSources,
          })
      : undefined,
    // And an authorized read of a derived scope is that reader.
    onDataRead: deps.derivativeCompute
      ? (event) => deps.derivativeCompute?.scheduler.markDemand(event.scope)
      : undefined,
    // The same stable importer delegate the sync download worker holds, so
    // a local owner-authenticated ingest of a `$pdpp` envelope reaches the
    // record store the resource server reads — see the importer's note in
    // core's data API. Undefined when the deployment mounted no PDPP.
    pdppImporter: deps.pdppImporter,
    mountPath: "/v1/data",
  };
  app.route("/v1/data", dataRoutes(dataRouteDeps));

  // Derivative compute: question registration + readiness for builders.
  app.route(
    "/v1/derivatives",
    derivativesRoutes({
      logger: deps.logger,
      serverOrigin: deps.serverOrigin,
      serverOwner: deps.serverOwner,
      gateway: deps.gateway,
      devToken: deps.devToken,
      accessToken: deps.accessToken,
      tokenStore: deps.tokenStore,
      dataStorage: deps.dataStorage,
      runtimeAvailability: deps.runtimeAvailability,
      writeSessionStore,
      writeProofReplayStore,
      compute: deps.derivativeCompute ?? null,
      mountPath: "/v1/derivatives",
    }),
  );

  // Mount the Write API session handshake (delegated builder writes).
  app.route(
    "/v1/write",
    writeSessionRoutes({
      logger: deps.logger,
      serverOrigin: deps.serverOrigin,
      serverOwner: deps.serverOwner,
      gateway: deps.gateway,
      devToken: deps.devToken,
      accessToken: deps.accessToken,
      tokenStore: deps.tokenStore,
      sessionStore: writeSessionStore,
    }),
  );

  // Mount grants routes (POST /verify is public, GET / and POST / need owner auth)
  app.route(
    "/v1/grants",
    grantsRoutes({
      logger: deps.logger,
      gateway: deps.gateway,
      gatewayConfig: deps.gatewayConfig,
      serverOwner: deps.serverOwner,
      serverOrigin: deps.serverOrigin,
      devToken: deps.devToken,
      accessToken: deps.accessToken,
      tokenStore: deps.tokenStore,
      serverSigner: deps.serverSigner,
      mountPath: "/v1/grants",
    }),
  );

  // Mount access-logs routes (all owner auth)
  app.route(
    "/v1/access-logs",
    accessLogsRoutes({
      logger: deps.logger,
      accessLogReader: deps.accessLogReader,
      serverOrigin: deps.serverOrigin,
      serverOwner: deps.serverOwner,
      gateway: deps.gateway,
      devToken: deps.devToken,
      accessToken: deps.accessToken,
      tokenStore: deps.tokenStore,
      mountPath: "/v1/access-logs",
    }),
  );

  // Mount sync routes (all owner auth)
  app.route(
    "/v1/sync",
    syncRoutes({
      logger: deps.logger,
      serverOrigin: deps.serverOrigin,
      serverOwner: deps.serverOwner,
      gateway: deps.gateway,
      devToken: deps.devToken,
      accessToken: deps.accessToken,
      tokenStore: deps.tokenStore,
      syncManager: deps.syncManager ?? null,
      localSync,
      ...(deps.viewChanges ? { viewChanges: deps.viewChanges } : {}),
      localFile: deps.localFile,
      accountStorageMode,
      hosted: deps.profile === "enclave",
      loadsOnDemand: onDemand !== undefined,
      mountPath: "/v1/sync",
    }),
  );

  // MCP — Phase 1 / 260604-PLAN-vana-mcp-personal-server.md.
  // Owner endpoints + Claude-facing Streamable HTTP endpoint share a single
  // connection store so the management API and the data path agree on which
  // connections exist.
  const mcpConnectionStore =
    deps.mcpConnectionStore ?? createInMemoryMcpConnectionStore();
  const mcpOAuthAuthorizationStore =
    deps.mcpOAuthAuthorizationStore ??
    createInMemoryMcpOAuthAuthorizationStore();
  const mcpActivityRecorder =
    deps.mcpActivityRecorder ?? new McpActivityRecorder();
  const mcpRouteDeps = {
    logger: deps.logger,
    serverOrigin: deps.serverOrigin,
    serverOwner: deps.serverOwner,
    serverAddress: deps.identity?.address,
    serverSigner: deps.serverSigner,
    gateway: deps.gatewayConfig?.url
      ? withStrictMcpGrantRegistration(deps.gateway, deps.gatewayConfig.url)
      : deps.gateway,
    gatewayConfig: deps.gatewayConfig,
    paymentEnabled: deps.paymentEnabled,
    ownAppAccountUrl: deps.ownAppAccountUrl,
    mcpGrantTtlSeconds: deps.mcpGrantTtlSeconds,
    devToken: deps.devToken,
    accessToken: deps.accessToken,
    tokenStore: deps.tokenStore,
    accessLogWriter: deps.accessLogWriter,
    readFulfillmentReporter: deps.readFulfillmentReporter,
    indexManager: deps.indexManager,
    hierarchyOptions: deps.hierarchyOptions,
    dataStorage: deps.dataStorage,
    loadedStorage: deps.loadedStorage,
    legacyWriteSeal,
    streamSyncRead,
    history,
    accountStorageMode,
    refreshAccountMode: deps.refreshAccountMode,
    runtimeAvailability: deps.runtimeAvailability,
    connectionStore: mcpConnectionStore,
    oauthAuthorizationStore: mcpOAuthAuthorizationStore,
    oauthClientStore: deps.mcpOAuthClientStore,
    oauthApprovalUrl: deps.mcpOAuthApprovalUrl,
    scopeRequestApprovalUrl: deps.mcpScopeRequestApprovalUrl,
    scopeRequestReviewHint: deps.mcpScopeRequestReviewHint,
    mcpExposeUnsharedScopes: deps.mcpExposeUnsharedScopes,
    mcpOwnerListingDeps: {
      scopeDeletions: deps.scopeDeletions,
      serverOwner: deps.serverOwner,
    },
    mcpOwnerAccessEdit: deps.mcpOwnerAccessEdit,
    mcpScopeRequestGuidance: deps.mcpScopeRequestGuidance,
    mcpRequestableScopes: deps.mcpRequestableScopes,
    activityRecorder: mcpActivityRecorder,
    localApprovalPort: deps.localApprovalPort,
    serverPort: deps.serverPort,
    // `remember` writes through the mounted POST /v1/data/:scope route under
    // a write session in the same store that route redeems builder sessions
    // from, so an MCP write runs the builder write policy end to end.
    mcpWrites: {
      sessionStore: writeSessionStore,
      dispatch: async (request: Request) => app.fetch(request),
    },
  };

  app.route("/", mcpOAuthRoutes(mcpRouteDeps));
  app.route("/v1/mcp/connections", mcpConnectionsRoutes(mcpRouteDeps));
  app.route("/v1/mcp/activity", mcpActivityRoutes(mcpRouteDeps));
  app.route("/mcp", mcpStreamableHttpRoutes(mcpRouteDeps));
  if (deps.profile === "enclave" && deps.accessToken && deps.serverOwner) {
    app.route(
      "/enclave/v1/fleet",
      enclaveFleetRoutes({
        accessToken: deps.accessToken,
        hydrate: async (scopes, signal) => {
          const loads = await loadScopes(scopes, { signal });
          // The read loads a switched account's sources, and it follows.
          return loadsStreams(loads) ? [] : loads;
        },
        observe: async (scope, loads) => {
          // A switched read asks the Gateway for the newest data itself, so
          // no version of a local copy stands for it.
          if (accountStorageMode.read() === "switched" && onDemand)
            return { dataVersion: null, ready: true, current: true };
          // The local legacy copy is not this account's data in any other mode.
          if (accountStorageMode.read() !== "unswitched")
            return { dataVersion: null, ready: false };
          const files = loads.flatMap((load) =>
            load.state === "loaded" &&
            load.file &&
            scopePatternCovers(scope, load.scope)
              ? [load.file]
              : [],
          );
          const storage = deps.loadedStorage?.(loads);
          if (files.length === 0 || !storage?.hasScopeBlocks)
            return { dataVersion: null, ready: false };
          const ready = await Promise.all(
            files.map((file) =>
              storage.hasScopeBlocks!(file.scope, file.collectedAt),
            ),
          );
          return {
            // A pin on a pattern holds only if every scope under it meets it.
            dataVersion: Math.min(...files.map((file) => file.version)),
            ready: ready.every(Boolean),
          };
        },
      }),
    );
    app.route(
      "/enclave/v1/mcp",
      enclaveMcpRoutes({
        accessToken: deps.accessToken,
        serverOwner: deps.serverOwner,
        execute: async (request, connection) => {
          // One deadline for the load and for the reads that follow it.
          const reads = onDemand?.forRequest();
          // `initialize` and `tools/list` need no data and must not fail.
          const message: unknown = await request.clone().json();
          const scopesFor = (granted: typeof connection) =>
            isMcpHandshake(message)
              ? []
              : requestedDataScopes(granted, message);
          const asked = {
            limit: searchScopeLimit(message),
            signal: request.signal,
          };
          // What the request loaded last stays until it is answered.
          let reading = new AbortController();
          const loadFor = async (some: string[]) => {
            reading.abort();
            reading = new AbortController();
            const files =
              some.length > 0
                ? await loadScopes(some, {
                    ...asked,
                    heldUntil: reading.signal,
                    checkWithinMs: reads && reads.deadlineAt - Date.now(),
                  })
                : [];
            // Another request may have learned of the switch during the load:
            // then what the files say, also that there is none, is old.
            if (
              !loadsStreams(files) &&
              accountStorageMode.read() !== "switched"
            )
              return files;
            return reads
              ? reads.load(some, asked)
              : some.map((scope) =>
                  failedLoad(scope, "stream_sync_unavailable"),
                );
          };
          const scopes = scopesFor(connection);
          try {
            const loads = await loadFor(scopes);
            return await executeMcpConnectionRequest(
              request,
              connection,
              reads && streamSyncRead
                ? {
                    ...mcpRouteDeps,
                    streamSyncRead: { ...streamSyncRead, onDemand: reads },
                  }
                : mcpRouteDeps,
              loads,
              // Made again, or for fewer grants: the places of a limited search
              // go to the scopes granted now.
              async (granted, again, afresh) => {
                const now = scopesFor(granted);
                const same = now.join("\n") === scopes.join("\n");
                if (same && !(afresh && again)) return loads;
                return again ? again.load(now, asked) : loadFor(now);
              },
            );
          } finally {
            reading.abort();
          }
        },
      }),
    );
  }

  // Mount login flow v2 routes (self-hosted CLI auth, no auth required)
  if (deps.tokenStore) {
    app.route(
      "/auth/device",
      authDeviceRoutes({
        logger: deps.logger,
        serverOrigin: deps.serverOrigin,
        localApprovalOrigin: deps.localApprovalOrigin,
        localApprovalPort: deps.localApprovalPort,
        serverPort: deps.serverPort,
        serverOwner: deps.serverOwner,
        tokenStore: deps.tokenStore,
        devToken: deps.devToken,
        accessToken: deps.accessToken,
        allowInteractiveLogin: !deps.cloudMode,
      }),
    );

    // RFC 6749 token endpoint. Replaces ad-hoc `/auth/device/token` semantics
    // with a standard OAuth2 surface that supports both the cloud
    // control-plane `client_credentials` grant and the CLI device-code grant.
    app.route(
      "/oauth/token",
      oauthTokenRoutes({
        logger: deps.logger,
        tokenStore: deps.tokenStore,
        controlPlaneSecret: deps.accessToken,
        deviceSessions: createDeviceSessionLookup(),
      }),
    );
  }

  // PDPP Core v0.1 Authorization Server (spec §6–§8). Mounted only when the
  // deployment supplies a PDPP auth store, so servers that do not speak PDPP
  // are byte-for-byte unchanged.
  if (deps.pdppAuth) {
    app.route("/pdpp/v1", pdppAuthRoutes(deps.pdppAuth));

    // The RFC 8414 §3 discovery URL for the same document: well-known first,
    // the issuer's `/pdpp/v1` path appended. Mounted here rather than inside
    // the router above because it lies outside that prefix by construction.
    //
    // Without it the AS metadata was reachable only at the path-first
    // (OIDC-style) URL, which no RFC 8414 client looks at -- so a conformant
    // client could not discover this authorization server at all. The suffix
    // keeps it distinct from the bare well-known the MCP AS owns.
    app.get(
      "/.well-known/oauth-authorization-server/pdpp/v1",
      pdppAsMetadataHandler(
        deps.pdppAuth.issuer,
        deps.pdppAuth.protocolProfile,
      ),
    );

    // Declaration submission (§5 acceptance). Mounted at `/pdpp`, NOT under
    // `/pdpp/v1`: it is an operator surface rather than part of the versioned
    // client-facing AS contract, and the separation keeps the "must not be
    // client-reachable" property visible in the path itself. Only mounted
    // when an operator credential exists — the route refuses everything
    // without one, so mounting it would be surface with no capability.
    if (deps.pdppDeclarations?.operatorToken) {
      app.route(
        "/pdpp",
        pdppDeclarationRoutes({
          logger: deps.logger,
          registry: deps.pdppDeclarations.registry,
          supportedConnectors: deps.pdppDeclarations.supportedConnectors,
          operatorToken: deps.pdppDeclarations.operatorToken,
        }),
      );
    }
  }

  // Mount dev UI routes when dev token is available. The /ui subtree is
  // already gated to the loopback auth listener above.
  if (deps.devToken) {
    app.route(
      "/ui",
      uiRoute({
        devToken: deps.devToken,
        psLiteBootstrap: deps.ownerSignature
          ? {
              ownerSignature: deps.ownerSignature,
              config: deps.config,
            }
          : null,
      }),
    );

    if (deps.configPath) {
      app.route(
        "/ui/api",
        uiConfigRoutes({
          devToken: deps.devToken,
          configPath: deps.configPath,
        }),
      );
    }
    app.route(
      "/ui/api",
      uiRegistrationRoutes({
        devToken: deps.devToken,
        ownerPrivateKey: deps.ownerPrivateKey,
        onRegistered: deps.onServerRegistered,
      }),
    );
  }

  // Global error handler
  app.onError(onError);

  function onError(err: Error, c: Context): Response {
    if (err instanceof ProtocolError) {
      deps.logger.warn({ err }, err.message);
      return c.json(err.toJSON(), err.code as 401 | 403 | 413 | 503);
    }

    // The last-resort handler. Anything reaching it escaped a route's own
    // mapping, so carry the same correlation fields the route handlers now
    // emit — an operator should never have to tell two 500s apart by
    // timestamp alone. The id goes out on the response too, so a user's bug
    // report names the line in the log.
    const requestId = randomUUID();
    deps.logger.error(
      {
        requestId,
        route: `${c.req.method} ${new URL(c.req.url).pathname}`,
        errorCode: "INTERNAL_ERROR",
        err,
      },
      "Unhandled error",
    );
    c.header("Request-Id", requestId);
    return c.json(
      {
        error: {
          code: 500,
          errorCode: "INTERNAL_ERROR",
          message: "Internal server error",
        },
      },
      500,
    );
  }

  // 404 fallback
  app.notFound((c) => {
    return c.json(
      {
        error: {
          code: 404,
          errorCode: "NOT_FOUND",
          message: "Not found",
        },
      },
      404,
    );
  });

  return app;
}
