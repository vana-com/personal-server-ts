import type { Address } from "viem";
import { pdppLookupTraceFromBoot } from "./pdpp-lookup-trace-boot.js";
import {
  createLegacyRetireRemote,
  type LegacyRetirePipelinePorts,
} from "@opendatalabs/personal-server-ts-core/localdb";
import { createLegacyRetireRows } from "./storage/legacy-retire-rows.js";
import {
  createViewChanges,
  inventoryVersionLister,
  legacyHeadFrom,
  modeFrom,
  openLocalDb,
  pendingBlobsFrom,
  createGatewayReplicationCutover,
  pinGatewayStreamLogEvidence,
  type SeedReplicationLifetime,
  type StreamSyncReplicationHost,
  assertReplicationSignerPins,
  ReplicationBootError,
  connectionQueue,
  DEFAULT_KEY_PIECE_BUDGET,
  type LegacyDeletePorts,
  type LocalSync,
  type LocalSyncDeps,
  type LogErasurePorts,
  type SqlDriver,
} from "@opendatalabs/personal-server-ts-core/localdb";
import {
  ProtocolError,
  ServerSigningUnavailableError,
} from "@opendatalabs/personal-server-ts-core/errors";
import {
  accountStorageModeFor,
  deleteCanonicalSource,
  type CanonicalSourceDeleteDeps,
} from "@opendatalabs/personal-server-ts-core/api";
import { sourceDeleteJournal } from "./storage/source-delete-journal.js";
import { fsyncDirectory, writeFileDurably } from "./storage/fsync.js";
import {
  createGatewayHostedMoves,
  type HostedReplicationReadRequest,
} from "@opendatalabs/personal-server-ts-core/hosted-moves";
import { accountStorageModeOf } from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { createServerLocalSync } from "./localdb/sync.js";
import { findLocalFileStream } from "./localdb/local-file-stream.js";
import { localDatabaseFile as localDatabaseFileAt } from "./localdb/database-file.js";
import { createSwitchedSourceDeleteHold } from "./localdb/switched-source-delete.js";
import { withGatewayDeadlines } from "./gateway-deadlines.js";
import { withAccessLookups } from "./access-lookups.js";
import { createKeepAliveFetch } from "./outbound-fetch.js";
import {
  readOnlyGateway,
  withCancellableServerLookup,
} from "./read-only-gateway.js";
import {
  createLegacyStoreRunner,
  type LegacyStoreRunner,
} from "./localdb/legacy-store-import.js";
import { createLocalSeed } from "./localdb/seed.js";
import { createSeedStaging } from "./stream-sync/seed-staging.js";
import { createFsStreamSyncFiles } from "./stream-sync/fs-files.js";
import { openAliasSpool } from "./localdb/alias-spool.js";
import {
  backUpBeforeUpgrade,
  dropUpgradeBackup,
} from "./localdb/upgrade-backup.js";
import { openBetterSqlite3 } from "./localdb/better-sqlite3-driver.js";
import {
  createServerHostedStreamReads,
  hostedReadLimits,
  hostedStreamSyncRead,
  withRequestTimeout,
  type HostedStreamReadsSettings,
} from "./hosted-stream-reads.js";
import type { DurableAdditionsOptions } from "@opendatalabs/personal-server-ts-core/additions";
import {
  createDurableAdditions,
  createVersionInventoryClient,
  type DurableAdditionsService,
} from "@opendatalabs/personal-server-ts-core/additions";
import type { RequestSigner } from "@opendatalabs/personal-server-ts-core/signing";
import {
  access,
  mkdir,
  readFile,
  readdir,
  realpath,
  rm,
} from "node:fs/promises";
import { createRequire } from "node:module";
import { readBuildIdentity } from "./build-identity.js";
import { createHash, randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { DataFileEnvelopeSchema } from "@opendatalabs/vana-sdk/browser";
import { privateKeyToAccount } from "viem/accounts";

const require = createRequire(import.meta.url);
const pkg = require("../package.json") as { version: string };

function manifestScopeResolver(documents: Iterable<string>) {
  return createStreamScopeResolver(
    [...documents].flatMap((document) => manifestSourceStreams(document) ?? []),
  );
}

function storedScopesOfConnector(
  connector: string,
  storage: Pick<DataStoragePort, "listScopes">,
  resolver: ReturnType<typeof createStreamScopeResolver>,
): string[] {
  const scopes = new Set(legacyScopesOfConnector(connector, resolver));
  for (let offset = 0; ; offset += 200) {
    const page = storage.listScopes({ limit: 200, offset });
    for (const { scope } of page.scopes) {
      if (resolver.ownsScopeName(connector, scope)) scopes.add(scope);
    }
    if (page.scopes.length < 200) return [...scopes];
  }
}

function takeoverLimit(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0) {
    throw new Error(`${name} must be a non-negative finite number`);
  }
  return value;
}
import type { ServerConfig } from "@opendatalabs/personal-server-ts-core/schemas";
import { type PersonalServerReadFulfillmentReporter } from "@opendatalabs/personal-server-ts-core/api";
import {
  createCutoverReader,
  createHostedModeAuthority,
  createImportWaker,
  createModeAuthority,
  MODE_CHECK_LIMIT_MS,
  type CutoverReadAuthorizer,
  type ImportWaker,
  type ModeAuthority,
  type ModeRecordStore,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import {
  createLegacyWriteSeal,
  LegacyWriteRefusedError,
  type LegacyWriteSeal,
} from "@opendatalabs/personal-server-ts-core/storage/legacy-write-seal";
import { createFileModeRecordStore } from "./account-mode/file-record-store.js";
import { DEFAULT_ROOT_PATH, resolveRootPath } from "./config/index.js";
import { createLogger, type Logger } from "./logger/index.js";
import { eraseFirstSeenLedgerSync } from "./storage/hierarchy.js";
import { initializeDatabase } from "./storage/index-schema.js";
import {
  createIndexManager,
  type IndexManager,
} from "./storage/index-manager.js";
import type { HierarchyManagerOptions } from "@opendatalabs/personal-server-ts-core/storage/hierarchy";
import type { McpScopeRequestApprovalUrlHook } from "@opendatalabs/personal-server-ts-core/mcp";
import { mcpGrantDefaultExpiry } from "@opendatalabs/personal-server-ts-core/mcp";
import {
  legacyScopesOfConnector,
  legacyStreamsOfScope,
} from "@opendatalabs/personal-server-ts-core/legacy-projection";
import {
  createStreamScopeResolver,
  manifestSourceStreams,
} from "@opendatalabs/personal-server-ts-core/stream-sync-read";
import { withLegacyProjection } from "@opendatalabs/personal-server-ts-core/storage/legacy-projection";
import { createGatewayClient } from "@opendatalabs/vana-sdk/node";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import {
  createAccessLogWriter,
  type AccessLogWriter,
} from "./logging/access-log.js";
import { createAccessLogReader } from "./logging/access-reader.js";
import type { AccessLogReader } from "@opendatalabs/personal-server-ts-core/logging/access-reader";
import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import {
  loadOrCreateServerAccount,
  openDelegateWrapWithKeyFile,
} from "./keys/server-account.js";
import { createKeyring, type Keyring } from "@opendatalabs/vana-sdk/node";
import { resolveOwnerKeys, type OwnerDrkInput } from "./drk/owner-keys.js";
import {
  createLiveOwnerKeys,
  type LiveOwnerKeys,
} from "./drk/live-owner-keys.js";
import {
  DRK_STANZA_FILE,
  createDrkStanzaService,
  type OpenDelegateWrap,
} from "./drk/stanza.js";
import { createGatewayKeyStateFetch } from "./drk/key-state-source.js";
import type { ServerAccount } from "@opendatalabs/personal-server-ts-core/keys";
import {
  createRequestSigner,
  createServerSigner,
} from "@opendatalabs/personal-server-ts-core/signing";
import type { ServerSigner } from "@opendatalabs/personal-server-ts-core/signing";
import {
  createGatewayLineageClient,
  type LineageGatewayPort,
} from "@opendatalabs/personal-server-ts-core/lineage";
import { createSyncCursor } from "./sync-cursor.js";
import {
  createGatewayDataPointFeed,
  createGatewayDeleteDataPort,
  createInventoryTombstoneFinality,
  createRegistryChangeProbe,
  createScopeDeletionTracker,
  createSyncManager,
  failedLoad,
  loadedScopesStorage,
  unlessAborted,
  withCancellableRegistration,
  type PdppImporter,
  type ScopeLoad,
  type SyncManager,
} from "@opendatalabs/personal-server-ts-core/sync";
import type {
  DataPointFeedPort,
  DataStoragePort,
} from "@opendatalabs/personal-server-ts-core/ports";
import {
  createSyncStorageAdapter,
  resolveVanaStorageEndpoint,
  type StorageCredentialProvider,
  type StorageReadAuthorizer,
} from "@opendatalabs/personal-server-ts-core/storage/adapters";
import { createFilePendingBlobDeletionStore } from "./pending-blob-deletions.js";
import { createFileUploadAttemptStore } from "./upload-attempts.js";
import { createApp, type IdentityInfo, type ServerApp } from "./app.js";
import {
  cleanupExpiredScopeImports,
  eraseScopeImportSessions,
} from "./routes/chunked-scope-import.js";
import { createPdppAuthDeps } from "./pdpp/bootstrap.js";
import { createStreamSyncHeldSources } from "./pdpp/stream-sync-held-sources.js";
import {
  LEGACY_SCOPE_BINDINGS,
  legacySourceId,
} from "@opendatalabs/personal-server-ts-core/legacy-projection";
import {
  createDesign2ChainGrants,
  type PermissionsV2Reader,
} from "./pdpp/chain-grants.js";
import {
  logScope as streamSyncLogScope,
  streamScope as streamSyncStreamScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import {
  createPdppRecordsDeps,
  legacyScopeRecords,
  coLocatedAuthorizationService,
  createPdppSyncImporter,
  registerLegacyDataConnections,
  openRecordStore,
  resolveReplication,
} from "./pdpp/records-bootstrap.js";
import type { ReplicationDoorStatus } from "@opendatalabs/personal-server-ts-core/replication/door";
import { createReplicationNetworkPorts } from "@opendatalabs/personal-server-ts-core/replication/host-ports";
import {
  createNodeReplication,
  NODE_REPLICATION_STOP_GRACE_MS,
  type NodeReplication,
} from "./storage/pdpp-replication-host.js";
import type { ReplicaWriterRotation } from "@opendatalabs/personal-server-ts-core/replication/writer-identity";
import { rotateReplicaWriterIdentityAtBoot } from "./storage/pdpp-replica-writer-identity.js";
import { createLegacyScopeAuthority } from "./storage/legacy-scope-authority.js";
import { createScopeDeletionHistory } from "./storage/scope-deletion-history.js";
import { createLegacyScopeView } from "@opendatalabs/personal-server-ts-core/storage/legacy-scope-view";
import { generateDevToken } from "./dev-token.js";
import { migrateLocalState } from "./migrations/local-state.js";
import { createTokenStore, type TokenStore } from "./token-store.js";
import { TunnelManager, ensureFrpcBinary } from "./tunnel/index.js";
import {
  createNodeDataStorage,
  recoverStagedDataFiles,
  reindexLegacyDataFiles,
  recoverImportOperations,
} from "./storage/node-data-storage.js";
import { createSqliteQuestionStore } from "./storage/question-store.js";
import {
  type RunIntake,
  type BoundedStreamSyncBlobReader,
  type StreamSyncBlobs,
  type StreamSyncRegistry,
  type StampClock,
  createGatewayStreamSyncRegistry,
  withRegistryObservations,
  createRegistryStampClock,
  createStorageLifetimeEraser,
  manifestArtifactResolver,
  manifestDigestFinder,
  createStorageStreamSyncBlobs,
  createStreamSyncKeyPorts,
  streamSyncNetwork,
  streamSyncFlagsOn,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import {
  parseScope,
  streamScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { eraseConnectorLeftovers } from "./stream-sync/erase-connector-leftovers.js";
import { nodeStreamCrypto } from "./stream-sync/node-stream-crypto.js";
import {
  computeQuestion,
  createOpenAiCompatibleInferenceProvider,
  createPhalaE2eeEncryption,
  createRecomputeScheduler,
  type InferenceProvider,
  type RecomputeScheduler,
} from "@opendatalabs/personal-server-ts-core/derivatives";
import { openLocalMcpState } from "./mcp/local-state.js";

export interface ServerContext {
  app: ServerApp;
  logger: Logger;
  config: ServerConfig;
  startedAt: Date;
  indexManager: IndexManager;
  gatewayClient: GatewayClient;
  accessLogReader: AccessLogReader;
  serverAccount?: ServerAccount;
  serverSigner?: ServerSigner;
  syncManager: SyncManager | null;
  /** Retired writer capability; database callers use getLocalSync. */
  streamSyncWriter: null;
  /** Owner/network database composition; absent for enclaves and unconfigured owners. */
  getLocalSync?: () => Promise<LocalSync>;
  seedReplicationLifetime: SeedReplicationLifetime;
  tunnelManager?: TunnelManager;
  tunnelUrl?: string;
  isServerRegistered: () => boolean;
  localApprovalPort?: number;
  getLocalApprovalOrigin: () => string | undefined;
  setLocalApprovalOrigin: (origin?: string) => void;
  devToken?: string;
  startBackgroundServices: () => Promise<void>;
  /**
   * Stops background work and releases the stores and the outbound pool. The
   * caller first stops accepting requests and lets those in flight finish
   * (`runShutdown`, which exits instead if they overrun). The outbound pool
   * then closes last, and gives a background request still in flight a grace
   * time to finish.
   */
  cleanup: () => Promise<void>;
  /** This boot's replication door, decided before any record store opened. */
  replicationStatus: ReplicationDoorStatus;
  /**
   * The replication runtime. Absent unless the door is on. `started` steps
   * from `startBackgroundServices` until `cleanup`.
   */
  replication?: NodeReplication;
  /** What this boot did with `rotateReplicaWriterIdentity`. */
  replicaWriterRotation: ReplicaWriterRotation;
  /**
   * The account-mode module: an in-process host gives it the Account's answer
   * with `submitEvidence`. HTTP hosts use `POST /v1/account-mode/evidence`.
   */
  accountModeAuthority: ModeAuthority;
  /**
   * The seal over `accountModeAuthority` that every legacy file and row of
   * this server is made durable through. A host that writes legacy data
   * itself (outside the routes) must do it inside `legacyWriteSeal.commit`.
   */
  legacyWriteSeal: LegacyWriteSeal;
  /** The owner this server acts for; the owner name in account-mode evidence. */
  serverOwner?: string;
}

/** Ends with the caller, or at the limit, also when the client ignores it. */
async function lookUpHostedServer(
  gateway: GatewayClient,
  address: string,
  caller?: AbortSignal,
): ReturnType<GatewayClient["getServer"]> {
  const limit = AbortSignal.timeout(MODE_CHECK_LIMIT_MS);
  const signal = caller ? AbortSignal.any([caller, limit]) : limit;
  const client = gateway as {
    getServer(
      address: string,
      options: { signal: AbortSignal },
    ): ReturnType<GatewayClient["getServer"]>;
  };
  return unlessAborted(client.getServer(address, { signal }), signal);
}

function requireBounded(
  blobs: StreamSyncBlobs & Partial<BoundedStreamSyncBlobReader>,
): BoundedStreamSyncBlobReader {
  const { governor, getBounded } = blobs;
  if (!getBounded)
    throw new Error("hosted stream reads need a blob store with getBounded");
  return { governor, getBounded: getBounded.bind(blobs) };
}

export interface CreateServerOptions {
  /** Override the default format-4 key piece budget. */
  streamSyncKeyPieceBudget?: LocalSyncDeps["keyPieceBudget"];
  /** Deployment-pinned signer for the configured Gateway origin and chain. */
  gatewayReceiptSigner?: Address;
  /** Build-supplied signer of erasure receipts for the configured Vana Storage. */
  storageEraseSigner?: Address;
  /** Storage origin used in request authorization and signed erase statements. */
  storageAudience?: string;
  streamSyncReplicationHost?: StreamSyncReplicationHost;
  /** @internal Transport fixture for pre-seeded replication tests. */
  streamSyncReplicationFixture?: LocalSyncDeps["replication"];
  /**
   * `false` keeps no list of recent MCP calls in memory. The list holds part
   * of each text that was searched for. Default: kept.
   */
  mcpActivityRecording?: boolean;
  /**
   * Where the account-mode module keeps its per-owner records. Default: files
   * under the storage root, outside the data database. Tests inject a store.
   */
  accountModeStore?: ModeRecordStore;
  /** Owner-authorized HTTP signing capability supplied by the trusted host. */
  ownerRequestSigner?: RequestSigner;
  /** Inventory-route-only signer; never used by the owner-only scope feed. */
  additionsInventorySigner?: RequestSigner;
  /** Host-authorized checkpoint capability. TEE public-read adapters cannot write.
   * The host supplies an existing AddData signer/storage pair; this creates no grant.
   */
  additionsWriter?: Pick<
    DurableAdditionsOptions,
    "storageAdapter" | "signer" | "gateway"
  >;
  rootPath?: string;
  /** Exact owner scopes to hydrate before the first full sync pass. */
  hydrateScopes?: string[];
  /**
   * Inference provider for the derivative compute layer. Defaults to the
   * OpenAI-compatible client on `config.inference` (env overrides:
   * INFERENCE_BASE_URL, INFERENCE_MODEL, INFERENCE_API_KEY). Tests inject
   * a fake.
   */
  inferenceProvider?: InferenceProvider;
  /** @deprecated Use rootPath instead. */
  serverDir?: string;
  dataDir?: string;
  ownerSignature?: `0x${string}`;
  /**
   * The host states that the owner keeps data only on this computer: apps may
   * not pay to read it. Not derived from `config.sync.enabled`, which is also
   * false on a server nobody ever asked. Ignored on hosted servers.
   */
  cloudStorageOff?: boolean;
  /**
   * The owner's DRK handed over by the host. Wins over the
   * `VANA_DRK` environment variable (DRK Minimum spec 4.9 boot order).
   */
  ownerDrk?: OwnerDrkInput;
  gatewayClient?: GatewayClient;
  /**
   * Deletion-aware gateway feed (`includeDeleted=true` listings + tombstone
   * lookups). Defaults to a REST feed on `config.gateway.url`; inject with a
   * mock gateway in tests.
   */
  dataPointFeed?: DataPointFeedPort;
  readFulfillmentReporter?: PersonalServerReadFulfillmentReporter;
  /**
   * MCP OAuth approval page URL (or a lazy getter for it). When set, the MCP
   * OAuth router advertises discovery metadata and redirects authorization
   * requests to this page for owner approval; when absent, MCP OAuth
   * endpoints report MCP_OAUTH_NOT_CONFIGURED. Hosts that render their own
   * approval surface (e.g. the desktop app) pass it here.
   */
  mcpOAuthApprovalUrl?: string | (() => string);
  /**
   * Page where the owner answers an MCP client's `request_scope_access`
   * (approve/deny via `POST /v1/mcp/connections/:id/scope-request/{approve,deny}`).
   * Called with the connection id and the server's current public origin; a
   * returned URL is handed to the agent to show the user. Omit (or return
   * undefined) to keep telling the agent the request waits for approval in
   * Vana. `vanaWebMcpScopeRequestApprovalUrl()` from the core mcp entry
   * builds the Vana Web link (`/mcp/requests/<id>?ps_origin=<origin>`).
   */
  mcpScopeRequestApprovalUrl?: McpScopeRequestApprovalUrlHook;
  /** Host sentence naming where to review a scope request (at most 200 characters). */
  mcpScopeRequestReviewHint?: string;
  /**
   * Default off. When on, `list_granted_scopes` also returns `notShared`:
   * the owner's scopes that have local data and no grant on the connection.
   * This tells an already-approved MCP client which sources the owner has,
   * which is why it is opt-in.
   */
  mcpExposeUnsharedScopes?: boolean;
  /**
   * Default off. When on, every read-side `scope_not_granted` carries a
   * `nextAction` telling the agent to call `request_scope_access`.
   */
  mcpScopeRequestGuidance?: boolean;
  /** Allow the owner to narrow connection scopes; default off. */
  mcpOwnerAccessEdit?: boolean;
  /**
   * Static scope ids Vana supports, listed in the `request_scope_access`
   * description when `mcpScopeRequestGuidance` is on. Not a list of what the
   * owner has.
   */
  mcpRequestableScopes?: string[];
  /**
   * Lifetime in seconds of grants the server signs itself for MCP
   * connections: the OAuth approve path and a scope-request approve with no
   * live grant to inherit an expiry from (a live grant's expiry is always
   * kept). Unset or 0 signs perpetual grants (the default).
   */
  mcpGrantTtlSeconds?: number;
  profile?: "standard" | "enclave";
  serverAccount?: ServerAccount;
  /**
   * The stream-sync registry. Default: the gateway client at `gateway.url`. A
   * test with no gateway passes its own (for example
   * `createMemoryStreamSyncRegistry()`).
   */
  streamSyncRegistry?: StreamSyncRegistry;
  /** A custom registry must feed its trusted response time to this clock. */
  streamSyncStampClock?: StampClock;
  /**
   * The `fetch` for every request to the data gateway and to storage. Default:
   * one that keeps connections open between requests (`createKeepAliveFetch`),
   * except in an enclave, which uses `globalThis.fetch`. A test passes its own.
   */
  outboundFetch?: typeof fetch;
  /**
   * Design 2: how the PS reads PermissionsV2 at the finalized block. Default:
   * the deployment's public RPC. A test passes its own.
   */
  pdppChainReader?: PermissionsV2Reader;
  /**
   * The stream-sync blob store. Default: the storage service at `gateway.url`.
   * A test with no storage service passes its own (for example
   * `createMemoryStreamSyncBlobs()`). Hosted stream reads need `getBounded`.
   */
  streamSyncBlobs?: StreamSyncBlobs & Partial<BoundedStreamSyncBlobReader>;
  /**
   * Target size, in bytes, of one published log segment. Default: 4 MiB. A test
   * lowers it to get a log of many segments from a small fixture.
   */
  streamSyncPartTargetBytes?: number;
  /**
   * Publish while collecting (default off; env `PS_PUBLISH_WHILE_COLLECTING=true`):
   * run batches are admitted into the local database as they arrive, so
   * publish starts during collection. See `LocalSyncDeps.publishWhileCollecting`.
   */
  streamSyncPublishWhileCollecting?: boolean;
  /**
   * Serve a first load's applied parts while it fills (default off; env
   * `PS_STREAM_SYNC_PROGRESSIVE_FIRST_LOAD=true` turns it on; the config key
   * `streamSync.progressiveFirstLoad` also does). An explicit option wins over
   * both. See `LocalSyncDeps.progressiveFirstLoad`.
   */
  streamSyncProgressiveFirstLoad?: boolean;
  /**
   * The design flags to turn on, as one comma list of names (see
   * `STREAM_SYNC_DESIGN_FLAGS`; env `PS_STREAM_SYNC_FLAGS`). A host passes the
   * list as it got it and holds no flag table. A flag's own option above wins.
   */
  streamSyncFlags?: string;
  /**
   * Rotate the replica writer identity before this boot writes anything
   * (host contract §3.2). A host sets it when this database may be a copy:
   * a restore, a clone, or a reinstall onto existing data. PS cannot detect
   * a copy itself. Ignored unless replication runs in this boot.
   */
  rotateReplicaWriterIdentity?: boolean;
  /**
   * Host-owned short-lived access-token broker for external OAuth storage
   * backends (e.g. Google Drive). Refresh tokens remain in the host boundary.
   */
  storageCredentials?: StorageCredentialProvider;
  /**
   * Enclave profile only: signs the sandbox's storage reads (GET and HEAD) on
   * its behalf, as the sandbox holds no key. Absent, enclave reads are refused.
   */
  storageReadAuthorizer?: StorageReadAuthorizer;
  /**
   * Enclave profile only: signs this server's read of its owner's switch
   * receipt. With it the server establishes the account mode itself, at start
   * and before each read. Absent, the mode stays unknown until a host posts it.
   */
  cutoverReadAuthorizer?: CutoverReadAuthorizer;
  /**
   * Enclave profile only: signs the reads of a source that moved to record
   * replication. Absent, or without `gatewayReceiptSigner`, a read of such a
   * source fails.
   */
  replicationReadAuthorizer?: (
    read: HostedReplicationReadRequest,
  ) => Promise<string>;
  /**
   * Enclave profile only: read a switched account's stream data into memory
   * when a request needs it. Absent, those reads are refused.
   */
  hostedStreamReads?: HostedStreamReadsSettings;
}

const DEFAULT_LOCAL_APPROVAL_PORT = 34127;

function resolveLocalApprovalPort(serverPort: number): number {
  const raw = process.env.LOCAL_AUTH_PORT;
  if (raw !== undefined) {
    const parsed = Number(raw);
    if (
      Number.isInteger(parsed) &&
      parsed >= 1 &&
      parsed <= 65535 &&
      parsed !== serverPort
    ) {
      return parsed;
    }
  }

  const adjacentPort = serverPort + 1;
  if (adjacentPort <= 65535) {
    return adjacentPort;
  }

  return DEFAULT_LOCAL_APPROVAL_PORT;
}

export async function createServer(
  config: ServerConfig,
  options?: CreateServerOptions,
): Promise<ServerContext> {
  assertReplicationSignerPins(options);
  if (
    options?.gatewayReceiptSigner &&
    options.streamSyncReplicationFixture &&
    !options.streamSyncBlobs
  )
    throw new Error(
      "Stream Sync replication requires a ciphertext custody adapter",
    );
  return bootstrapServer(config, options);
}

async function bootstrapServer(
  config: ServerConfig,
  options: CreateServerOptions | undefined,
): Promise<ServerContext> {
  const logger = createLogger(config.logging);
  const startedAt = new Date();
  // Which build this is, read once at start-up: embedded, else git, else none.
  const buildIdentity = readBuildIdentity();
  const isEnclave = options?.profile === "enclave";
  // The enclave profile delegates signing to the host. If the host cannot
  // sign a read, it goes unsigned (see `readClaims`). The standard profile
  // signs HEAD probes and bounded GETs with the server account.
  const storageReads = isEnclave
    ? {
        readOnly: {
          authorizeRead:
            options?.storageReadAuthorizer ??
            (async () => {
              throw new ServerSigningUnavailableError();
            }),
        },
        logger,
      }
    : { serverAccountKind: "server-key" as const, logger };
  // The host's own pool, closed at cleanup. An injected fetch belongs to its
  // caller.
  const keepAlive =
    options?.outboundFetch || isEnclave ? undefined : createKeepAliveFetch();
  const outboundFetch = options?.outboundFetch ?? keepAlive?.fetch;
  if (isEnclave && process.env.VANA_OWNER_PRIVATE_KEY) {
    throw new Error("VANA_OWNER_PRIVATE_KEY is forbidden in enclave profile");
  }
  // Fail at startup, not at the first MCP approval, on a bad TTL.
  mcpGrantDefaultExpiry(options?.mcpGrantTtlSeconds);

  const storageRoot = resolveRootPath(
    options?.rootPath ?? options?.serverDir ?? DEFAULT_ROOT_PATH,
  );
  let dataDir = options?.dataDir ?? join(storageRoot, "data");
  const indexPath = join(storageRoot, "index.db");
  const configPath = join(storageRoot, "config.json");
  const syncCursorPath = join(storageRoot, "sync-cursor.json");
  const pendingBlobDeletionsPath = join(
    storageRoot,
    "pending-blob-deletions.json",
  );
  const uploadAttemptsPath = join(storageRoot, "upload-attempts.json");
  const tokensPath = join(storageRoot, "tokens.json");
  const revisionJournalDir = join(storageRoot, "cas-revisions");
  const metadataSentinelPath = join(storageRoot, "cas-metadata-initialized");
  const historyUnknownPath = join(storageRoot, "cas-history-unknown");
  const pathExists = async (path: string): Promise<boolean> => {
    try {
      await access(path);
      return true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
      throw error;
    }
  };
  const hadIndex = await pathExists(indexPath);
  const hadMetadataSentinel = await pathExists(metadataSentinelPath);
  const hadStateFile = await pathExists(join(storageRoot, "state.json"));
  const hadSyncCursor = await pathExists(syncCursorPath);
  const hadKeyFile = await pathExists(join(storageRoot, "key.json"));
  let hadRevisionJournalEntries = false;
  try {
    hadRevisionJournalEntries = (await readdir(revisionJournalDir)).length > 0;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const metadataSentinelContent = hadMetadataSentinel
    ? await readFile(metadataSentinelPath, "utf8")
    : null;
  let hadLocalData = false;
  try {
    hadLocalData = (await readdir(dataDir)).length > 0;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }

  const newDirectoryParents = new Set<string>();
  for (const requested of [storageRoot, dataDir]) {
    let current = requested;
    while (!(await pathExists(current))) {
      const parent = dirname(current);
      if (parent === current) break;
      newDirectoryParents.add(parent);
      current = parent;
    }
  }
  await mkdir(storageRoot, { recursive: true });
  await mkdir(dataDir, { recursive: true });
  dataDir = await realpath(dataDir);
  for (const parent of [...newDirectoryParents].sort(
    (a, b) => a.length - b.length,
  )) {
    await fsyncDirectory(parent);
  }

  // Owner and keys (DRK Minimum spec 4.9): VANA_DRK, then the stored stanza,
  // then VANA_MASTER_KEY_SIGNATURE. The stanza's wrap opens with key.json.
  const keyPath = join(storageRoot, "key.json");
  const openStanzaWrap: OpenDelegateWrap = (wrap, ct, expected) =>
    openDelegateWrapWithKeyFile(keyPath, wrap, ct, expected);
  const stanzaPath = join(storageRoot, DRK_STANZA_FILE);
  const ownerKeys = await resolveOwnerKeys({
    env: process.env,
    ownerSignature: options?.ownerSignature,
    ownerDrk: options?.ownerDrk,
    stanzaPath,
    openWrap: openStanzaWrap,
  });
  /** The raw signature, when the server was given one (dev UI only). */
  const masterKeySignature = ownerKeys.signature;
  const serverOwner: `0x${string}` | undefined = ownerKeys.owner;
  // One live keyring for every reader and writer; a stanza swaps its keys.
  const liveOwnerKeys: LiveOwnerKeys | undefined = serverOwner
    ? createLiveOwnerKeys(
        ownerKeys.keyring ?? createKeyring({}),
        ownerKeys.drkActive,
        // A keyless (OWNER_ADDRESS-only) boot builds none of the key-dependent
        // services; a stanza it takes needs a restart to be used.
        { servicesStarted: ownerKeys.keyring !== undefined },
      )
    : undefined;
  /** Set when the server booted with keys; the key-dependent services need it. */
  const ownerKeyring: Keyring | undefined =
    ownerKeys.keyring && liveOwnerKeys?.keyring;
  // One mode per runtime, from one place: the shared account-mode module. The
  // write gate, the read selector, the PDPP importer and every MCP engine
  // consume the bound view of this one authority. Hosts feed it the Account's
  // answers through `POST /v1/account-mode/evidence` (or
  // `context.accountModeAuthority`). Boot reads the saved records from disk and
  // never waits for the Account.
  let importWaker: ImportWaker | undefined;
  const rawModeAuthority = createModeAuthority({
    store:
      options?.accountModeStore ??
      createFileModeRecordStore(join(storageRoot, "account-mode"), {
        onCorrupt: (file) =>
          logger.warn({ file }, "account mode record could not be read"),
      }),
    // An answer that leaves the owner On wakes the import.
    onOn: () => void importWaker?.wake(),
    onWarning: (message, detail) => logger.warn({ detail }, message),
  });
  await rawModeAuthority.ready;
  // Boot recovery of legacy work needs a known mode, and at boot the mode is
  // usually still unknown. The module is wrapped so that the first answer that
  // makes it known re-runs that recovery (see `recoverLegacyFiles`). Every
  // consumer still sees one authority.
  let modeHeard: () => Promise<void> = async () => {};
  const recoverOnceHeard = () =>
    modeHeard().catch((err: unknown) => {
      logger.warn(
        { err },
        "legacy file recovery after the mode was heard failed",
      );
    });
  // An always-on server has no signed-in host to feed it: it reads the owner's
  // switch receipt itself, into the same record.
  const hostedMode =
    isEnclave && serverOwner && options?.cutoverReadAuthorizer
      ? createHostedModeAuthority({
          authority: rawModeAuthority,
          owner: serverOwner,
          readCutover: createCutoverReader({
            gatewayUrl: config.gateway.url,
            ownerAddress: serverOwner,
            chainId: config.gateway.chainId,
            registryAddress: config.gateway.contracts
              .dataRegistry as `0x${string}`,
            authorize: options.cutoverReadAuthorizer,
            fetch: outboundFetch,
          }),
          onAnswer: recoverOnceHeard,
          onWarning: (message, err) => logger.warn({ err }, message),
        })
      : undefined;
  const accountModeAuthority: ModeAuthority = hostedMode ?? {
    ...rawModeAuthority,
    submitEvidence: async (input) => {
      const decision = await rawModeAuthority.submitEvidence(input);
      await recoverOnceHeard();
      return decision;
    },
  };
  const reindexInProgressPath = join(storageRoot, "reindex-in-progress");
  const hasReindexInProgress = async (): Promise<boolean> => {
    return pathExists(reindexInProgressPath);
  };
  const markHistoryUnknown = async (): Promise<void> => {
    await writeFileDurably(historyUnknownPath, "unknown\n");
    await writeFileDurably(metadataSentinelPath, "unknown\n");
  };
  const recoverIncompleteWindowsFirstBoot =
    process.platform === "win32" &&
    !hadIndex &&
    !hadLocalData &&
    !hadRevisionJournalEntries &&
    !hadStateFile &&
    !hadSyncCursor &&
    !hadKeyFile &&
    metadataSentinelContent === "initialized\n";
  if (recoverIncompleteWindowsFirstBoot) {
    // Earlier Windows builds (1.57–1.97) failed on read-only fsync right after
    // writing `cas-metadata-initialized` (and wrote `cas-history-unknown` on retry)
    // before `index.db` or owner state existed. Clear that poison before booting.
    await rm(historyUnknownPath, { force: true });
    await fsyncDirectory(storageRoot);
  } else if ((hadMetadataSentinel || hadLocalData) && !hadIndex) {
    await markHistoryUnknown();
  } else if (
    (hadMetadataSentinel && metadataSentinelContent !== "initialized\n") ||
    (await pathExists(historyUnknownPath))
  ) {
    await markHistoryUnknown();
  } else if (!hadMetadataSentinel) {
    await writeFileDurably(metadataSentinelPath, "initialized\n");
  }
  const markReindexInProgress = async (): Promise<void> => {
    await writeFileDurably(
      reindexInProgressPath,
      `${new Date().toISOString()}\n`,
    );
  };
  const clearReindexInProgress = async (): Promise<void> => {
    await rm(reindexInProgressPath, { force: true });
    await fsyncDirectory(storageRoot);
  };
  const hasScopeClosedMarker = async (scope: string): Promise<boolean> => {
    const journalPath = join(
      revisionJournalDir,
      `${createHash("sha256").update(scope).digest("hex")}.revision.closed`,
    );
    try {
      await access(journalPath);
      return true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
      throw error;
    }
  };

  const db = initializeDatabase(indexPath);
  const sourceDeletes = sourceDeleteJournal(db);
  function assertEraseAvailable(): void {
    // A replica installation retains source payloads outside canonical
    // rows, including operations that a peer may still need to recover.
    if (
      db
        .prepare(
          "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pdpp_replica_own_writes'",
        )
        .get()
    ) {
      throw new ProtocolError(
        409,
        "SOURCE_DELETE_REPLICA_ERASURE_UNAVAILABLE",
        "This server cannot erase the source's retained replica history.",
      );
    }
  }
  // The one seal every legacy file and row is made durable through. It asks
  // the authority above under the module's lock; nothing else decides.
  const legacyWriteSeal = createLegacyWriteSeal({
    authority: accountModeAuthority,
    owner: serverOwner,
    sourceAdmission: sourceDeletes.admission,
  });
  await migrateLocalState({
    storageRoot,
    dataDir,
    configPath,
    syncCursorPath,
    tokensPath,
    db,
    logger,
  });
  // This database-held bit distinguishes an old index that needs open-marker
  // migration from a migrated index whose root sentinel was later lost.
  const openMarkerProtocolInitialized =
    db
      .prepare(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cas_open_marker_protocol'",
      )
      .get() !== undefined;
  const indexManager = createIndexManager(db, {
    revisionJournalDir,
    historyUnknownPath,
    // Existing databases predate open proofs. Later boots treat a missing
    // proof as an interrupted close or metadata loss, never as open.
    allowOpenMarkerMigration:
      hadIndex &&
      !openMarkerProtocolInitialized &&
      (!hadMetadataSentinel ||
        (process.platform === "win32" &&
          metadataSentinelContent === "initialized\n" &&
          !hadRevisionJournalEntries)),
  });
  db.exec(
    "CREATE TABLE IF NOT EXISTS cas_open_marker_protocol (id INTEGER PRIMARY KEY)",
  );
  const hierarchyOptions: HierarchyManagerOptions = { dataDir };

  await cleanupExpiredScopeImports(
    { hierarchyOptions, indexManager, legacyWriteSeal },
    Date.now(),
    true,
  );
  const resumeReindex = await hasReindexInProgress();
  // Finish what the last run acknowledged and did not publish, and rebuild a
  // lost index. Every legacy file and row it makes durable goes through the
  // seal: an unswitched account gets them back, a switched one has them
  // dropped, and while the mode is unknown they are left in place, with the
  // reindex marker kept, for the pass that runs once the mode is heard.
  const recoverLegacyFiles = async (): Promise<void> => {
    await recoverStagedDataFiles({
      indexManager,
      hierarchyOptions,
      legacyWriteSeal,
    });
    let needsRecoveryScan = false;
    for (const scope of indexManager.listIndexedScopes()) {
      const closed = await hasScopeClosedMarker(scope);
      if (resumeReindex || closed) {
        indexManager.closeScopeForWrites(scope);
      }
      if (!closed && !indexManager.hasTrustedRevisionJournal(scope)) {
        needsRecoveryScan = true;
        indexManager.closeScopeForWrites(scope);
      }
    }
    const indexedCount = db
      .prepare("SELECT COUNT(*) AS count FROM data_files")
      .get() as { count: number };
    if (indexedCount.count === 0 || resumeReindex || needsRecoveryScan) {
      // The marker is a legacy file like any other: only an unswitched account
      // gets a new one. An existing marker is left as it is, and a refused
      // account (switched, or mode unknown) has nothing marked on its behalf.
      if (!resumeReindex) {
        await legacyWriteSeal
          .commit(() => markReindexInProgress())
          .catch((err: unknown) => {
            if (!(err instanceof LegacyWriteRefusedError)) throw err;
          });
      }
      await reindexLegacyDataFiles({
        indexManager,
        hierarchyOptions,
        legacyWriteSeal,
        closeRecoveredScopeForWrites: async (scope) =>
          resumeReindex ||
          (await hasScopeClosedMarker(scope)) ||
          !indexManager.hasTrustedRevisionJournal(scope),
      });
      // Files left unindexed because the mode was unknown are still owed.
      if (legacyWriteSeal.verdict() !== "unknown") {
        await legacyWriteSeal.remove(() => clearReindexInProgress());
      }
    }
    // Operations acknowledged before the last stop and not yet published
    // finish (or, on a switched account, are dropped) before they are read.
    await recoverImportOperations({
      indexManager,
      hierarchyOptions,
      legacyWriteSeal,
    });
  };
  let rerunWhenModeHeard = true;
  let recoveryPass: Promise<void> = recoverLegacyFiles();
  modeHeard = async () => {
    if (!rerunWhenModeHeard || legacyWriteSeal.verdict() === "unknown") return;
    rerunWhenModeHeard = false;
    await recoveryPass.catch(() => undefined);
    recoveryPass = recoverLegacyFiles();
    await recoveryPass;
  };
  await recoveryPass;
  if (legacyWriteSeal.verdict() !== "unknown") rerunWhenModeHeard = false;
  // Sync moves stored bytes and must see them unchanged (the upload hashes
  // them). Every reader gets the served port, which projects legacy scope
  // bodies from stored PDPP records.
  const storageDeps = {
    indexManager,
    hierarchyOptions,
    legacyWriteSeal,
    sourceAdmission: sourceDeletes.admission,
  };
  const rawDataStorage = createNodeDataStorage(storageDeps);
  const accountStorageMode = accountStorageModeFor(
    accountStorageModeOf(accountModeAuthority),
    serverOwner,
  );
  const served = (storage: DataStoragePort) =>
    withLegacyProjection(storage, {
      onIssue: (issue) =>
        issue.kind === "projection_failed"
          ? logger.warn(issue, "Legacy scope served read refused")
          : logger.info(issue, "Legacy scope projection left rows out"),
    });
  // An enclave server's files are old downloads. A request reads only what its
  // own load matched with the registry, and everything else reads nothing.
  const loadedStorage = isEnclave
    ? (loads: readonly ScopeLoad[]) =>
        served(loadedScopesStorage(rawDataStorage, loads, accountStorageMode))
    : undefined;
  const dataStorage = loadedStorage
    ? loadedStorage([failedLoad("*", "gateway_unavailable")])
    : served(rawDataStorage);

  const givenGateway =
    options?.gatewayClient ?? createGatewayClient(config.gateway.url);
  const gatewayClient = isEnclave
    ? readOnlyGateway(
        withGatewayDeadlines(
          options?.gatewayClient
            ? givenGateway
            : withCancellableServerLookup(
                givenGateway,
                config.gateway.url,
                outboundFetch,
              ),
        ),
      )
    : givenGateway;

  // X402 payment enforcement on data reads. When config.payment.enabled is
  // true, GET /v1/data/:scope requires builders to supply a signed X-PAYMENT
  // header on every read; the server forwards to gateway.payForOperation.
  // See packages/core/src/payment/x402.ts. Off-by-default for development
  // and test setups where signing payment per read is friction.
  if (config.payment.enabled) {
    logger.info("X402 payment enforcement enabled on data reads");
  }

  const ownerPrivateKey = process.env.VANA_OWNER_PRIVATE_KEY as
    `0x${string}` | undefined;
  const ownerTunnelSigner = ownerPrivateKey
    ? privateKeyToAccount(
        ownerPrivateKey.startsWith("0x")
          ? ownerPrivateKey
          : (`0x${ownerPrivateKey}` as `0x${string}`),
      )
    : null;

  let serverAccount: ServerAccount | undefined;
  let serverSigner: ServerSigner | undefined;
  let identity: IdentityInfo | undefined;
  // Shared with canSync: registration is unknown until a lookup confirms it.
  const isServerRegistered = () => Boolean(identity?.serverId);
  // Startup and tunnel identity lookups cannot grant retirement authority.
  let retirementRegistrationReady = false;

  if (serverOwner) {
    const recoveredServerOwner = serverOwner;
    logger.info(
      { owner: serverOwner, keys: ownerKeys.source },
      ownerKeys.source === "signature"
        ? "Server owner derived from master key"
        : "Server owner configured",
    );
    if (
      ownerTunnelSigner &&
      ownerTunnelSigner.address.toLowerCase() !==
        recoveredServerOwner.toLowerCase()
    ) {
      throw new Error(
        ownerKeys.source === "signature"
          ? "VANA_OWNER_PRIVATE_KEY does not match VANA_MASTER_KEY_SIGNATURE owner"
          : "VANA_OWNER_PRIVATE_KEY does not match the server owner",
      );
    }

    // Enclaves receive public identity only; standard mode owns its key file.
    serverAccount =
      options?.serverAccount ?? loadOrCreateServerAccount(keyPath);
    logger.info(
      { owner: serverOwner, serverAddress: serverAccount.address },
      "Server account loaded",
    );

    serverSigner = createServerSigner(serverAccount, {
      chainId: config.gateway.chainId,
      contracts: config.gateway.contracts,
    });

    // Identity starts with serverId=null; background services will populate it
    identity = {
      address: serverAccount.address,
      publicKey: serverAccount.publicKey,
      serverId: null,
    };
  } else {
    logger.warn(
      "Neither VANA_DRK, a DRK stanza, VANA_MASTER_KEY_SIGNATURE nor OWNER_ADDRESS set — owner-restricted endpoints will return 500",
    );
  }

  // Resolve PS_ACCESS_TOKEN for cloud control-plane / bootstrap auth.
  // This is not the per-login CLI session token returned to users.
  let accessToken: string | undefined = process.env.PS_ACCESS_TOKEN;
  if (!accessToken && process.env.CLOUD_MODE === "true") {
    try {
      const metadataRes = await fetch(
        "http://metadata.google.internal/computeMetadata/v1/instance/attributes/ps-access-token",
        {
          headers: { "Metadata-Flavor": "Google" },
          signal: AbortSignal.timeout(2000),
        },
      );
      if (metadataRes.ok) {
        const token = (await metadataRes.text()).trim();
        if (token.length > 0) {
          accessToken = token;
          logger.info("PS control-plane token loaded from instance metadata");
        }
      }
    } catch {
      logger.debug(
        "Could not read PS control-plane token from instance metadata",
      );
    }
  }
  if (accessToken) {
    logger.info(
      "PS_ACCESS_TOKEN configured — control-plane bearer auth enabled",
    );
  }

  // Download frpc binary eagerly (auth-independent) so it's ready when the user signs in
  let frpcBinaryPath = "";
  if (config.tunnel.enabled && !isEnclave) {
    try {
      frpcBinaryPath = await ensureFrpcBinary(storageRoot, {
        log: (msg) => logger.info(msg),
        binaryPath: config.tunnel.binaryPath,
      });
    } catch (err) {
      logger.warn({ err }, "Failed to download frpc binary - tunnel disabled");
    }
  }

  // Derivative data: the gateway lineage client signs lineage reads with the
  // server key (the gateway treats a registered server as the owner's) and
  // registers derivatives with their lineage. Needs the server account.
  // The one server-key request signer: lineage reads, and the inference
  // relay calls below, authenticate to the gateway with the same scheme.
  const requestSigner =
    serverAccount && !isEnclave
      ? createRequestSigner(serverAccount)
      : undefined;
  const lineageGateway: LineageGatewayPort | undefined = requestSigner
    ? createGatewayLineageClient({
        gatewayUrl: config.gateway.url,
        requestSigner,
        fetch: outboundFetch,
      })
    : undefined;

  const additionsOwnerSigner =
    options?.ownerRequestSigner ??
    (ownerTunnelSigner &&
    serverOwner &&
    ownerTunnelSigner.address.toLowerCase() === serverOwner.toLowerCase()
      ? {
          signRequest: (params: Parameters<RequestSigner["signRequest"]>[0]) =>
            buildWeb3SignedHeader({
              ...params,
              signMessage: (message: string) =>
                ownerTunnelSigner.signMessage({ message }),
            }),
        }
      : undefined);

  // Storage takes an erase from the owner or a registered server, as it does
  // every other delete.
  const storageEraseRequestSigner = additionsOwnerSigner ?? requestSigner;
  if (options?.streamSyncReplicationHost && !storageEraseRequestSigner)
    throw new ReplicationBootError("requestSigner");

  // --- Sync engine setup ---
  let syncManager: SyncManager | null = null;
  const streamSyncWriter = null;
  let localSyncDeps: LocalSyncDeps | undefined;
  let backgroundClosed = false;
  let localSync: LocalSync | undefined;
  let localDb: SqlDriver | undefined;
  // One recorder for the process, built before the database opens so the
  // owner's change feed can subscribe at once (`GET /v1/sync/events`).
  const viewChanges = createViewChanges();
  let openingLocalSync: Promise<LocalSync> | undefined;
  let resumingSourceDeletes: Promise<void> | undefined;
  let sourceDeleteRetry: ReturnType<typeof setTimeout> | undefined;
  let sourceDeleteDelay = 250;
  let resumeSourceDeletes = async (): Promise<void> => {};
  function requireStreamMode() {
    if (backgroundClosed)
      throw new ProtocolError(
        503,
        "STREAM_READ_UNAVAILABLE",
        "Stream sync is unavailable",
      );
    const mode = accountStorageMode.read();
    if (mode === "unknown")
      throw new ProtocolError(
        503,
        "ACCOUNT_MODE_UNKNOWN",
        "Waiting for the account storage mode",
      );
    if (mode !== "switched")
      throw new ProtocolError(
        409,
        "STREAM_SYNC_NOT_ENABLED",
        "Stream sync is not enabled for this account",
      );
    if (
      isEnclave ||
      !ownerKeyring ||
      !serverOwner ||
      !serverAccount ||
      !serverSigner
    )
      throw new ProtocolError(
        503,
        "STREAM_READ_UNAVAILABLE",
        "Stream sync is unavailable on this server",
      );
  }
  // Which design flags are on: the host's list, then the environment.
  const designFlags = streamSyncFlagsOn(options?.streamSyncFlags, process.env);
  const streamSyncReplicationFixture = pinGatewayStreamLogEvidence(
    config.gateway,
    options?.gatewayReceiptSigner,
    options?.streamSyncReplicationFixture,
  );
  const cutover =
    serverOwner && serverAccount && serverSigner && requestSigner
      ? createGatewayReplicationCutover({
          gateway: config.gateway,
          gatewayReceiptSigner: options?.gatewayReceiptSigner,
          host: options?.streamSyncReplicationHost,
          owner: serverOwner,
          writer: serverAccount.address,
          signer: serverSigner,
          requestSigner,
          gatewayClient,
          fetch: outboundFetch,
        })
      : undefined;
  const stampClock =
    options?.streamSyncStampClock ?? createRegistryStampClock();
  // One registry client for the cycle's reads and the change probe.
  let streamSyncRegistryClient: StreamSyncRegistry | undefined;
  function streamSyncRegistry(): StreamSyncRegistry {
    return (streamSyncRegistryClient ??= options?.streamSyncRegistry
      ? withRegistryObservations(options.streamSyncRegistry)
      : createGatewayStreamSyncRegistry({
          stampClock,
          gatewayUrl: config.gateway.url,
          ownerAddress: serverOwner!,
          fetch: outboundFetch,
        }));
  }
  /**
   * What erasing a deleted connection's log objects needs of the host: the
   * owner-signed storage delete, tombstone finality and the version inventory.
   * Set where the sync's delete path is composed; absent in an enclave and
   * where sync is off, which then erase nothing.
   */
  let logErasurePorts: LogErasurePorts | undefined;
  /**
   * What retiring a deleted connection's legacy copy needs of the host
   * (`localdb/legacy-delete.ts`): the gateway head, the sync manager's durable
   * scope delete, its blob queue and tombstone finality. Set once the sync
   * manager exists; absent where sync is off or the server cannot delete.
   */
  let legacyDeletePorts: LegacyDeletePorts | undefined;
  let legacyRetirePorts: LegacyRetirePipelinePorts | undefined;
  /** The stream-sync database of this owner; it exists once a sync opened it. */
  const localDatabaseFile = () =>
    localDatabaseFileAt(
      storageRoot,
      serverOwner!,
      streamSyncNetwork(config.gateway),
    );
  const warnLocalCommit = (error: unknown) =>
    logger.warn(
      { error: String(error) },
      "stream sync: stored data could not be made readable with sync off",
    );
  async function getLocalSync(): Promise<LocalSync> {
    requireStreamMode();
    if (localSync) return localSync;
    openingLocalSync ??= (async () => {
      await mkdir(dirname(localDatabaseFile()), { recursive: true });
      const network = streamSyncNetwork(config.gateway);
      const driver = openBetterSqlite3(localDatabaseFile());
      try {
        // Every write the sync engine makes goes through the driver this
        // returns, so the recorder sees each commit.
        const db = await openLocalDb(
          driver,
          {
            owner: serverOwner!,
            network,
            deviceId: serverAccount!.address,
          },
          {
            durableReplication:
              (cutover ?? streamSyncReplicationFixture) !== undefined,
            viewChanges: { recorder: viewChanges, logger },
            backUpBeforeUpgrade: (current, from) =>
              backUpBeforeUpgrade(localDatabaseFile(), current, from, logger),
          },
        );
        const storage = createSyncStorageAdapter({
          config,
          serverOwner: serverOwner!,
          serverAccount: serverAccount!,
          ...storageReads,
          fetch: outboundFetch,
          storageCredentials: options?.storageCredentials,
          fallbackReadToVana: config.storage.backend === "gdrive",
        });
        const deps: LocalSyncDeps = {
          db,
          ownerAddress: serverOwner!,
          queue: connectionQueue(async (connectionId, kind, work) => {
            if (kind === "apply" || kind === "purge") return work();
            const connector =
              parseScope(connectionId)?.connector ??
              (
                await db.query<{ connector: string }>(
                  "SELECT connector FROM connections WHERE connection_id = ?",
                  [connectionId],
                )
              )[0]?.connector;
            return connector
              ? sourceDeletes.admission.write({ connector }, work)
              : work();
          }),
          sourceAdmission: sourceDeletes.admission,
          resumeSourceDeletes: () => resumeSourceDeletes(),
          dropUpgradeBackup: () =>
            dropUpgradeBackup(localDatabaseFile(), logger),
          registry: streamSyncRegistry(),
          keyPieceBudget:
            options?.streamSyncKeyPieceBudget ?? DEFAULT_KEY_PIECE_BUDGET,
          cutover,
          replication: cutover ? undefined : streamSyncReplicationFixture,
          blobs:
            options?.streamSyncBlobs ?? createStorageStreamSyncBlobs(storage),
          keys: createStreamSyncKeyPorts(ownerKeyring!, nodeStreamCrypto),
          streamCrypto: nodeStreamCrypto,
          signer: serverSigner!,
          logger,
          stampClock,
          now: Date.now,
          newOp: randomUUID,
          // With sync off there is no manager to publish what an import or a
          // run stored, so the local commit is what makes it readable.
          recordsCommitted: () => {
            if (syncManager) syncManager.notifyRecordsCommitted();
            else void localSync?.commitLocally().catch(warnLocalCommit);
          },
          progressiveFirstLoad:
            options?.streamSyncProgressiveFirstLoad ??
            (designFlags.progressiveFirstLoad ||
              config.streamSync.progressiveFirstLoad),
          ...(options?.streamSyncPartTargetBytes === undefined
            ? {}
            : { partTargetBytes: options.streamSyncPartTargetBytes }),
          ...((options?.streamSyncPublishWhileCollecting ??
          designFlags.publishWhileCollecting)
            ? { publishWhileCollecting: true }
            : {}),
        };
        // The bodies of windowed aliases are written here for the length of a
        // response. Without it (its startup sweep failed) aliases are read in
        // memory, capped, as before.
        const aliasSpool = await openAliasSpool(storageRoot, logger);
        const sync = createServerLocalSync(deps, {
          ...(aliasSpool ? { aliasSpool } : {}),
          localOnly: !config.sync.enabled,
          resolveArtifact: (digest) =>
            manifestArtifactResolver(pdppAuth?.retainedManifests ?? [])(digest),
          streamScopeManifests: () => pdppAuth?.retainedManifests ?? [],
          // Replica erasure is refused only at request admission, before the
          // first write. A delete that is already durable runs to the end.
          eraseLegacy: (connector) =>
            eraseConnectorLeftovers(connector, {
              storage: rawDataStorage,
              ...(syncManager && { syncManager }),
              pdpp: pdppConnections,
              manifests: pdppAuth?.retainedManifests ?? [],
            }),
          // A deleted connection's encrypted log objects leave storage once
          // its delete settled. Only a server that deletes from storage can
          // (see `logErasurePorts`); the ports are read when an erasure runs.
          erasure: () => logErasurePorts,
          legacyDelete: () => legacyDeletePorts,
          legacyRetire: () => legacyRetirePorts,
          legacyWriteReady: () => retirementRegistrationReady,
        });
        // What earlier runs stored with sync off is readable from the first
        // answer on, before any request gets this sync.
        await sync.commitLocally().catch(warnLocalCommit);
        localSyncDeps = deps;
        localDb = db;
        localSync = {
          ...sync,
          deleter: {
            ...sync.deleter,
            // Both the owner route and embedded callers use this facade.
            // Hold the exclusive stream-sync writer before the final check.
            requestConnectionDelete: (connector, request) =>
              switchedSourceDelete.requestDelete(
                () => {
                  requireStreamMode();
                  assertEraseAvailable();
                },
                () => sync.deleter.requestConnectionDelete(connector, request),
              ),
          },
        };
        return localSync;
      } catch (error) {
        // A worker whose open failed answers every op, close included, with
        // that open error. The cleanup must not replace the error we report.
        await driver.close().catch(() => undefined);
        if ((error as { code?: string }).code === "SQLITE_DATABASE_HARD_LINKED")
          throw Object.assign(
            new Error(
              "The database file has a second hard link, so another process could open it. Stop every app that uses it and replace the extra link with a separate copy.",
            ),
            { code: "SQLITE_DATABASE_HARD_LINKED", cause: error },
          );
        throw error;
      }
    })().finally(() => {
      openingLocalSync = undefined;
    });
    const result = await openingLocalSync;
    requireStreamMode();
    return result;
  }
  // The requests and the storage adapter are its own: they carry timeouts the
  // legacy file path does not have.
  const hostedFetch = withRequestTimeout((input, init) =>
    (outboundFetch ?? fetch)(input, init),
  );
  const hostedStreamReads =
    isEnclave &&
    options?.hostedStreamReads &&
    serverOwner &&
    serverAccount &&
    ownerKeyring
      ? createServerHostedStreamReads({
          settings: options.hostedStreamReads,
          owner: serverOwner,
          network: streamSyncNetwork(config.gateway),
          keyring: ownerKeyring,
          registry:
            options.streamSyncRegistry ??
            createGatewayStreamSyncRegistry({
              gatewayUrl: config.gateway.url,
              ownerAddress: serverOwner,
              fetch: hostedFetch,
            }),
          storage: options.streamSyncBlobs
            ? { blobs: requireBounded(options.streamSyncBlobs) }
            : createSyncStorageAdapter({
                config,
                serverOwner,
                serverAccount,
                ...storageReads,
                fetch: hostedFetch,
              }),
          ...(options.gatewayReceiptSigner &&
            options.replicationReadAuthorizer &&
            config.storage.config.vana && {
              moves: createGatewayHostedMoves({
                gateway: config.gateway,
                gatewayReceiptSigner: options.gatewayReceiptSigner,
                storage: { url: config.storage.config.vana.apiUrl },
                owner: serverOwner,
                gatewayClient,
                authorize: options.replicationReadAuthorizer,
                fetch: hostedFetch,
              }),
            }),
          logger,
        })
      : undefined;
  const localSyncSource =
    !isEnclave && serverOwner && ownerKeyring ? getLocalSync : undefined;
  const switchedSourceDelete = createSwitchedSourceDeleteHold({
    mode: accountStorageMode.read,
    modeGeneration: () => rawModeAuthority.generation(accountStorageMode.owner),
    databaseFile: localDatabaseFile,
    getDeleter: async () => (await getLocalSync()).deleter,
  });
  /**
   * Late-bound PDPP importer.
   *
   * The sync engine is wired here, but the PDPP servers mount much further
   * down: they need the index (to derive the connector inventory), the
   * declarations and the auth store, none of which exist yet. Rather than
   * reorder boot around the newer subsystem, the download worker holds this
   * stable delegate and it starts importing the moment PDPP mounts. While
   * PDPP is disabled or fails to mount, `importer` stays null and the
   * delegate reports every envelope as skipped — sync behaves exactly as it
   * did before this existed.
   */
  // The account-mode authority and the legacy-write seal were built before
  // storage (see `accountModeAuthority` above): the same instances serve the
  // write gate, the read selector, the PDPP importer and every MCP engine.
  let pdppImporterImpl: PdppImporter | null = null;
  const pdppImporter: PdppImporter = {
    importEnvelope: async (envelope) =>
      (await pdppImporterImpl?.importEnvelope(envelope)) ?? {
        status: "skipped",
      },
    // Before PDPP mounts, nothing is settled: an entry indexed during that
    // window must still be retried once the real importer attaches, which is
    // the "enable PDPP after an earlier sync" case.
    needsRetry: (scope, collectedAt) =>
      pdppImporterImpl?.needsRetry(scope, collectedAt) ?? true,
  };
  // Deletion-aware registry view. Independent of sync: the data route uses
  // it to answer 410 for scopes the owner deleted even when sync is off.
  const dataPointFeed =
    options?.dataPointFeed ??
    createGatewayDataPointFeed({
      gatewayUrl: config.gateway.url,
      ownerRequestSigner: additionsOwnerSigner,
      fetch: outboundFetch,
    });
  // Read-side memory of tombstones, shared by the sync workers (which feed
  // it) and the data route (which consults it on every read).
  const scopeDeletions = createScopeDeletionTracker({
    feed: dataPointFeed,
    serverOwner,
    logger,
    deletionHistory: serverOwner
      ? createScopeDeletionHistory(db, serverOwner)
      : undefined,
  });

  // --- Derivative compute (question -> derivative) ---
  // The scheduler exists before the sync manager so downloads can mark
  // questions stale; it reaches the sync manager lazily to upload results.
  const questionStore = createSqliteQuestionStore(db);
  const inferenceBaseUrl =
    process.env.INFERENCE_BASE_URL ?? config.inference.baseUrl;
  // E2EE to the Phala gateway is on unless config or INFERENCE_E2EE=false
  // turns it off (local development against a provider without ACI).
  const inferenceE2ee =
    process.env.INFERENCE_E2EE !== undefined
      ? process.env.INFERENCE_E2EE !== "false"
      : config.inference.e2ee;
  // Local development only: production relays hold the provider key. A key
  // means the base URL is a provider, not the relay, so nothing is signed.
  const inferenceApiKey = process.env.INFERENCE_API_KEY;
  // The Vana inference relay only forwards requests signed by the owner or
  // by one of the owner's active registered servers; this is the same
  // server-key signer the lineage reads use.
  const inferenceSigner = inferenceApiKey ? undefined : requestSigner;
  const inferenceProvider =
    options?.inferenceProvider ??
    createOpenAiCompatibleInferenceProvider({
      baseUrl: inferenceBaseUrl,
      model: process.env.INFERENCE_MODEL ?? config.inference.model,
      apiKey: inferenceApiKey,
      requestSigner: inferenceSigner,
      encryption: inferenceE2ee
        ? createPhalaE2eeEncryption({
            baseUrl: inferenceBaseUrl,
            requestSigner: inferenceSigner,
            logger,
          })
        : undefined,
    });
  if (!inferenceE2ee) {
    logger.warn(
      { baseUrl: inferenceBaseUrl },
      "Inference E2EE is disabled: prompts and answers travel as plaintext over TLS",
    );
  }
  const derivativeScheduler: RecomputeScheduler = createRecomputeScheduler({
    store: questionStore,
    debounceMs: config.inference.recomputeDebounceMs,
    serverOwner,
    logger,
    compute: (questionId) =>
      computeQuestion(questionId, {
        // A -> B -> C: a question reading this derived scope goes stale.
        onDerivedWritten: (event) =>
          derivativeScheduler.markSourceChanged(event.scope, {
            lineageSources: event.lineageSources,
          }),
        storage: dataStorage,
        store: questionStore,
        provider: inferenceProvider,
        serverOwner,
        maxSourceItems: config.inference.maxSourceItems,
        syncManager: {
          notifyNewData: () => syncManager?.notifyNewData(),
        },
        scopeDeletions,
        writePolicyPorts: {
          authSessionVerifier: gatewayClient,
          grantVerifier: gatewayClient,
        },
        logger,
      }),
  });
  const derivativeCompute = {
    store: questionStore,
    scheduler: derivativeScheduler,
  };

  const additionsInventorySigner =
    options?.additionsInventorySigner ?? additionsOwnerSigner ?? requestSigner;
  let additions: DurableAdditionsService | undefined;
  if (
    additionsInventorySigner &&
    (!isEnclave || options?.additionsWriter) &&
    ownerKeyring &&
    liveOwnerKeys &&
    serverOwner &&
    serverAccount &&
    serverSigner
  ) {
    additions = createDurableAdditions({
      sourceAdmission: sourceDeletes.admission,
      onPublicationBlocked: (error) =>
        logger.warn(
          { code: error.code, retryable: error.retryable },
          error.message,
        ),
      deleteSystemScope: async (scope) => {
        if (!syncManager)
          throw new Error("Durable system deletion capability unavailable");
        const result = await syncManager.deleteScope(scope);
        if (!result.durable || result.steps.gateway.status === "failed") {
          throw new Error("System scope deletion was not durable");
        }
      },
      ownerAddress: serverOwner,
      network: `vana:${config.gateway.chainId}:${new URL(config.gateway.url).origin}`,
      inventory: createVersionInventoryClient({
        gatewayUrl: config.gateway.url,
        ownerAddress: serverOwner,
        ownerSigner: additionsInventorySigner,
        fetch: outboundFetch,
      }),
      storageAdapter:
        options?.additionsWriter?.storageAdapter ??
        createSyncStorageAdapter({
          config,
          serverOwner,
          serverAccount,
          ...storageReads,
          fetch: outboundFetch,
          storageCredentials: options?.storageCredentials,
          fallbackReadToVana: config.storage.backend === "gdrive",
        }),
      keyring: ownerKeyring,
      // Resolved per write: a stanza with active = true flips it while running.
      drkActive: () => liveOwnerKeys.drkActive,
      readOnly: isEnclave,
      signer: options?.additionsWriter?.signer ?? serverSigner,
      gateway: options?.additionsWriter?.gateway ?? gatewayClient,
    });
  }

  if (
    config.sync.enabled &&
    ownerKeyring &&
    liveOwnerKeys &&
    serverOwner &&
    serverAccount &&
    serverSigner
  ) {
    const keyring = ownerKeyring;
    const ownerKeysForWriters = liveOwnerKeys;

    const storageAdapter = createSyncStorageAdapter({
      config,
      serverOwner,
      serverAccount,
      ...storageReads,
      fetch: outboundFetch,
      storageCredentials: options?.storageCredentials,
      fallbackReadToVana: config.storage.backend === "gdrive",
    });

    const cursor = createSyncCursor(syncCursorPath, {
      legacyConfigPath: configPath,
    });

    const uploadDeps = {
      additions,
      storage: rawDataStorage,
      storageAdapter,
      // An injected client is a test double or a host's own; only the default
      // SDK client needs wrapping to take the attempt signal.
      gateway: options?.gatewayClient
        ? gatewayClient
        : withCancellableRegistration(gatewayClient, config.gateway.url),
      signer: serverSigner,
      keyring,
      // Resolved per write: a stanza with active = true flips it while running.
      drkActive: () => ownerKeysForWriters.drkActive,
      serverOwner,
      logger,
      lineageGateway,
      dataPointFeed,
      scopeDeletions,
    };

    // Durable deletion: gateway tombstone signed with the same server
    // account + AddData signer uploads use, storage DELETE authorised with
    // the same Web3Signed signer the storage provider uploads with.
    const deleteData = isEnclave
      ? null
      : createGatewayDeleteDataPort({
          gatewayUrl: config.gateway.url,
          fetch: outboundFetch,
          dataPointFeed,
          // Reserved vana.system.* heads: the gateway refuses an unsigned
          // read of them (owner wallet only) but admits this registered
          // server on the signed inventory. Server key, never an owner prompt.
          reservedHead: requestSigner
            ? (scope) =>
                createVersionInventoryClient({
                  gatewayUrl: config.gateway.url,
                  ownerAddress: serverOwner,
                  ownerSigner: requestSigner,
                  fetch: outboundFetch,
                }).head(scope)
            : undefined,
          serverOwner,
          signer: serverSigner,
          storage: {
            endpoint: resolveVanaStorageEndpoint(config),
            chainId: config.gateway.chainId,
            signMessage: (message) => serverAccount.signMessage(message),
          },
          ...(config.storage.backend !== "vana" ? { storageAdapter } : {}),
        });
    const pendingBlobDeletions = createFilePendingBlobDeletionStore(
      pendingBlobDeletionsPath,
    );
    // Blob deletes wait for the covering tombstone to be finalized, read from
    // the signed version inventory. `deleteData` exists only outside an
    // enclave, where `requestSigner` (and so the inventory signer) always
    // exists, so a deleting server cannot be built without finality.
    let tombstoneFinality:
      ReturnType<typeof createInventoryTombstoneFinality> | undefined;
    if (deleteData) {
      if (!additionsInventorySigner) {
        throw new Error(
          "A server that deletes data needs a version-inventory signer",
        );
      }
      tombstoneFinality = createInventoryTombstoneFinality(
        createVersionInventoryClient({
          gatewayUrl: config.gateway.url,
          ownerAddress: serverOwner,
          ownerSigner: additionsInventorySigner,
          fetch: outboundFetch,
        }),
      );
    }

    if (deleteData && tombstoneFinality && additionsInventorySigner) {
      logErasurePorts = {
        versions: inventoryVersionLister(
          createVersionInventoryClient({
            gatewayUrl: config.gateway.url,
            ownerAddress: serverOwner,
            ownerSigner: additionsInventorySigner,
            fetch: outboundFetch,
          }),
        ),
        finality: tombstoneFinality,
        objects: deleteData,
        eraseStorageLifetime:
          options?.storageEraseSigner && storageEraseRequestSigner
            ? createStorageLifetimeEraser({
                endpoint: resolveVanaStorageEndpoint(config),
                audience: options.storageAudience,
                chainId: config.gateway.chainId,
                ownerAddress: serverOwner,
                requestSigner: storageEraseRequestSigner,
                storageEraseSigner: options.storageEraseSigner,
                fetch: outboundFetch,
              })
            : undefined,
      };
    }

    const downloadDeps = {
      ...(localSyncSource && {
        localSync: { apply: async () => (await localSyncSource()).apply() },
      }),
      storage: rawDataStorage,
      storageAdapter,
      gateway: gatewayClient,
      cursor,
      keyring,
      serverOwner,
      logger,
      dataPointFeed,
      scopeDeletions,
      onDataPointIndexed: (event: {
        scope: string;
        lineageSources?: string[];
      }) =>
        derivativeScheduler.markSourceChanged(event.scope, {
          lineageSources: event.lineageSources,
        }),
      pdppImporter,
    };

    // The Desktop PS runs in the tray with no window of its own: the held
    // change request (or, when it is down, the timed probe) is what reaches a
    // change made while the app is in the background.
    const changeProbe =
      localSyncSource &&
      createRegistryChangeProbe(streamSyncRegistry(), {
        intervalMs: config.streamSync.changeProbeMs,
        push: { enabled: config.streamSync.changePush },
      });

    const fileLimits =
      isEnclave && options?.hostedStreamReads
        ? hostedReadLimits(options.hostedStreamReads)
        : undefined;
    syncManager = createSyncManager(uploadDeps, downloadDeps, {
      accountStorageMode,
      ...(changeProbe && { changeProbe }),
      ...(localSyncSource && {
        localSync: {
          hasPendingPublication: async (budget) =>
            (await localSyncSource()).hasPendingPublication(budget),
          cycle: async (scope, budget) =>
            (await localSyncSource()).cycle(scope, budget),
          captureDeltaEpochs: async () =>
            (await localSyncSource()).captureDeltaEpochs(),
          applyDelta: async (delta, epochs, budget) =>
            (await localSyncSource()).applyDelta(delta, epochs, budget),
        },
      }),
      deleteData,
      hydrateScopes: options?.hydrateScopes,
      pendingBlobDeletions,
      uploadAttemptStore: createFileUploadAttemptStore(uploadAttemptsPath),
      tombstoneFinality,
      transferMode: isEnclave ? "download-only" : "upload-download",
      requestedScopesOnly: isEnclave,
      ...(fileLimits && {
        requestedFileLimits: {
          maxFileBytes: fileLimits.maxSourceBytes,
          maxTotalBytes: fileLimits.maxTotalBytes,
        },
      }),
      async canSync(signal) {
        retirementRegistrationReady = false;
        try {
          const registration = isEnclave
            ? lookUpHostedServer(gatewayClient, serverAccount.address, signal)
            : gatewayClient.getServer(serverAccount.address);
          // Side by side and bounded, so an outage costs a hosted read one
          // limit and not the sum of two.
          const [serverInfo] = isEnclave
            ? await Promise.all([registration, hostedMode?.refresh()])
            : [await registration];
          identity!.serverId = serverInfo?.id ?? null;
          retirementRegistrationReady = Boolean(serverInfo?.id);
          if (retirementRegistrationReady) return { ok: true };
          return {
            ok: false,
            reason: "unregistered",
            message: "Register this Personal Server before syncing.",
          };
        } catch (err) {
          retirementRegistrationReady = false;
          logger.warn({ err }, "Could not verify server registration for sync");
          return {
            ok: false,
            reason: "registration_check_failed",
            message: "Could not verify server registration before syncing.",
          };
        }
      },
    });
    if (deleteData && tombstoneFinality && logErasurePorts) {
      const manager = syncManager;
      legacyDeletePorts = {
        scopesOf: (connector) =>
          storedScopesOfConnector(
            connector,
            rawDataStorage,
            manifestScopeResolver(pdppAuth?.retainedManifests ?? []),
          ),
        mode: modeFrom(legacyWriteSeal),
        head: legacyHeadFrom(dataPointFeed, serverOwner),
        retire: (scope, head) =>
          manager.deleteScope(scope, undefined, { fence: { head } }),
        pendingBlobs: pendingBlobsFrom(pendingBlobDeletions),
        finality: tombstoneFinality,
        // Done is re-derived from the gateway's history and storage's own
        // answers, never from this device's queue.
        versions: logErasurePorts.versions,
        objects: deleteData,
      };
    }
    if (legacyDeletePorts && tombstoneFinality && logErasurePorts)
      legacyRetirePorts = {
        scopesOf: (connector) =>
          storedScopesOfConnector(
            connector,
            rawDataStorage,
            manifestScopeResolver(pdppAuth?.retainedManifests ?? []),
          ),
        streamsOf: legacyStreamsOfScope,
        mode: modeFrom(legacyWriteSeal),
        head: legacyHeadFrom(dataPointFeed, serverOwner),
        finality: tombstoneFinality,
        versions: logErasurePorts.versions,
        rows: createLegacyRetireRows(
          db,
          indexManager,
          hierarchyOptions,
          legacyWriteSeal,
        ),
        ...createLegacyRetireRemote({
          gatewayUrl: config.gateway.url,
          dataPointFeed,
          serverOwner,
          signer: serverSigner,
          fetch: outboundFetch,
          storage: {
            endpoint: resolveVanaStorageEndpoint(config),
            chainId: config.gateway.chainId,
            signMessage: (message) => serverAccount.signMessage(message),
          },
        }),
      };
    syncManager.start();
    logger.info("Sync engine started");
  } else if (config.sync.enabled) {
    logger.warn(
      "Sync enabled in config but the server holds no owner key — sync disabled",
    );
  }

  const logsDir = join(storageRoot, "logs");
  await mkdir(logsDir, { recursive: true });
  const legacyAccessLogWriter = createAccessLogWriter(logsDir);
  const accessLogWriter: AccessLogWriter = {
    async write(entry) {
      if (localSyncSource && accountStorageMode.read() === "switched")
        await (await localSyncSource()).accessActivity.write(entry);
      else await legacyAccessLogWriter.write(entry);
    },
  };
  const legacyAccessLogReader = createAccessLogReader(logsDir);
  const accessLogReader: AccessLogReader = {
    async read(page) {
      if (localSyncSource && accountStorageMode.read() === "switched")
        return (await localSyncSource()).accessActivity.read(page);
      return legacyAccessLogReader.read(page);
    },
  };

  // Generate ephemeral dev token when devUi is enabled
  const devToken =
    config.devUi.enabled && !isEnclave ? generateDevToken() : undefined;

  // Token store for /auth/device flow (self-hosted CLI auth)
  const tokenStore: TokenStore = createTokenStore(tokensPath, logger);
  const cloudMode = process.env.CLOUD_MODE === "true";
  const localApprovalPort =
    cloudMode || isEnclave
      ? undefined
      : resolveLocalApprovalPort(config.server.port);

  // Mutable origin — starts with config value, updated when tunnel connects
  let effectiveOrigin = config.server.origin;
  let effectiveLocalApprovalOrigin: string | undefined;

  // Mutable tunnelManager — set when tunnel starts in background
  let tunnelManager: TunnelManager | undefined;

  // Registration can land after boot (desktop signing exchange or the
  // /ui/api registration route); the tunnel connect is gated on it, so the
  // route needs a way to trigger the deferred connect. Assigned inside
  // startBackgroundServices once the tunnel is reserved.
  let notifyServerRegistered: (serverId: string | null) => void = () => {};
  let registrationPollTimer: ReturnType<typeof setTimeout> | null = null;
  // Set by cleanup(). A poll iteration that is mid-flight when cleanup runs
  // holds no timer handle, so clearing the timer alone cannot stop it — and
  // a reserved-but-never-connected TunnelManager would happily spawn frpc
  // from an orphaned poll after shutdown. Every deferred path checks this.
  const clearRegistrationPoll = () => {
    if (registrationPollTimer) {
      clearTimeout(registrationPollTimer);
      registrationPollTimer = null;
    }
  };

  const hostedSyncManager = syncManager;

  // PDPP Authorization Server. Opt-in, and returns undefined unless the
  // deployment has an owner, retained declarations, and readable auth state —
  // so `/pdpp/v1` is mounted only when it can actually issue grants.
  const pdppAuth = await createPdppAuthDeps({
    config,
    storageRoot,
    logger,
    indexManager,
    serverOrigin: () => effectiveOrigin,
    serverOwner,
    devToken,
    accessToken,
    tokenStore,
  });

  // The replication door, once per boot and before any record store opens.
  // A refused re-enable keeps the server ready, with the flag off.
  const replication = resolveReplication(
    db,
    config.replication.enabled,
    logger,
  );
  // A copied database must not continue its original's writer sequences.
  // Before any store of this boot captures a write.
  const replicaWriterRotation = rotateReplicaWriterIdentityAtBoot(db, {
    requested: options?.rotateReplicaWriterIdentity === true,
    replicationEnabled: replication.enabled,
  });
  if (replicaWriterRotation !== "not_requested")
    logger.info(
      { replicaWriterRotation },
      "Replica writer identity rotation requested by the host",
    );

  // The replication runtime: receiver, transport worker and coordinator
  // driver. Only behind an open door; a flag-off boot constructs none of it.
  // It needs the owner, this server's registered key and the retained
  // declarations, and never runs in an enclave.
  let nodeReplication: NodeReplication | undefined;
  if (replication.enabled) {
    nodeReplication =
      !isEnclave &&
      ownerKeyring &&
      liveOwnerKeys &&
      serverOwner &&
      serverAccount &&
      serverSigner &&
      pdppAuth
        ? createNodeReplication({
            db,
            owner: serverOwner,
            chainId: config.gateway.chainId,
            declarations: pdppAuth.retainedDeclarations,
            serverAccount,
            ports: (owner) =>
              createReplicationNetworkPorts({
                config,
                owner,
                keyring: ownerKeyring,
                drkActive: () => liveOwnerKeys.drkActive,
                storage: createSyncStorageAdapter({
                  config,
                  serverOwner,
                  serverAccount,
                  ...storageReads,
                  fetch: outboundFetch,
                  storageCredentials: options?.storageCredentials,
                  fallbackReadToVana: config.storage.backend === "gdrive",
                }),
                gateway: gatewayClient,
                feed: dataPointFeed,
                signer: serverSigner,
              }),
            logger,
            switchedSourceDelete,
          })
        : { state: "blocked", reason: "missing_owner_key_or_declarations" };
    if (nodeReplication.state === "blocked")
      logger.warn(
        { reason: nodeReplication.reason },
        "Replication is on but cannot run on this boot",
      );
  }
  const replicaHost =
    nodeReplication?.state === "started" ? nodeReplication : undefined;

  if (pdppAuth) {
    registerLegacyDataConnections({
      db,
      serverOwner,
      connectionMethods: pdppAuth.connectionMethods,
      legacyScopes: indexManager
        .listDistinctScopes()
        .scopes.map(({ scope }) => scope),
      logger,
      replication: replication.enabled,
    });
  }

  // PDPP Resource Server. Mounts only alongside a mounted AS, so a real boot
  // yields both halves over ONE token authority — the AS's own
  // PdppTokenService, resolved in-process (Core §8 co-located). Without this
  // a real server can issue a valid grant-bound token that has nothing to
  // read, and cannot publish the RFC 9728 metadata a client needs to discover
  // where to authorize.
  const pdppRecords = createPdppRecordsDeps({
    pdppAuth,
    declarations: pdppAuth?.retainedDeclarations ?? [],
    db,
    serverOwner,
    // A getter, like `serverOrigin`: the tunnel replaces the local origin
    // after boot, and the protected-resource metadata must follow it.
    resource: () => effectiveOrigin,
    logger,
    configuredMethods: pdppAuth?.configuredMethods,
    replication: replication.enabled,
    heldSources: createStreamSyncHeldSources({
      mode: accountStorageMode,
      localSync: localSyncSource,
    }),
    replica: replicaHost && {
      store: replicaHost.store,
      reads: replicaHost.reads,
    },
  });

  // GET /pdpp/v1/owner/sources: sources holding the owner's connected data.
  // `instancesForSource` already answers nothing for any other subject.
  if (pdppAuth && pdppRecords?.instancesForSource) {
    const instancesForSource = pdppRecords.instancesForSource;
    pdppAuth.ownerDataSources = (subject) =>
      [
        ...new Set([
          ...pdppAuth.retainedDeclarations.map((d) => d.source_id),
          ...pdppAuth.connectionMethods.keys(),
        ]),
      ].filter((sourceId) => instancesForSource(subject, sourceId).length > 0);
  }

  // Design 2 (Vana-6.1 / 6.2): chain-enforced PDPP grants, opt-in. Issued
  // grants are registered as salted entries in the owner's PermissionsV2 slot
  // for the app, signed by this server as the owner's registered server, and
  // client reads require the entry live on chain (pdpp/chain-grants.ts).
  // NEW-3 (L2): turning chain grants off stops every on-chain removal, so an
  // entry still bound or ending would stay on chain (and payable at the
  // gateway) for good. The server still boots, but PDPP chain grants run in
  // their fail-closed mode (approvals refused, client reads denied, with the
  // reason below) unless the operator sets the override.
  let chainOffWithRegistrations: string | undefined;
  if (pdppAuth && !config.pdpp.chainGrants.enabled) {
    const live = pdppAuth.store.listChainRegistrations(["bound", "ending"]);
    if (
      live.length > 0 &&
      !config.pdpp.chainGrants.allowDisableWithRegistrations
    ) {
      chainOffWithRegistrations =
        `pdpp.chainGrants is off but ${live.length} PDPP grant(s) are still registered on chain. ` +
        "Turn it back on so their entries can be removed when the grants end, or end those grants first; " +
        "set pdpp.chainGrants.allowDisableWithRegistrations to serve PDPP without chain grants (the entries then stay on chain).";
      logger.error(
        { registrations: live.length },
        "PDPP chain grants are off with grants still on chain: PDPP approvals and client reads are refused",
      );
    } else if (live.length > 0)
      logger.warn(
        { registrations: live.length },
        "PDPP chain grants are off with grants still registered on chain; their entries stay there",
      );
  }
  let chainRegistrar:
    ReturnType<typeof createDesign2ChainGrants>["registrar"] | undefined;
  if (pdppAuth && chainOffWithRegistrations) {
    const chain = createDesign2ChainGrants({
      store: pdppAuth.store,
      logger,
      ready: null,
      unavailableReason: chainOffWithRegistrations,
    });
    pdppAuth.chainRegistrar = chain.registrar;
    if (pdppRecords) pdppRecords.chainEnforcement = chain.gate;
  }
  if (pdppAuth && config.pdpp.chainGrants.enabled) {
    const chain = createDesign2ChainGrants({
      store: pdppAuth.store,
      logger,
      ready:
        pdppRecords && serverOwner && serverAccount && serverSigner
          ? {
              gatewayUrl: config.gateway.url,
              ...(outboundFetch && { fetch: outboundFetch }),
              ...(options?.pdppChainReader && {
                chain: options.pdppChainReader,
              }),
              owner: serverOwner,
              deployment: {
                chainId: config.gateway.chainId,
                contractAddress: config.gateway.contracts
                  .dataPortabilityPermissions as `0x${string}`,
              },
              signMessage: (message) => serverAccount!.signMessage(message),
              signGrantRegistration: (msg) =>
                serverSigner!.signGrantRegistration(msg),
              clients: config.pdpp.clients,
              link: pdppRecords.connectionLink,
              declaredStreams: (sourceId) =>
                pdppAuth.retainedDeclarations
                  .find((d) => d.source_id === sourceId)
                  ?.streams.map((st) => st.name) ?? [],
              legacyScopes: (sourceId) =>
                [...LEGACY_SCOPE_BINDINGS.values()]
                  .filter(
                    (b) =>
                      b.pdppSource === sourceId ||
                      legacySourceId(b.pdppSource) === sourceId,
                  )
                  .map((b) => ({ scope: b.scope, streams: b.pdppStreams })),
              logScope: streamSyncLogScope,
              streamScope: streamSyncStreamScope,
            }
          : null,
    });
    pdppAuth.chainRegistrar = chain.registrar;
    chainRegistrar = chain.registrar;
    // Grants issued while chain grants were off get a pending registration
    // now, so their reads answer "retry" until they are on chain rather
    // than `grant_revoked`.
    const backfilled = isEnclave ? 0 : chain.registrar.backfill();
    if (backfilled > 0)
      logger.info(
        { backfilled },
        "PDPP chain grants: existing grants queued for chain registration",
      );
    if (pdppRecords) pdppRecords.chainEnforcement = chain.gate;
  }

  const pdppConnections = pdppAuth
    ? {
        store: replicaHost?.store ?? openRecordStore(db, replication.enabled),
        auth: pdppRecords?.auth ?? coLocatedAuthorizationService(pdppAuth),
        ownerSubjectId: serverOwner!,
        connectionMethods: new Map(pdppAuth.connectionMethods),
        configuredMethods:
          pdppRecords?.configuredMethods ?? new Map<string, string[]>(),
        canonicalSourceIds: new Set(
          pdppAuth.configuredMethods.map((method) => method.sourceId),
        ),
        sourceIds: new Set([
          ...pdppAuth.connectionMethods.keys(),
          ...pdppAuth.retainedDeclarations.map(
            (declaration) => declaration.source_id,
          ),
        ]),
      }
    : undefined;

  // Close the sync→PDPP loop. Until this runs the download worker holds an
  // inert delegate; from here a synced envelope carrying verified `$pdpp`
  // metadata reaches the store the RS serves reads from, which refuses it
  // until the metadata carries a method and binding generation (P8a).
  pdppImporterImpl =
    createPdppSyncImporter({
      records: pdppRecords,
      declarations: pdppAuth?.retainedDeclarations ?? [],
      documents: pdppAuth?.retainedDocuments ?? new Map(),
      serverOwner,
      legacyWriteSeal,
      logger,
    }) ?? null;

  // Standard mode keeps MCP clients (e.g. a claude.ai connector) signed in
  // across restarts. Enclaves use the TEE ingress's own sealed state.
  const mcpState =
    !isEnclave && ownerKeyring
      ? await openLocalMcpState({
          path: join(storageRoot, "mcp-state.json"),
          keyring: ownerKeyring,
          logger,
        })
      : undefined;

  // Database intake is available for an Account that answered On. An artifact
  // digest resolves only to a pinned connector manifest whose bytes this boot
  // verified (§6); an unknown digest answers `unknown_artifact`.
  const streamSyncIntake: RunIntake | undefined = localSyncSource
    ? {
        begin: async (...args) =>
          (await localSyncSource()).intake.begin(...args),
        batch: async (...args) =>
          (await localSyncSource()).intake.batch(...args),
        end: async (...args) => (await localSyncSource()).intake.end(...args),
        abort: async (...args) =>
          (await localSyncSource()).intake.abort(...args),
        publicationStatus: async (...args) =>
          (await localSyncSource()).intake.publicationStatus(...args),
        exactRunPublication: async (...args) =>
          (await (
            await localSyncSource()
          ).intake.exactRunPublication?.(...args)) ?? { state: "unknown" },
      }
    : undefined;

  // The server's own legacy store is a one-time seed for a switched owner.
  // The waker runs the import, then the retirement, when the Account answers
  // On and once at boot for an owner already switched. No host supplies a port.
  let legacyStoreRunner: LegacyStoreRunner | undefined;
  if (localSyncSource && serverOwner) {
    legacyStoreRunner = createLegacyStoreRunner({
      db,
      root: storageRoot,
      dataDir,
      owner: serverOwner,
      network: streamSyncNetwork(config.gateway),
      legacyWriteSeal,
      getDeps: async () => {
        await localSyncSource();
        return localSyncDeps!;
      },
      declarations: () => pdppAuth?.retainedDeclarations ?? [],
      methods: () => pdppAuth?.configuredMethods ?? [],
      manifests: () => pdppAuth?.retainedManifests ?? [],
      streamSync: () => config.streamSync,
      logger,
    });
    importWaker = createImportWaker({
      authority: accountModeAuthority,
      owner: serverOwner,
      importer: legacyStoreRunner,
      onWarning: (message, detail) => logger.warn({ detail }, message),
    });
  }

  const streamSyncSeed = localSyncSource
    ? createLocalSeed({
        getDeps: async () => {
          await localSyncSource();
          return localSyncDeps!;
        },
        manifests: () => pdppAuth?.retainedManifests ?? [],
        staging: createSeedStaging(
          createFsStreamSyncFiles(join(storageRoot, "stream-sync", "seed")),
        ),
      })
    : null;

  const legacyScopeView = createLegacyScopeView({
    logger,
    authority: createLegacyScopeAuthority(db),
    records: pdppRecords && legacyScopeRecords(pdppRecords),
    // Reuse the source-scoped declarations selected by the record server.
    // Declaration schema identity participates in projection revisions and
    // takeover cache keys; staging an upgrade takes effect on the next boot.
    declarations: pdppRecords?.declarations,
    configuredMethods: (sourceId) =>
      pdppRecords?.configuredMethods.get(sourceId) ?? [],
    optInMethods: new Set(config.pdpp.optInMethods),
    readLegacyHead: async (head) => {
      if (
        head.path.startsWith("/") ||
        head.path.split(/[\\/]/).includes("..")
      ) {
        throw new Error("Unsafe indexed legacy path");
      }
      return DataFileEnvelopeSchema.passthrough().parse(
        JSON.parse(await readFile(join(dataDir, head.path), "utf8")),
      );
    },
    coverageThresholds: {
      maxPayloadRatio: takeoverLimit("PDPP_TAKEOVER_MAX_PAYLOAD_RATIO", 1.5),
      maxExtraBytes: takeoverLimit("PDPP_TAKEOVER_MAX_EXTRA_BYTES", 256 * 1024),
    },
  });
  const streamScopeResolver = () =>
    manifestScopeResolver(pdppAuth?.retainedManifests ?? []);
  const sourceStore =
    pdppRecords?.bindingStore ??
    (sourceDeletes.pending().length > 0
      ? (replicaHost?.store ?? openRecordStore(db, replication.enabled))
      : undefined);
  const canonicalSourceDelete: CanonicalSourceDeleteDeps | undefined =
    sourceStore && {
      storage: rawDataStorage,
      seal: legacyWriteSeal,
      serverOwner,
      logger,
      legacyScopeView,
      streamScopes: streamScopeResolver(),
      resetConnection: sourceStore.resetConnection,
      sourceDelete: {
        journal: sourceDeletes,
        newId: randomUUID,
        listConnections: sourceStore.listConnections,
        binding: sourceStore.getInstanceBinding,
        heldStreams: sourceStore.listHeldStreams,
        assertEraseAvailable,
        hasHeldData: sourceStore.hasHeldSourceData,
        eraseScopeArtifacts: (scope) => {
          eraseFirstSeenLedgerSync(hierarchyOptions, scope);
          return eraseScopeImportSessions(hierarchyOptions, scope);
        },
        backfill: sourceStore.backfillSourceForDelete,
      },
      syncManager,
      auditedDeletions: new Set(),
    };
  resumeSourceDeletes = () => {
    if (isEnclave || backgroundClosed || !canonicalSourceDelete)
      return Promise.resolve();
    clearTimeout(sourceDeleteRetry);
    sourceDeleteRetry = undefined;
    return (resumingSourceDeletes ??= (async () => {
      for (const intent of sourceDeletes.pending()) {
        try {
          await deleteCanonicalSource(
            canonicalSourceDelete,
            intent.connector,
            intent,
          );
        } catch (error) {
          logger.warn(
            { error, deleteId: intent.id },
            "Source deletion still needs to finish",
          );
        }
      }
    })().finally(() => {
      resumingSourceDeletes = undefined;
      if (backgroundClosed) return;
      if (!sourceDeletes.pending().length) {
        sourceDeleteDelay = 250;
        return;
      }
      sourceDeleteRetry = setTimeout(
        () => void resumeSourceDeletes(),
        sourceDeleteDelay,
      );
      sourceDeleteRetry.unref();
      sourceDeleteDelay = Math.min(sourceDeleteDelay * 2, 30_000);
    }));
  };

  const app = createApp({
    ...(options?.mcpActivityRecording === false && {
      mcpActivityRecorder: false as const,
    }),
    accountModeAuthority,
    refreshAccountMode: hostedMode?.refresh,
    legacyWriteSeal,
    pdppAuth,
    // Declaration submission, gated on the control-plane credential the
    // deployment already uses for operator surfaces (`PS_ACCESS_TOKEN`).
    // Deliberately NOT a new config field: `loadConfig()` rewrites
    // `config.json` with defaults on every boot, so a secret living there is
    // a secret at rest in a file the server edits. Without the credential the
    // route is not mounted and the declaration set stays exactly what config
    // made it.
    pdppDeclarations: pdppAuth
      ? {
          registry: pdppAuth.declarationRegistry,
          supportedConnectors: pdppAuth.supportedConnectors,
          operatorToken: accessToken,
        }
      : undefined,
    // Boot flag, read once here: an order-of-lookups trace for ordinary PDPP
    // requests, read back only with the operator credential. Off by default.
    pdppLookupTrace: pdppLookupTraceFromBoot({
      flag: process.env.PDPP_LOOKUP_TRACE,
      hasPdppAuth: Boolean(pdppAuth),
      operatorToken: accessToken,
    }),
    pdpp: pdppRecords && {
      ...pdppRecords,
      // An owner record delete on a switched account runs under a verified
      // connector artifact this server holds (localdb/owner-delete.ts).
      artifactDigestFor: (connector: string, version: string | null) =>
        manifestDigestFinder(pdppAuth?.retainedManifests ?? [])(
          connector,
          version,
        ),
    },
    pdppConnections,
    // The SAME stable delegate the download worker was given above, not a
    // second importer: both arrival routes must resolve to one importer over
    // one store, and this one is already late-bound to `pdppImporterImpl`.
    pdppImporter,
    mcpHydrateScopes:
      isEnclave && hostedSyncManager
        ? (scopes, request) => hostedSyncManager.hydrateScopes(scopes, request)
        : undefined,
    logger,
    version: pkg.version,
    ...(buildIdentity ? { build: buildIdentity } : {}),
    startedAt,
    indexManager,
    hierarchyOptions,
    serverOrigin: () => effectiveOrigin,
    localApprovalOrigin: () => effectiveLocalApprovalOrigin,
    localApprovalPort,
    serverPort: config.server.port,
    serverOwner,
    identity,
    gateway: isEnclave ? withAccessLookups(gatewayClient) : gatewayClient,
    gatewayConfig: config.gateway,
    paymentEnabled: config.payment.enabled,
    // Hosted servers have no such setting, whatever their config says.
    cloudStorageOff: () =>
      options?.cloudStorageOff === true && !cloudMode && !isEnclave,
    ownAppAccountUrl: config.payment.ownAppAccountUrl,
    gatewayUrl: config.gateway.url,
    lineageGateway,
    derivativeCompute,
    config,
    accessLogWriter,
    accessLogReader,
    readFulfillmentReporter: options?.readFulfillmentReporter,
    dataStorage,
    loadedStorage,
    additions,
    localSync: localSyncSource,
    streamSyncRead:
      hostedStreamReads && hostedStreamSyncRead(hostedStreamReads),
    viewChanges,
    localFile: localSyncSource
      ? async (id) => {
          const local = await localSyncSource();
          const row = await findLocalFileStream(localDb!, id);
          if (!row) return null;
          return {
            connectionId: row.connection_id,
            read: async () => {
              const decision = await local.resolver.resolve({
                scope: streamScope(row.connector, "", row.stream),
                connection: row.ns,
                cursor: null,
                legacyFile: false,
                isOwnerView: true,
              });
              if ("body" in decision)
                return new Response(decision.body, {
                  headers: { "Content-Type": "application/json" },
                });
              throw new ProtocolError(
                404,
                "STREAM_DATA_NOT_FOUND",
                "Stream data is unavailable",
              );
            },
          };
        }
      : undefined,
    // Latest legacy reads of connector scopes the owner collects into the
    // record store come from its rows: the same store and the same
    // configured methods the RS enforces. Composed with or without the RS,
    // so a scope whose data moved there is refused, not read from its stale
    // file, on a boot that does not mount the RS.
    legacyScopeView,
    canonicalSourceDelete: pdppRecords && canonicalSourceDelete,
    scopeDeletions,
    cloudMode,
    devToken,
    ownerSignature: masterKeySignature,
    ownerPrivateKey,
    drkStatus: liveOwnerKeys ? () => liveOwnerKeys.status() : undefined,
    drkStanza:
      !isEnclave && serverOwner && liveOwnerKeys
        ? createDrkStanzaService({
            owner: serverOwner,
            path: stanzaPath,
            writeFile: writeFileDurably,
            openWrap: openStanzaWrap,
            live: liveOwnerKeys,
            keyState: {
              fetch: createGatewayKeyStateFetch(config.gateway.url),
              config: {
                chainId: config.gateway.chainId,
                contracts: config.gateway.contracts,
              },
            },
            logger,
          })
        : undefined,
    accessToken,
    tokenStore,
    configPath,
    syncManager,
    streamSyncSeed,
    legacyStoreImport: () => legacyStoreRunner?.report() ?? null,
    streamSyncIntake,
    streamSyncConnectionDelete: localSyncSource
      ? {
          requestConnectionDelete: async (connector, request) => {
            // An early refusal can leave the stream-sync database unopened.
            assertEraseAvailable();
            const { deleter } = await localSyncSource();
            return deleter.requestConnectionDelete(connector, request);
          },
          readConnectionLifetime: async (connector) =>
            (await localSyncSource()).deleter.readConnectionLifetime(connector),
          deleteStatus: async (connector) =>
            (await localSyncSource()).deleter.deleteStatus(connector),
          deleteStatusSnapshot: async (connector) =>
            (await localSyncSource()).deleter.deleteStatusSnapshot(connector),
          requestLegacyRetire: async (connector) =>
            (await localSyncSource()).legacyRetirer.request(connector),
          legacyRetireStatus: async (connector) =>
            (await localSyncSource()).legacyRetirer.status(connector),
        }
      : null,
    streamScopeResolver,
    // Shutdown stops admission before the database closes.
    streamSyncAdmitting: () => !backgroundClosed,
    serverSigner,
    getTunnelStatus: () => tunnelManager?.getStatus() ?? null,
    mcpOAuthApprovalUrl: options?.mcpOAuthApprovalUrl,
    mcpScopeRequestApprovalUrl: options?.mcpScopeRequestApprovalUrl,
    mcpScopeRequestReviewHint: options?.mcpScopeRequestReviewHint,
    mcpExposeUnsharedScopes: options?.mcpExposeUnsharedScopes,
    mcpOwnerAccessEdit: options?.mcpOwnerAccessEdit,
    mcpScopeRequestGuidance: options?.mcpScopeRequestGuidance,
    mcpRequestableScopes: options?.mcpRequestableScopes,
    mcpGrantTtlSeconds: options?.mcpGrantTtlSeconds,
    mcpConnectionStore: mcpState?.connections,
    mcpOAuthAuthorizationStore: mcpState?.authorizations,
    mcpOAuthClientStore: mcpState?.clients,
    onServerRegistered: (serverId) => notifyServerRegistered(serverId),
    profile: options?.profile,
  });

  const cleanup = async () => {
    backgroundClosed = true;
    // Every stop runs, whatever an earlier one did: a stop that rejects must
    // not leave the sync manager's push request and timers live while the
    // index closes. The first error is rethrown once all have run.
    const errors: unknown[] = [];
    const attempt = async (stop: () => unknown) => {
      try {
        await stop();
      } catch (error) {
        errors.push(error);
      }
    };
    // The importer writes through the stores that close below.
    await attempt(() => importWaker?.stop());
    clearTimeout(sourceDeleteRetry);
    await attempt(() => resumingSourceDeletes);
    await attempt(() => clearRegistrationPoll());
    // Before the database closes: abort the running step and let it settle.
    await attempt(async () => {
      if (
        replicaHost &&
        !(await replicaHost.driver.stop(NODE_REPLICATION_STOP_GRACE_MS))
      )
        logger.warn("Replication step did not settle before shutdown");
    });
    await attempt(() => derivativeScheduler.stop());
    await attempt(() => chainRegistrar?.stop());
    await attempt(() => tunnelManager?.stop());
    await attempt(() => syncManager?.stop());
    // A request may have started an MCP state write it did not await.
    await attempt(() => mcpState?.close());
    await attempt(() => hostedStreamReads?.close());
    await attempt(async () => {
      // Finish an outstanding open before releasing the database lock.
      await openingLocalSync?.catch(() => undefined);
      await localSync?.close();
    });
    // However the steps above ended, the authority drains the legacy writes
    // it already admitted (they still need the index, which stays open until
    // they are done).
    await attempt(async () => {
      try {
        await accountModeAuthority.close();
      } finally {
        indexManager.close();
      }
    });
    // Last: the stops above send through it until they have settled. A
    // background request still in flight (a sync or replication step) gets the
    // pool's grace time to finish. An inbound request is not covered here:
    // `runShutdown` has already drained inbound requests or exited.
    await attempt(() => keepAlive?.close());
    if (errors.length > 0) throw errors[0];
  };

  const context: ServerContext = {
    app,
    logger,
    config,
    startedAt,
    indexManager,
    gatewayClient,
    accessLogReader,
    serverAccount,
    serverSigner,
    syncManager,
    streamSyncWriter,
    getLocalSync: localSyncSource,
    seedReplicationLifetime: async (input) =>
      cutover && localSyncSource
        ? (await localSyncSource()).seedReplicationLifetime(input)
        : { kind: "refused", code: "host-unavailable" },
    tunnelManager,
    tunnelUrl: undefined,
    isServerRegistered,
    localApprovalPort,
    getLocalApprovalOrigin: () => effectiveLocalApprovalOrigin,
    setLocalApprovalOrigin: (origin?: string) => {
      effectiveLocalApprovalOrigin = origin;
    },
    devToken,
    replicationStatus: replication.status,
    replication: nodeReplication,
    replicaWriterRotation,
    accountModeAuthority,
    legacyWriteSeal,
    serverOwner,
    startBackgroundServices: async () => {
      // An import owed from a saved On needs no new answer from the Account.
      if (!backgroundClosed) void importWaker?.wake();
      // Steps once now, then follows the coordinator's next wake.
      if (!backgroundClosed) replicaHost?.driver.start();
      // Replay questions a previous run left pending or stale: nothing
      // else reschedules them after a restart (registration and source
      // changes only cover new activity).
      if (!isEnclave) {
        derivativeScheduler.start();
      }
      // Design 2: reconcile chain registrations now and every minute.
      if (!isEnclave && !backgroundClosed) chainRegistrar?.start();

      // --- Gateway registration check (slow: HTTP call) ---
      if (serverAccount && identity) {
        try {
          const serverInfo = await gatewayClient.getServer(
            serverAccount.address,
          );
          identity.serverId = serverInfo?.id ?? null;
        } catch {
          // Gateway unreachable — assume not registered
        }

        if (identity.serverId) {
          logger.info(
            "Server registered with gateway — signing delegation active",
          );
        } else {
          logger.warn(
            {
              serverAddress: serverAccount.address,
              publicKey: serverAccount.publicKey,
            },
            "Server not registered. Register personal server with the gateway to enable delegation.",
          );
        }
      }

      // --- Tunnel setup (slow: subprocess wait) ---
      if (
        !isEnclave &&
        config.tunnel.enabled &&
        serverOwner &&
        serverAccount &&
        frpcBinaryPath
      ) {
        tunnelManager = new TunnelManager(storageRoot);
        context.tunnelManager = tunnelManager;

        const runId = randomUUID();

        let tunnelConnectStarted = false;
        const connectTunnel = async () => {
          const manager = tunnelManager;
          if (!manager || tunnelConnectStarted || backgroundClosed) {
            return;
          }
          tunnelConnectStarted = true;
          try {
            const url = await manager.connect();
            const tunnelStatus = manager.getStatus();
            if (tunnelStatus.status === "connected") {
              logger.info({ tunnelUrl: url }, "Tunnel established");
            } else {
              logger.warn(
                { tunnelUrl: url, warning: tunnelStatus.warning },
                "Tunnel URL reserved; waiting for tunnel connection",
              );
            }
          } catch (err) {
            logger.warn(
              { err },
              "Tunnel failed to connect - server running in local-only mode",
            );
            tunnelManager = undefined;
            context.tunnelManager = undefined;
            // Local-only mode must keep the local audience/URL: leaving the
            // public URL as effectiveOrigin would reject local Web3Signed
            // callers against an origin that will never route.
            effectiveOrigin = config.server.origin;
            context.tunnelUrl = undefined;
          }
        };

        // Poll fallback for registrations the route callback can't see
        // (e.g. desktop registers with the gateway directly and the sidecar
        // only observes it via a gateway lookup).
        const scheduleRegistrationPoll = () => {
          const pollStartedAt = Date.now();
          const poll = async () => {
            registrationPollTimer = null;
            if (backgroundClosed) {
              return;
            }
            try {
              const serverInfo = await gatewayClient.getServer(
                serverAccount.address,
              );
              if (serverInfo?.id) {
                if (identity) {
                  identity.serverId = serverInfo.id;
                }
                logger.info("Server registration detected — starting tunnel");
                await connectTunnel();
                return;
              }
            } catch {
              // Gateway unreachable — keep polling.
            }
            if (backgroundClosed) {
              return;
            }
            const interval =
              Date.now() - pollStartedAt < 2 * 60_000 ? 5_000 : 30_000;
            registrationPollTimer = setTimeout(() => void poll(), interval);
            registrationPollTimer.unref?.();
          };
          registrationPollTimer = setTimeout(() => void poll(), 5_000);
          registrationPollTimer.unref?.();
        };

        notifyServerRegistered = (serverId) => {
          if (backgroundClosed) {
            return;
          }
          if (serverId) {
            if (identity) {
              identity.serverId = serverId;
            }
            // Only a confirmed serverId stops the poll: on a null result the
            // poll keeps running so identity/health converge once the
            // gateway lookup sees the registration.
            clearRegistrationPoll();
          }
          void connectTunnel();
        };

        try {
          // Reserve the public URL without dialing the relay: the URL is
          // what registration needs, and dialing before the registration
          // lands poisons the relay's delegation cache (BUI-611).
          const url = tunnelManager.reserve(
            {
              walletAddress: serverAccount.address,
              ownerAddress: serverOwner,
              serverKeypair: serverAccount,
              tunnelSigner: ownerTunnelSigner
                ? {
                    signMessage: (message) =>
                      ownerTunnelSigner.signMessage({ message }),
                  }
                : undefined,
              runId,
              serverAddr: config.tunnel.serverAddr,
              serverPort: config.tunnel.serverPort,
              localPort: config.server.port,
            },
            frpcBinaryPath,
          );
          context.tunnelUrl = url;
          // The public URL is the audience clients sign against, so adopt it
          // as the effective origin as soon as it's known (matches the
          // unity-surfaces #583 sidecar patch).
          effectiveOrigin = url;

          if (identity?.serverId) {
            await connectTunnel();
          } else {
            logger.info(
              { tunnelUrl: url },
              "Tunnel start deferred until server registration — register to enable routing",
            );
            scheduleRegistrationPoll();
          }
        } catch (err) {
          logger.warn(
            { err },
            "Tunnel failed to start - server running in local-only mode",
          );
          tunnelManager = undefined;
          context.tunnelManager = undefined;
        }
      } else if (config.tunnel.enabled && !frpcBinaryPath) {
        logger.warn("frpc binary not available — tunnel disabled");
      } else if (config.tunnel.enabled) {
        logger.warn(
          "Tunnel enabled in config but no server owner is configured — tunnel disabled",
        );
      }
    },
    cleanup,
  };

  // Writers have read the durable source intents since opening the index.
  // Recovery can start even if the Account mode or PDPP declarations changed.
  void resumeSourceDeletes();
  return context;
}
