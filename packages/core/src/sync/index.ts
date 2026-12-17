export type { SyncStatus, SyncError } from "./types.js";
export type { SyncCursor } from "./cursor.js";
export {
  classifySyncFailure,
  inferPayloadKind,
  type ClassifiedSyncFailure,
  type ClassifySyncFailureInput,
  type SyncDownloadFailureTelemetryEvent,
  type SyncFailureDisposition,
  type SyncFailureStage,
  type SyncFileIssue,
  type SyncPayloadKind,
} from "./issues.js";
export {
  createSyncManager,
  type ChangeProbe,
  type ChangePush,
  type SyncManager,
  type SyncManagerOptions,
} from "./engine/sync-manager.js";
export {
  DEFAULT_CHANGE_PROBE_MS,
  createRegistryChangeProbe,
  type RegistryChangeProbeOptions,
} from "./engine/change-probe.js";
export {
  CHANGE_PUSH_WAIT_MS,
  createRegistryChangePush,
  type RegistryChangePushOptions,
} from "./engine/change-push.js";
export type {
  DownloadDiagnosticsHook,
  DownloadWorkerDeps,
} from "./workers/download.js";
// The single-data-point download path, exported so an integration test can
// drive the REAL decrypt-and-index worker end to end rather than restate it.
export {
  downloadAll,
  downloadOne,
  unlessAborted,
  type DownloadResult,
} from "./workers/download.js";
export {
  createRequestedRetryMemory,
  createRequestedScopeLoads,
  type HydrateScopesOptions,
  type RequestedScopeLoads,
} from "./workers/requested-scopes.js";
export {
  failedLoad,
  isScopePattern,
  scopeLoadMessage,
  scopePatternCovers,
  scopeSourceName,
  type FailedScopeLoad,
  type ScopeLoad,
  type ScopeLoadFailure,
} from "./scope-load.js";
export { assertReadsFiles, loadedScopesStorage } from "./loaded-storage.js";
export {
  createPdppImporter,
  isPermanentRejection,
  normalizeDigest,
  PDPP_METADATA_KEY,
  SUPPORTED_PDPP_METADATA_VERSION,
  type ImportableEnvelope,
  type ImportStreamShape,
  type PdppImporter,
  type PdppImporterDeps,
  type PdppImportOutcome,
  type PdppImportRejection,
  type PdppImportRejectionCode,
  type RetainedDeclaration,
} from "./pdpp-import.js";
export {
  BLOB_DELETE_BATCH_SIZE,
  deleteScope,
  planBlobDeletions,
  retryPendingBlobDeletions,
  type DeleteScopeDeps,
  type DeleteScopeResult,
  type DeleteScopeStep,
  type DeleteStepStatus,
  type RetryPendingBlobDeletionsResult,
} from "./workers/delete.js";
export {
  createGatewayDataPointFeed,
  feedFromGatewayClient,
  type GatewayDataPointFeedOptions,
} from "./data-point-feed.js";
export {
  createGatewayDeleteDataPort,
  type GatewayDeleteDataPortOptions,
} from "./delete-data-port.js";
export { createInventoryTombstoneFinality } from "./tombstone-finality.js";
export {
  createMemoryPendingBlobDeletionStore,
  createPendingBlobDeletionStore,
  normalizePendingBlobDeletionPlanned,
  normalizePendingBlobDeletions,
  type PendingBlobDeletionKv,
  type PendingBlobDeletionPlanned,
  type PendingBlobDeletionState,
} from "./pending-blob-deletions.js";
export {
  CRASHED_UPLOAD_REASON,
  MAX_INTERRUPTED_UPLOAD_ATTEMPTS,
  createMemoryUploadAttemptStore,
  UPLOAD_ATTEMPTS_ENVELOPE_VERSION,
  UploadAttemptStoreInvalidError,
  UploadAttemptWriteUncertainError,
  UPLOAD_ATTEMPTS_RESET_NOTICE,
  createUploadAttemptLedger,
  parseUploadAttemptsEnvelope,
  uploadAttemptKey,
  type UploadAttemptLease,
  type UploadAttemptLedger,
  type UploadAttemptRecord,
  type UploadAttemptToken,
  type UploadAttemptStore,
  type UploadAttemptsEnvelope,
} from "./upload-attempts.js";
export { computeDataPointId } from "./data-point-id.js";
export {
  createScopeDeletionTracker,
  deletionTimestamp,
  isEntryCoveredByTombstone,
  tombstoneVersion,
  DEFAULT_SCOPE_DELETION_GATEWAY_RETRY_MS,
  DEFAULT_SCOPE_DELETION_MAX_STALENESS_MS,
  type ScopeDeletionResolveOptions,
  type ScopeDeletionSource,
  type ScopeDeletionTracker,
  type ScopeDeletionHistory,
  type ScopeDeletionTrackerOptions,
  type ScopeDeletionVerdict,
  type ScopeTombstone,
} from "./scope-deletions.js";
export {
  TOMBSTONE_DATA_HASH,
  TOMBSTONE_METADATA_HASH,
  isTombstoneRecord,
} from "./tombstone.js";

export {
  NeedsFencedPublicationError,
  type FencedPublicationPort,
  type PublicationFence,
  type PublicationRecord,
} from "../publication/publish.js";

export {
  withCancellableRegistration,
  type CancellableRegistration,
} from "./cancellable-gateway.js";
