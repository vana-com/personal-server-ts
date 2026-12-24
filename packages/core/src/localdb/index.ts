export type {
  LogPublicationTiming,
  SqlDriver,
  SqlReader,
  SqlStatement,
  SqlValue,
} from "./driver.js";
export { readerOf } from "./driver.js";
export { readState } from "./log-cutover-state.js";
export { localDatabaseName } from "./name.js";
export { LocalDbTooNew, migrate } from "./migrate.js";
export { MIGRATIONS } from "./schema.js";
export {
  applyDelete,
  mergeIncoming,
  replaceDelete,
  TEMP_TABLES,
  withOrigin,
  type WriteOrigin,
} from "./merge.js";
export {
  LocalDbIdentityMismatch,
  openLocalDb,
  type LocalDbIdentity,
  type OpenLocalDbOptions,
} from "./open.js";
export { connectionQueue, type OperationKind } from "./queue.js";
export type { ConnectionQueue, ConnectionRow, LocalSyncDeps } from "./deps.js";
export { syncBeforeBegin } from "./sync-before-begin.js";
export { bootstrapConnections } from "./bootstrap.js";
export { checkRunFence, type FencePoint, type FenceTrip } from "./fence.js";
export { createRunIntakeStore, type RunIntakeStore } from "./run-intake.js";
export { createRunEndStore, type RunEndStore } from "./run-end.js";
export {
  decideReplace,
  replaceMayApply,
  type ReplaceInput,
} from "./replace.js";
export { applyConnection } from "./device-apply.js";
export {
  leavesUnconfirmed,
  type PublishResult,
  type PublicationReceipt,
} from "./publish.js";
export { applyLog } from "./device-log-apply.js";
export {
  LogDivergedError,
  applySegmentOperations,
  applySnapshotPart,
} from "./log-apply.js";
export { publishLog } from "./log-publish.js";
export { unwriteRefusedRun } from "./unwrite.js";
export {
  runCycle,
  runPublish,
  syncConnection,
  type CycleReport,
  type CycleScope,
  type FailedStream,
} from "./cycle.js";
export { UpdateRequiredError } from "./update-required.js";
export { purgeConnection } from "./purge.js";
export {
  createConnectionDeleter,
  ConnectionDeleteSuperseded,
  ConnectionStoppedError,
  type ConnectionDeleter,
  type DeleteIntent,
  type PendingDelete,
} from "./delete.js";
export type {
  ConnectionDeleteStatus,
  DeleteBlockReason,
  DeletePart,
} from "./delete-status.js";
export {
  legacyHeadFrom,
  modeFrom,
  modeOfAccount,
  pendingBlobsFrom,
  retireLegacyOf,
  type LegacyDeletePorts,
  type LegacyHead,
  type LegacyOutcome,
} from "./legacy-delete.js";
export {
  createLegacyRetirer,
  LegacyRetireNotAdmitted,
  LegacyRetireUnavailable,
  type LegacyRetirer,
  type LegacyRetireStatus,
} from "./legacy-retire-intent.js";
export {
  eraseDeletedConnectionLogs,
  inventoryVersionLister,
  retainedPiecesIn,
  type LogErasurePorts,
  type ConnectionErasure,
  type ErasureOutcome,
  type ErasureReport,
  type LogErasureDeps,
  type LogObjectEraser,
  type LogVersionLister,
  type RetainedPieces,
  type TombstoneFinality,
} from "./log-erase.js";
export { createBlobStore, type BlobStore } from "./blobs.js";
export {
  createRecordQuery,
  createGrantHistory,
  listCursor,
  type AliasRecordQuery,
  type ChangePage,
  type RecordPage,
  type RecordQuery,
  type StoredRecord,
} from "./query.js";
export { createLocalResolver } from "./device-resolve.js";
export type {
  LocalResolver,
  LocalAliasTarget,
  LocalAliasRecord,
  AliasScopes,
  AliasTargets,
} from "./resolve.js";
export {
  createLocalListing,
  type ListedScope,
  type LocalListing,
} from "./listing.js";
export { createLocalSync, type LocalSync } from "./sync.js";
export {
  createSaveWorkAdmission,
  type SaveWorkAdmission,
} from "./save-work-admission.js";
export { sweepAliasSpool } from "./alias-projection.js";
export {
  createViewChanges,
  NO_VIEW_CHANGES,
  type ViewChange,
  type ViewChangeListener,
  type ViewChangeRecorder,
  type ViewChanges,
} from "./view-changes.js";
export {
  createLocalHistory,
  type HistoryLineage,
  type HistoryResult,
  type HistoryVersionItem,
  type HistoryVersionsPage,
  type LocalHistory,
} from "./history.js";
export {
  createLocalRequirements,
  type LocalRequirements,
  type RequirementsAnswer,
  type SinceFieldSource,
} from "./requirements.js";

export {
  createLinkedRecordQuery,
  type ConnectionLink,
} from "./connection-link.js";
export {
  witnessLocalStream,
  type LocalStreamWitnessResult,
} from "./declaration-witness.js";
// PS-3 interface-only ports (F.2-F.5). Existing exports are unchanged.
export type * from "./legacy-import-types.js";
export * from "./import-ledger.js";
export * from "./legacy-import.js";
export * from "./legacy-quarantine.js";
export * from "./legacy-fold.js";
export * from "./legacy-seed-producer.js";
export * from "./legacy-scope-store.js";
export * from "./import-readback.js";
export * from "./legacy-retire.js";

export * from "./import-fingerprint.js";

export * from "./seed.js";

// Trusted composition ports; no connector/request flag grants producer access.
export { createSystemStreamStore } from "./system-streams.js";
export {
  systemStreamIdentity,
  type SystemStreamDescriptor,
} from "./system-stream-descriptor.js";

export { createLegacyRetireRemote } from "./legacy-retire-remote.js";
export {
  createLegacyRetirePipeline,
  type LegacyRetirePipelinePorts,
  type RetirementRows,
  type RetirementAuthority,
} from "./legacy-retire-pipeline.js";
export * from "./owner-delete.js";
export {
  createSourceDeleteAdmission,
  SourceWriteFencedError,
  type SourceDeleteAdmission,
  type SourceDeleteIntent,
  type SourceDeleteJournal,
} from "./source-delete-admission.js";
export { bumpDeleteEpoch } from "./delete-epoch.js";

export {
  createGatewayStreamLogEvidence,
  pinGatewayStreamLogEvidence,
  type StreamLogFinalityRpc,
} from "./log-gateway-evidence.js";
export type {
  HeldStreamLogGroup,
  StreamLogAcceptance,
  StreamLogAttempt,
  StreamLogCommitment,
  StreamLogCutover,
  StreamLogReplicationEvidence,
  StreamLogReplicationWriter,
  StreamLogSlot,
  StreamLogSlotEvidence,
} from "./log-replication-evidence.js";
export type { OwnerRecord } from "./log-preview.js";

export {
  DEFAULT_KEY_PIECE_BUDGET,
  phoneKeyPieceBudget,
  type KeyPieceBudget,
} from "./log-key-pieces.js";
export {
  createGatewayStreamLogWriter,
  createReplyLossFault,
  GatewayCutoverRefusedError,
} from "./log-gateway-writer.js";
export { GatewayPublicationRefusedError } from "./log-publication-refusal.js";
export type { GatewayWriterE2eFaults } from "./log-gateway-writer.js";
export {
  assertReplicationSignerPins,
  ReplicationBootError,
} from "./replication-host.js";
export type {
  ReplicationProtocolProofRefusal,
  SeedAttachmentLoss,
  SeedReplicationLifetime,
  SeedReplicationReport,
  SeedReplicationLifetimeResult,
  StreamSyncReplicationHost,
} from "./replication-host.js";

export { createGatewayCutoverReads } from "./log-cutover-reads.js";
export type {
  LegacyCutoverBasis,
  StreamLogSuccessor,
} from "./log-cutover-reads.js";
export { verifyLegacyCutoverBasis } from "./log-cutover-basis.js";
export { createGatewayReplicationCutover } from "./log-cutover-host.js";
