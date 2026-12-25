export { canonicalJsonBytes } from "../derivatives/e2ee/jcs.js";
export {
  deleteDataScopeContract,
  IngestPersistedError,
  ingestDataContract,
  ingestBinaryDataContract,
  listDataScopesContract,
  listDataVersionsContract,
  parseDataReadScopeContract,
  parseDataScopeContract,
  readDataContract,
  VersionSupersededError,
  VersionSlotTakenError,
} from "./data.js";
export {
  BINARY_MARKER,
  BINARY_ENCODING,
  buildBinaryEnvelopeData,
  decodeBinaryEnvelope,
  isBinaryEnvelope,
  sha256Hex,
  bytesToBase64,
  base64ToBytes,
  parseMetadataHeader,
  stringifyMetadataHeader,
} from "./binary.js";
export type { BinaryEnvelopeData, DecodedBinary } from "./binary.js";
export {
  configReadErrorContract,
  configWriteErrorContract,
  validateServerConfigContract,
} from "./config.js";
export {
  approveDeviceSessionContract,
  createMemoryDeviceSessionStore,
  DEVICE_POLL_INTERVAL_MS,
  DEVICE_SESSION_TTL_MS,
  initiateDeviceSessionContract,
  pollDeviceSessionContract,
  provisionDeviceTokenContract,
  revokeDeviceTokenContract,
} from "./auth-device.js";
export { listAccessLogsContract } from "./access-logs.js";
export {
  createGrantContract,
  listGrantsContract,
  revokeGrantContract,
  verifyGrantContract,
} from "./grants.js";
export {
  contractError,
  contractOk,
  contractProtocolError,
  normalizeIntegerParam,
  parseJsonObjectBody,
} from "./http.js";
export {
  oauthTokenContract,
  OAUTH_ACCESS_TOKEN_TTL_SECONDS,
  OAUTH_DEVICE_CODE_GRANT,
  parseOAuthBasicAuth,
} from "./oauth.js";
export {
  getSyncStatusContract,
  syncFileContract,
  triggerSyncContract,
} from "./sync.js";

export type {
  DataContractError,
  DataContractErrorBody,
  DataContractErrorCode,
  LegacyPrecondition,
  LegacyProducer,
  LegacyProducerProvenance,
  DeleteDataScopeContractInput,
  DeleteDataScopeContractResult,
  IngestDataContractInput,
  IngestDataContractResult,
  IngestBinaryDataContractInput,
  ListDataScopesContractInput,
  ListDataScopesContractResult,
  ListDataVersionsContractInput,
  ListDataVersionsContractResult,
  ReadDataContractInput,
  ReadDataContractResult,
} from "./data.js";
export type {
  DeviceContractResult,
  DeviceSession,
  DeviceSessionStore,
  DeviceTokenStorePort,
} from "./auth-device.js";
export type { ContractResult } from "./http.js";
export type {
  VerifyGrantContractInput,
  VerifyGrantRequestBody,
  CreateGrantRequestBody,
  CreateGrantContractInput,
  ListGrantsContractInput,
  RevokeGrantContractInput,
} from "./grants.js";
export type {
  OAuthDeviceSession,
  OAuthDeviceSessionLookup,
  OAuthTokenResult,
  OAuthTokenStorePort,
} from "./oauth.js";

export {
  deriveOuraCollectionRequirements,
  OURA_LEGACY_TAKEOVER_CONTRACT,
  type OuraCollectionRequirements,
} from "./oura-collection-requirements.js";
