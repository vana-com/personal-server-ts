/**
 * PDPP Core v0.1.0 Authorization Server.
 *
 * Public seam for the PDPP AS: selection validation, axis resolution, consent
 * review, grant issuance, grant-bound tokens, introspection, and revocation.
 * The Resource Server consumes `PdppTokenService.resolveToken` (co-located) or
 * `introspect` (separated) and enforces only from that result.
 */

export {
  PDPP_DATA_ACCESS_TYPE,
  PDPP_DATA_ACCESS_TYPE_V02,
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
  grantUsesLockedRules,
  usesLockedRules,
  isPreLockGrant,
  isSupportedPersistedGrant,
  hasUnsupportedGrantMajor,
  PDPP_GRANT_VERSION_CANDIDATE,
  PDPP_GRANT_VERSION,
  PDPP_GRANT_VERSION_V02,
  AI_TRAINING_PURPOSE,
  isV02Grant,
} from "./types.js";
export type {
  AccessMode,
  ClientClaims,
  ClientDisplay,
  DeclarationSnapshot,
  DeclaredPreset,
  DeclaredStream,
  DeclaredView,
  Grant,
  GrantStatus,
  InactiveReason,
  PdppAuthorizationDetail,
  PdppAuthorizationEntry,
  PdppAuthorizationResult,
  PdppAuthorizationResultV02,
  PdppIntrospectionResponse,
  PdppInstanceBinding,
  PdppTokenContext,
  PdppTokenKind,
  OwnerConditions,
  RecipientTerms,
  RequestedSelection,
  RequestedStream,
  Retention,
  SelectionRequest,
  SourceKind,
  StreamGrant,
  StreamMinimum,
  StreamRequest,
  TimeConstraint,
  TimeRange,
} from "./types.js";

export { validateSelectionRequest } from "./selection.js";
export {
  APPENDIX_A_PURPOSE_CODES,
  SUPPORTED_PROCESSING_PERMISSIONS,
  validatePublicDetail,
} from "./public-validation.js";
export type {
  PublicDetailFailure,
  PublicDetailValidation,
} from "./public-validation.js";
export {
  chooseLanguageVersion,
  isWellFormedLanguageTag,
  parseUiLocales,
  validateLanguageMap,
} from "./language.js";
export type {
  ChosenVersion,
  LanguageMap,
  LocalizableValue,
} from "./language.js";
export type {
  SelectionFailure,
  SelectionFailureCode,
  SelectionValidation,
} from "./selection.js";

export { REQUEST_TERMS_ID, resolveCommitments } from "./commitments.js";
export type {
  CommitmentsFailure,
  CommitmentsResult,
  ResolveCommitmentsInput,
  ResolvedCommitments,
} from "./commitments.js";

export { resolveSelection, validateCandidateOwnerChoices } from "./resolve.js";
export type {
  InstanceInventory,
  OwnerChoices,
  ResolutionFailure,
  ResolutionFailureCode,
  ResolutionResult,
} from "./resolve.js";

export {
  buildConsentReview,
  computeReviewDigest,
  ENVELOPE_DISCLOSURE_STATEMENT,
  isRegisteredPurposeCode,
  normalizeClientClaims,
} from "./review.js";
export type {
  BuildReviewInput,
  ConsentReviewModel,
  DisplayValueShown,
  ExistingGrant,
  RequesterIdentity,
  ReviewStream,
} from "./review.js";

export { issueGrant, withPairwiseSubject } from "./issuance.js";
export type {
  ConsentEvidence,
  IssuanceFailure,
  IssuanceFailureCode,
  IssuanceResult,
  IssueGrantInput,
} from "./issuance.js";

export {
  AUTHORIZATION_CODE_TTL_SECONDS,
  DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
  mayIssueRefreshToken,
  PdppTokenService,
  toAuthorizationDetail,
  toAuthorizationEntry,
} from "./tokens.js";
export type {
  TokenFailure,
  TokenFailureCode,
  TokenIssuanceResult,
  TokenResult,
  PdppTokenServiceOptions,
} from "./tokens.js";

export {
  grantEndAllowsIssuing,
  grantEndHasPassed,
  MAX_GRANT_LIFETIME_SECONDS,
  MIN_ACCESS_REMAINING_MS,
  parseGrantEnd,
  validateGrantLifetimeSeconds,
} from "./grant-end.js";
export type { GrantEnd } from "./grant-end.js";

export {
  approveAuthorization,
  AuthorizationSessionStore,
  denyAuthorization,
  fetchReview,
  REVIEW_SESSION_TTL_SECONDS,
} from "./approval.js";
export type {
  ApprovalFailure,
  ApprovalFailureCode,
  ApprovalResult,
  AuthorizationSession,
  InstanceChoice,
  ReviewFetchResult,
  SessionState,
} from "./approval.js";

export {
  REDIRECT_FAILURES_ARE_NEVER_REDIRECTED,
  validateRedirectUri,
} from "./redirect.js";
export type {
  RedirectFailure,
  RedirectFailureCode,
  RegisteredRedirectPolicy,
} from "./redirect.js";

export {
  computeS256Challenge,
  PKCE_METHOD_S256,
  validateCodeChallenge,
  verifyCodeVerifier,
} from "./pkce.js";
export type { PkceFailure, PkceFailureCode } from "./pkce.js";

export {
  hashToken,
  newOpaqueToken,
  initializePdppAuthStore,
  PdppAuthStore,
  PDPP_AUTH_STATE_VERSION,
  translateGrantInstances,
  AUTHORIZATION_ATTEMPT_RETENTION_MS,
  MAX_UNBOUND_AUTHORIZATION_ATTEMPTS,
  AuthorizationAttemptAlreadyApprovedError,
  PairwiseKeyUnavailableError,
  UnsupportedAuthStateError,
} from "./auth-state.js";
export type {
  AccessTokenRecord,
  AuthCodeRecord,
  ChainRegistration,
  GrantEndingReason,
  StoredGrant,
} from "./auth-state.js";

export {
  HistoryEvidenceError,
  HistoryRecorder,
  PendingActionJournal,
} from "./history.js";
export type {
  AnchorDocument,
  AnchoredErasure,
  AnchorIo,
  HistoryStatus,
  PendingJournalIo,
  PendingOwnerAction,
} from "./history.js";

export {
  DELETION_BOUND_MS,
  GrantLifecycleService,
  HISTORY_RETRY_AFTER_SECONDS,
  isRfc3339,
  parseRetainedUntil,
  PDPP_GRANT_LIFECYCLE_TYPE,
  RECONCILIATION_INTERVAL_MS,
  RETRY_INTERVAL_MS,
  STOP_USE_BOUND_MS,
} from "./lifecycle.js";
export type {
  AffectedGrant,
  ErasureOwnerView,
  GrantLifecycleServiceOptions,
  LifecycleAnswer,
  LifecycleEntry,
  LifecycleHttpResult,
  OwnerActionResult,
  OwnerEndingAction,
  OwnerGrantLifecycleView,
  ReadState,
  RecoverySession,
} from "./lifecycle.js";
export type {
  ErasureInstructionRecord,
  RetainedReportRecord,
} from "./lifecycle-store.js";

export {
  deleteStatements,
  DURABILITY_STATEMENT,
  finalReviewHeldDataStatements,
  keepStatement,
  narrowingStatements,
  PENDING_HISTORY_STATEMENT,
  RECOVERY_STATEMENT,
} from "./held-data-statements.js";

export {
  checkDeclarationUrl,
  computeDeclarationDigest,
  declaredSourceId,
  DECLARATION_FETCH_TIMEOUT_MS,
  MAX_DECLARATION_BYTES,
  MAX_REDIRECTS,
  parseDeclaration,
  retrieveDeclaration,
} from "./declaration.js";
export type {
  DeclarationFailure,
  DeclarationFailureCode,
  DeclarationFetcher,
  DeclarationResult,
  DeclarationTrustPolicy,
} from "./declaration.js";

export {
  MAX_CLIENT_DOCUMENT_BYTES,
  resolveUrlHostedClientIdentity,
} from "./client-identity.js";
export type {
  ClientDocumentFetcher,
  ClientIdentityFailure,
  ClientIdentityFailureCode,
  ClientIdentityResult,
} from "./client-identity.js";

export {
  mayRenderRemoteLogo,
  resolveRequesterIdentity,
  verifyClientIdDocument,
} from "./client-metadata.js";
export type {
  ClientIdMetadataDocument,
  RegisteredClientMetadata,
  ResolveRequesterInput,
} from "./client-metadata.js";

export {
  parseTime,
  compareTime,
  timeSortKey,
  legacyTimeBound,
  compareLegacyTimeBounds,
  declaredTimeType,
  type TimeType,
} from "./time.js";

export type { PdppSqlDatabase } from "./sql-database.js";
