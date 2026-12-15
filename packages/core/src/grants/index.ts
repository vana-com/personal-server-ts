export {
  GRANT_REGISTRATION_TYPES,
  GRANT_REVOCATION_TYPES,
  grantRegistrationDomain,
  grantRevocationDomain,
  isDataPortabilityGatewayConfig,
  verifyGrantRegistration,
  type DataPortabilityGatewayConfig,
  type GrantRegistrationMessage,
  type GrantRevocationMessage,
  type VerifyGrantRegistrationInput,
  type VerifyGrantRegistrationResult,
} from "@opendatalabs/vana-sdk/browser";

// Canary 87b4310 flattened the grant shape — `parseGrantRegistrationPayload`
// and `DataPortabilityGrantPayload` are gone with the JSON blob they
// described. Grants now live entirely on top-level fields of
// `GatewayGrantResponse` (scopes, grantVersion, expiresAt, paymentStatus,
// status, fee). Re-export the response shape so callers don't need to reach
// into vana-sdk's gateway subpath directly.
export type {
  GatewayGrantResponse,
  GatewayGrantStatus,
  GatewayGrantFee,
  GrantListItem,
} from "@opendatalabs/vana-sdk/browser";

export { gatewayGrantLiveness } from "./gateway-grant.js";

// The PS checks the owner's signature on gateway grant rows itself, with a
// local version floor (spec/grant-read/).
export {
  createGrantAuthenticity,
  createInMemoryGrantFloorStore,
  createKvGrantFloorStore,
  candidateGrantIds,
  decodeFloor,
  encodeFloor,
  maxFloor,
  GrantFloorCorruptError,
  type SignedBuilderRow,
  type GrantAuthenticityOptions,
  type GrantAuthenticityPort,
  type GrantFloor,
  type GrantFloorKv,
  type GrantFloorStore,
  type VerifiedGrantRegistration,
} from "./owner-signed-grant.js";

// §6 — the PDPP↔chain grant binding. Keyed by existing chain permission
// identity; adds no field to any signed struct.
export {
  createPdppGrantBinding,
  grantVersionStillAuthorizes,
  isValidGrantVersion,
  samePermission,
  verifyPdppGrantBinding,
  type ChainPermissionRef,
  type CreateBindingInput,
  type PdppGrantBinding,
  type ResolvedBuilder,
  type VerifyBindingInput,
} from "./pdpp-binding.js";
export {
  assertWritableGrantVersion,
  bindingsAgree,
  createInMemoryPdppGrantBindingStore,
  permissionKey,
  type PdppGrantBindingStore,
} from "./pdpp-binding-store.js";
// Design 2: the salted grant fingerprint listed in the PermissionsV2 slot.
export {
  computePdppGrantEntry,
  isPdppGrantEntry,
  newPdppGrantSalt,
  pdppCanonicalJson,
  PdppCanonicalJsonError,
  PDPP_ENTRY_DOMAIN,
  PDPP_ENTRY_PREFIX,
} from "./pdpp-chain-entry.js";
