/**
 * ServerSigner — signs EIP-712 messages for gateway write operations.
 * Uses the ServerAccount's derived key for all signatures.
 */

import type { ServerAccount } from "../keys/server-account.js";
import type { GatewayConfig } from "../schemas/server-config.js";
import {
  grantRegistrationDomain,
  grantRevocationDomain,
  dataRegistryDomain,
  GRANT_REGISTRATION_TYPES,
  GRANT_REVOCATION_TYPES,
  ADD_DATA_TYPES,
  RECORD_DATA_ACCESS_TYPES,
  type GrantRegistrationMessage,
  type GrantRevocationMessage,
  type AddDataMessage,
  type RecordDataAccessMessage,
} from "@opendatalabs/vana-sdk/browser";
import {
  LINEAGE_ATTESTATION_TYPES,
  type LineageAttestationMessage,
} from "../lineage/attestation.js";

import {
  STREAM_CUTOVER_TYPES,
  type StreamCutoverMessage,
} from "../sync/account-mode/cutover-signature.js";

export interface ServerSigner {
  /**
   * Optional: signers written before stream-sync cutover do not implement it.
   * Hosts answer 503 CUTOVER_SIGNER_UNAVAILABLE when it is missing.
   */
  signStreamCutover?(msg: StreamCutoverMessage): Promise<`0x${string}`>;
  /** Address that signs (the server account). */
  readonly address: `0x${string}`;
  signGrantRegistration(msg: GrantRegistrationMessage): Promise<`0x${string}`>;
  signGrantRevocation(msg: GrantRevocationMessage): Promise<`0x${string}`>;
  /**
   * DPv2 AddData attestation: registers (scope, dataHash, metadataHash) at
   * the supplied expectedVersion on behalf of `ownerAddress`. The signer is
   * the personal server's account; the on-chain contract validates that this
   * server is a registered trusted server of the owner.
   */
  signAddData(msg: AddDataMessage): Promise<`0x${string}`>;
  /**
   * RECORD_DATA_ACCESS attestation: a server-signed delivery receipt that a
   * specific (scope, version) was served to `accessor`. Emitted on every
   * successful GET /v1/data/:scope; builders attach it to the AccessRecord
   * on their next gateway.payForOperation call so the gateway can settle
   * it on-chain via DataRegistryV2.recordDataAccess.
   *
   * recordId is a per-event bytes32 the contract pins to prevent replay.
   */
  signRecordDataAccess(msg: RecordDataAccessMessage): Promise<`0x${string}`>;
  /**
   * LineageAttestation (derivative data): binds a derivative's source list
   * to the exact (owner, scope, version, dataHash) it is registered with,
   * under the DataRegistry domain. The gateway requires it on POST /v1/data
   * with `lineage`; see lineage/attestation.ts for why.
   */
  signLineageAttestation(
    msg: LineageAttestationMessage,
  ): Promise<`0x${string}`>;
}

export function createServerSigner(
  account: ServerAccount,
  gatewayConfig: GatewayConfig,
): ServerSigner {
  return {
    address: account.address,

    async signGrantRegistration(
      msg: GrantRegistrationMessage,
    ): Promise<`0x${string}`> {
      return account.signTypedData({
        domain: grantRegistrationDomain(gatewayConfig),
        types: GRANT_REGISTRATION_TYPES,
        primaryType: "GrantRegistration",
        // Canary GrantRegistrationMessage is structured:
        //   {grantorAddress, granteeId, scopes, grantVersion, expiresAt}
        // No JSON `grant` blob, no `fileIds`. The legacy mapping that
        // converted bigint fileIds is gone with the field itself.
        message: msg as unknown as Record<string, unknown>,
      });
    },

    async signGrantRevocation(
      msg: GrantRevocationMessage,
    ): Promise<`0x${string}`> {
      return account.signTypedData({
        domain: grantRevocationDomain(gatewayConfig),
        types: GRANT_REVOCATION_TYPES,
        primaryType: "GrantRevocation",
        message: msg as unknown as Record<string, unknown>,
      });
    },

    async signStreamCutover(msg: StreamCutoverMessage): Promise<`0x${string}`> {
      return account.signTypedData({
        domain: dataRegistryDomain(gatewayConfig),
        types: STREAM_CUTOVER_TYPES,
        primaryType: "ActivateOwnerStreamSync",
        message: { ...msg },
      });
    },

    async signAddData(msg: AddDataMessage): Promise<`0x${string}`> {
      return account.signTypedData({
        domain: dataRegistryDomain(gatewayConfig),
        types: ADD_DATA_TYPES,
        primaryType: "AddData",
        message: msg as unknown as Record<string, unknown>,
      });
    },

    async signLineageAttestation(
      msg: LineageAttestationMessage,
    ): Promise<`0x${string}`> {
      return account.signTypedData({
        domain: dataRegistryDomain(gatewayConfig),
        types: LINEAGE_ATTESTATION_TYPES,
        primaryType: "LineageAttestation",
        message: { ...msg, sources: [...msg.sources] },
      });
    },

    async signRecordDataAccess(
      msg: RecordDataAccessMessage,
    ): Promise<`0x${string}`> {
      return account.signTypedData({
        domain: dataRegistryDomain(gatewayConfig),
        types: RECORD_DATA_ACCESS_TYPES,
        primaryType: "RecordDataAccess",
        message: msg as unknown as Record<string, unknown>,
      });
    },
  };
}
