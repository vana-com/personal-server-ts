/** Bodies of the Gateway's identity and seal calls. */

import type { Address, Hex } from "viem";
import type { SealedSecretVersion } from "../identity/paths.js";
import type { SealedEnvelope } from "../sealing/envelope.js";

export interface IdentityRequestBody {
  ownerAddress: Address;
  chainId: number;
  epoch: number;
}

export interface SealRequestBody {
  ownerAddress: Address;
  chainId: number;
  epoch: number;
  enclaveAddress: Address;
  ciphertext: Hex;
  minEpoch?: number;
  /** Gateway-declared delivery version: 1 = MasterSignatureDelivery (default), 2 = DrkDelivery. */
  envelopeVersion?: SealedSecretVersion;
  /** Lowercase Web3Signed signer, present only when the gateway requires owner binding. */
  boundSigner?: Address;
  /**
   * 32 lowercase hex characters: the drkId of the owner's signed key_state
   * record, forwarded by the gateway with a v2 seal. When present it must equal
   * the decrypted DrkDelivery's drkId; v1 seals ignore it.
   */
  drkId?: string;
}

export interface SealResult {
  envelope: SealedEnvelope;
  secretHash: Hex;
}
