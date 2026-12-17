/**
 * Key-agent path layout. Every per-user secret hangs off one userPsId:
 *
 *   userPsId = keccak256("vana.ps-enclave.v1" || chainId || ownerAddress)
 *
 *   users/{userPsId}/wallet/ethereum/secp256k1/v{epoch}   -> enclave wallet
 *   users/{userPsId}/secrets/master-signature/v{epoch}    -> sealing key (v1)
 *   users/{userPsId}/secrets/drk/v{epoch}                 -> sealing key (v2)
 *
 * dstack scopes derivation to the CVM app_id, then the path, so the same
 * app_id on any node recovers the same keys. Wallet and sealing paths differ,
 * so compromise of one derived key says nothing about the other. Epoch is the
 * identity generation after revoke + re-enable, so it rotates both keys.
 */

import { encodePacked, getAddress, keccak256 } from "viem";

export const USER_PS_ID_DOMAIN = "vana.ps-enclave.v1";
export const FIRST_EPOCH = 1;
/** The keeper derives no key for a later epoch. */
export const MAX_EPOCH = 999_999_999;

const USERS_PREFIX = "users";
const EPOCH_PREFIX = "v";
export const WALLET_PATH_PREFIX = "wallet/ethereum/secp256k1";
export const SEALING_PATH_PREFIX = "secrets/master-signature";
export const DRK_SEALING_PATH_PREFIX = "secrets/drk";

/**
 * Which owner secret a sealed envelope holds: 1 = the master signature
 * (MasterSignatureDelivery), 2 = the DRK secret (DrkDelivery). It is the
 * gateway's `envelopeVersion`, not the envelope's own `v`, which stays 1.
 */
export type SealedSecretVersion = 1 | 2;
export const MASTER_SIGNATURE_SECRET_VERSION = 1;
export const DRK_SECRET_VERSION = 2;

// `purpose` labels the key in dstack's signature chain; distinct per use.
export const WALLET_PURPOSE = "vana.ps-enclave.wallet.v1";
export const SEALING_PURPOSE = "vana.ps-enclave.sealing.v1";

/** 0x-prefixed keccak256 digest, 32 bytes. */
export type UserPsId = `0x${string}`;

/**
 * Bytes hashed: utf8(domain) || uint256BE(chainId) || address(20 bytes),
 * i.e. Solidity `abi.encodePacked(string, uint256, address)`.
 */
export function userPsId(
  chainId: number,
  ownerAddress: `0x${string}`,
): UserPsId {
  const packed = encodePacked(
    ["string", "uint256", "address"],
    [USER_PS_ID_DOMAIN, BigInt(chainId), getAddress(ownerAddress)],
  );

  return keccak256(packed);
}

export function walletPath(
  id: UserPsId,
  epoch: number,
  maxEpoch = MAX_EPOCH,
): string {
  return `${USERS_PREFIX}/${id}/${WALLET_PATH_PREFIX}/${epochSegment(epoch, maxEpoch)}`;
}

export function sealingPath(
  id: UserPsId,
  epoch: number,
  version: SealedSecretVersion = MASTER_SIGNATURE_SECRET_VERSION,
  maxEpoch = MAX_EPOCH,
): string {
  const prefix =
    version === DRK_SECRET_VERSION
      ? DRK_SEALING_PATH_PREFIX
      : SEALING_PATH_PREFIX;

  return `${USERS_PREFIX}/${id}/${prefix}/${epochSegment(epoch, maxEpoch)}`;
}

function epochSegment(epoch: number, maxEpoch: number): string {
  if (!Number.isInteger(epoch) || epoch < FIRST_EPOCH) {
    throw new Error(`epoch must be an integer >= ${FIRST_EPOCH}`);
  }
  if (epoch > maxEpoch) throw new Error(`epoch must be at most ${maxEpoch}`);

  return `${EPOCH_PREFIX}${epoch}`;
}
