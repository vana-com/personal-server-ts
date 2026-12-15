import { createHash } from "node:crypto";
import {
  MASTER_SIGNATURE_DELIVERY_MAX_AGE_SECONDS,
  type MASTER_SIGNATURE_DELIVERY_VERSION,
  type MasterSignatureDelivery,
} from "@opendatalabs/vana-sdk/protocol/identity";
import {
  DRK_DELIVERY_MAX_AGE_SECONDS,
  DRK_DELIVERY_VERSION,
  parseDrkDelivery,
  unwrapCapsule,
  type DrkDelivery,
} from "@opendatalabs/vana-sdk/node";
import { getAddress, hexToBytes, toHex, type Hex } from "viem";
import {
  isOwnerMasterKeySignature,
  recoverOwnerAddress,
} from "@opendatalabs/personal-server-ts-core/keys";
import type { DstackClient } from "../dstack/client.js";
import {
  DRK_SECRET_VERSION,
  FIRST_EPOCH,
  MASTER_SIGNATURE_SECRET_VERSION,
  userPsId,
} from "../identity/paths.js";
import { deriveEnclaveKey } from "../identity/wallet.js";
import { seal } from "../sealing/envelope.js";
import { encodeDrkSecret } from "../sealing/owner-secret.js";
import { decryptEcies } from "./ecies.js";
import {
  CapsuleInvalid,
  DeliveryInvalid,
  EnclaveAddressMismatch,
  EnvelopeVersionMismatch,
  EpochRetired,
  OwnerMismatch,
  StaleDelivery,
} from "./errors.js";
import type { SealRequestBody, SealResult } from "./types.js";

/** The owner master-key message, owned by personal-server-ts-core. */
export { OWNER_MASTER_KEY_MESSAGE as MASTER_KEY_MESSAGE } from "@opendatalabs/personal-server-ts-core/keys";

const SIGNATURE_BYTES = 65;
const HASH_ALGORITHM = "sha256";
const DELIVERY_VERSION =
  "vana.ps-enclave.delivery.v1" satisfies typeof MASTER_SIGNATURE_DELIVERY_VERSION;

export async function sealDelivery(
  client: DstackClient,
  request: SealRequestBody,
): Promise<SealResult> {
  const minEpoch = request.minEpoch ?? FIRST_EPOCH;
  // V1 has no store: retired means below the minimum epoch supplied by Gateway.
  if (request.epoch < minEpoch) {
    throw new EpochRetired();
  }

  const id = userPsId(request.chainId, request.ownerAddress);
  const derived = await deriveEnclaveKey(client, id, request.epoch);
  if (getAddress(derived.address) !== getAddress(request.enclaveAddress)) {
    derived.key.fill(0);
    throw new EnclaveAddressMismatch();
  }

  let plaintext: Uint8Array;
  try {
    plaintext = decryptEcies(derived.key, hexToBytes(request.ciphertext));
  } catch {
    throw new DeliveryInvalid();
  } finally {
    derived.key.fill(0);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plaintext)) as unknown;
  } catch {
    plaintext.fill(0);
    throw new DeliveryInvalid();
  }
  plaintext.fill(0);

  // The gateway cannot read the version from the ciphertext, so the declared
  // envelopeVersion must match the decrypted `v` (spec 4.9).
  const declared = request.envelopeVersion ?? MASTER_SIGNATURE_SECRET_VERSION;
  const version = deliveryVersion(parsed);
  if (version === DRK_DELIVERY_VERSION) {
    if (declared !== DRK_SECRET_VERSION) throw new EnvelopeVersionMismatch();
    return sealDrkDelivery(client, request, id, derived.address, parsed);
  }
  if (
    version === DELIVERY_VERSION &&
    declared !== MASTER_SIGNATURE_SECRET_VERSION
  ) {
    throw new EnvelopeVersionMismatch();
  }
  if (declared !== MASTER_SIGNATURE_SECRET_VERSION) {
    throw new DeliveryInvalid();
  }
  const delivery = parsed as MasterSignatureDelivery;

  validateDelivery(delivery, request, id, derived.address);
  if (getAddress(delivery.ownerAddress) !== getAddress(request.ownerAddress)) {
    throw new OwnerMismatch();
  }

  let recoveredOwner: `0x${string}`;
  try {
    recoveredOwner = await recoverOwnerAddress(delivery.masterSignature);
  } catch {
    throw new DeliveryInvalid();
  }

  if (getAddress(recoveredOwner) !== getAddress(request.ownerAddress)) {
    throw new OwnerMismatch();
  }
  if (
    request.boundSigner !== undefined &&
    getAddress(recoveredOwner) !== getAddress(request.boundSigner)
  ) {
    throw new OwnerMismatch();
  }

  let signatureBytes: Uint8Array;
  try {
    signatureBytes = hexToBytes(delivery.masterSignature);
  } catch {
    throw new DeliveryInvalid();
  }
  if (signatureBytes.length !== SIGNATURE_BYTES) {
    signatureBytes.fill(0);
    throw new DeliveryInvalid();
  }

  try {
    const envelope = await seal(client, id, request.epoch, signatureBytes);

    return { envelope, secretHash: secretHash(request.ciphertext) };
  } finally {
    signatureBytes.fill(0);
  }
}

/**
 * Version 2: verify the DrkDelivery against the request, the bound signer
 * (required), its own drkId (checked by `parseDrkDelivery`), the gateway's
 * forwarded drkId when present, and its capsule
 * (the owner's master-key signature), then seal the DRK secret (DRK, drkId,
 * owner, streamRoot and capsule) under users/{userPsId}/secrets/drk/v{epoch}.
 */
async function sealDrkDelivery(
  client: DstackClient,
  request: SealRequestBody,
  id: `0x${string}`,
  accountAddress: `0x${string}`,
  parsed: unknown,
): Promise<SealResult> {
  let delivery: DrkDelivery;
  try {
    // Strict shape, and drkId(drk) must equal drkId (WrapError
    // BINDING_MISMATCH otherwise).
    delivery = parseDrkDelivery(parsed);
  } catch {
    throw new DeliveryInvalid();
  }
  if (
    delivery.userPsId !== id ||
    delivery.epoch !== request.epoch ||
    getAddress(delivery.enclaveAddress) !== getAddress(accountAddress) ||
    // A legacy-v1 stream root is read through the capsule; without one the
    // sandbox server refuses to boot, so sealing it would crash-loop it.
    (delivery.streamRoot === "legacy-v1" && delivery.capsule === undefined)
  ) {
    throw new DeliveryInvalid();
  }
  const drk = hexToBytes(delivery.drk);
  try {
    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - delivery.issuedAt) > DRK_DELIVERY_MAX_AGE_SECONDS) {
      throw new StaleDelivery();
    }

    const owner = getAddress(delivery.ownerAddress);
    if (owner !== getAddress(request.ownerAddress)) {
      throw new OwnerMismatch();
    }
    // Unlike v1, a v2 delivery proves no owner in-band: the gateway's bound
    // signer is the only owner check, so it is required.
    if (
      request.boundSigner === undefined ||
      owner !== getAddress(request.boundSigner)
    ) {
      throw new OwnerMismatch();
    }
    // The gateway checked its forwarded drkId against the owner's signed
    // key_state record; only here can it be compared with the DRK actually
    // delivered. Absent (older gateways) skips the check.
    if (request.drkId !== undefined && request.drkId !== delivery.drkId) {
      throw new DeliveryInvalid();
    }

    if (delivery.capsule !== undefined) {
      await assertOwnerCapsule(delivery.capsule, drk, owner, delivery.drkId);
    }
  } finally {
    drk.fill(0);
  }

  const secret = encodeDrkSecret(delivery);
  try {
    const envelope = await seal(
      client,
      id,
      request.epoch,
      secret,
      DRK_SECRET_VERSION,
    );

    return { envelope, secretHash: secretHash(request.ciphertext) };
  } finally {
    secret.fill(0);
  }
}

/**
 * The capsule must open under the delivered DRK and hold the owner's own
 * master-key signature; otherwise the sandbox would read and write legacy data
 * under a key no other holder has.
 */
async function assertOwnerCapsule(
  capsule: { nonce: string; ct: string },
  drk: Uint8Array,
  owner: `0x${string}`,
  id: string,
): Promise<void> {
  let signature: Uint8Array;
  try {
    signature = await unwrapCapsule(
      { kind: "legacy-v1", id: "legacy-v1", ...capsule },
      drk,
      { owner, drkId: id },
    );
  } catch {
    throw new CapsuleInvalid();
  }
  try {
    if (!(await isOwnerMasterKeySignature(signature, owner))) {
      throw new CapsuleInvalid();
    }
  } finally {
    signature.fill(0);
  }
}

function deliveryVersion(parsed: unknown): unknown {
  return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
    ? (parsed as { v?: unknown }).v
    : undefined;
}

function secretHash(ciphertext: Hex): Hex {
  return toHex(
    createHash(HASH_ALGORITHM).update(hexToBytes(ciphertext)).digest(),
  );
}

function validateDelivery(
  delivery: MasterSignatureDelivery,
  request: SealRequestBody,
  id: `0x${string}`,
  accountAddress: `0x${string}`,
): void {
  try {
    getAddress(delivery.ownerAddress);
    if (
      delivery.v !== DELIVERY_VERSION ||
      delivery.userPsId !== id ||
      delivery.epoch !== request.epoch ||
      getAddress(delivery.enclaveAddress) !== getAddress(accountAddress) ||
      !Number.isInteger(delivery.issuedAt) ||
      typeof delivery.masterSignature !== "string"
    ) {
      throw new DeliveryInvalid();
    }
  } catch (error) {
    if (error instanceof DeliveryInvalid) {
      throw error;
    }
    throw new DeliveryInvalid();
  }

  const now = Math.floor(Date.now() / 1000);
  if (
    Math.abs(now - delivery.issuedAt) >
    MASTER_SIGNATURE_DELIVERY_MAX_AGE_SECONDS
  ) {
    throw new StaleDelivery();
  }
}
