/**
 * The owner secret a sealed envelope holds, by secret version:
 *
 *   1  MasterSignatureDelivery -> the raw 65-byte master signature
 *      sealed at users/{userPsId}/secrets/master-signature/v{epoch}
 *   2  DrkDelivery             -> utf8(JSON.stringify(DrkSecret))
 *      sealed at users/{userPsId}/secrets/drk/v{epoch}
 *
 * The gateway stores the envelope opaquely and says which version it handed
 * over in `sealedEnvelopeVersion` beside `sealedEnvelope` (absent = 1).
 */

import {
  DrkDeliverySchema,
  drkId,
  type DrkCapsule,
  type DrkDelivery,
  type StreamRoot,
} from "@opendatalabs/vana-sdk/node";
import { getAddress, hexToBytes, type Address, type Hex } from "viem";
import type { DstackClient } from "../dstack/client.js";
import {
  DRK_SECRET_VERSION,
  MASTER_SIGNATURE_SECRET_VERSION,
  type SealedSecretVersion,
  type UserPsId,
} from "../identity/paths.js";
import { unseal, UnsealError, type SealedEnvelope } from "./envelope.js";

/** Sealed plaintext of secret version 2, serialized in this field order. */
export interface DrkSecret {
  drk: Hex;
  drkId: string;
  ownerAddress: Address;
  streamRoot: StreamRoot;
  capsule?: DrkCapsule;
}

/** The identity fields every unseal site holds. */
export interface SealedOwnerIdentity {
  userPsId: UserPsId;
  epoch: number;
  sealedEnvelope: SealedEnvelope;
  sealedEnvelopeVersion?: unknown;
}

const DrkSecretSchema = DrkDeliverySchema.pick({
  drk: true,
  drkId: true,
  ownerAddress: true,
  streamRoot: true,
  capsule: true,
}).strict();

/** Reads the gateway's `sealedEnvelopeVersion`; absent means 1. */
export function sealedSecretVersion(
  identity: Pick<SealedOwnerIdentity, "sealedEnvelope"> & {
    sealedEnvelopeVersion?: unknown;
  },
): SealedSecretVersion {
  const version = identity.sealedEnvelopeVersion;
  if (version === undefined) return MASTER_SIGNATURE_SECRET_VERSION;
  if (
    version === MASTER_SIGNATURE_SECRET_VERSION ||
    version === DRK_SECRET_VERSION
  )
    return version;
  throw new UnsealError(`unsupported sealed secret version ${String(version)}`);
}

/** Unseals the identity's owner secret from the path of its version. */
export function unsealOwnerSecret(
  client: DstackClient,
  identity: SealedOwnerIdentity,
): Promise<Uint8Array> {
  return unseal(
    client,
    identity.userPsId,
    identity.epoch,
    identity.sealedEnvelope,
    sealedSecretVersion(identity),
  );
}

/** The bytes sealed for a verified DrkDelivery. */
export function encodeDrkSecret(delivery: DrkDelivery): Uint8Array {
  const secret: DrkSecret = {
    drk: delivery.drk,
    drkId: delivery.drkId,
    ownerAddress: getAddress(delivery.ownerAddress),
    streamRoot: delivery.streamRoot,
    ...(delivery.capsule === undefined
      ? {}
      : {
          capsule: { nonce: delivery.capsule.nonce, ct: delivery.capsule.ct },
        }),
  };

  return new TextEncoder().encode(JSON.stringify(secret));
}

/** Parses unsealed version 2 bytes and checks the drkId names the DRK. */
export function decodeDrkSecret(bytes: Uint8Array): DrkSecret {
  let secret: DrkSecret;
  try {
    secret = DrkSecretSchema.parse(
      JSON.parse(new TextDecoder().decode(bytes)),
    ) as DrkSecret;
  } catch {
    throw new UnsealError("sealed DRK secret is malformed");
  }
  const drk = hexToBytes(secret.drk);
  try {
    if (drkId(drk) !== secret.drkId)
      throw new UnsealError("sealed DRK secret drkId mismatch");
  } finally {
    drk.fill(0);
  }

  return { ...secret, ownerAddress: getAddress(secret.ownerAddress) };
}
