import { secp256k1 } from "@noble/curves/secp256k1";
import {
  MASTER_KEY_MESSAGE,
  NodeECIESProvider,
} from "@opendatalabs/vana-sdk/node";
import {
  buildMasterSignatureDelivery,
  encryptMasterSignatureDelivery,
  verifyEnclaveIdentityEvidence,
  type EnclaveIdentityEvidence,
  type EnclaveTrustAnchors,
} from "@opendatalabs/vana-sdk/protocol/identity";
import { concat, hexToBytes, keccak256, toBytes, toHex, type Hex } from "viem";
import { privateKeyToAccount, publicKeyToAddress } from "viem/accounts";
import { expect, it } from "vitest";
import {
  createFakeHost,
  createFakeFrontKeeper,
  createFakeKeyDeriver,
} from "../../testing/index.js";
import { sealDelivery } from "../delivery/seal.js";
import { unsealOwnerSecret } from "../sealing/owner-secret.js";
import { buildIdentityEvidence } from "./evidence.js";
import { userPsId } from "./paths.js";

const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const request = { ownerAddress: owner.address, chainId: 14800, epoch: 1 };
const keys = createFakeKeyDeriver();
const keeper = createFakeFrontKeeper({ host: createFakeHost(), keys });

function evidence(): Promise<EnclaveIdentityEvidence> {
  return buildIdentityEvidence(
    keeper,
    async () => {
      const { attestationDocument, ...image } = await keeper.info();
      return { ...image, quote: hexToBytes(attestationDocument) };
    },
    request,
  );
}

/**
 * The Gateway's check, reproduced: its code is not published, so it cannot be
 * imported here. Beyond the SDK's check it wants exact field sizes.
 */
function gatewayAccepts(
  e: EnclaveIdentityEvidence,
  anchors: EnclaveTrustAnchors,
): boolean {
  const sized = (value: Hex, size: number) =>
    new RegExp(`^0x[0-9a-fA-F]{${size * 2}}$`).test(value);
  const compress = (key: Hex) =>
    secp256k1.ProjectivePoint.fromHex(key.slice(2)).toRawBytes(true);
  const recover = (message: Uint8Array, link: Hex) => {
    const bytes = hexToBytes(link);
    return secp256k1.Signature.fromCompact(bytes.subarray(0, 64))
      .addRecoveryBit(bytes[64]!)
      .recoverPublicKey(keccak256(message, "bytes"));
  };
  if (
    ![e.userPsId, e.composeHash, e.kmsRootFingerprint].every((v) =>
      sized(v, 32),
    ) ||
    ![e.ownerAddress, e.address, e.appId].every((v) => sized(v, 20)) ||
    ![e.publicKey, ...e.signatureChain].every((v) => sized(v, 65)) ||
    e.signatureChain.length !== 2 ||
    !e.publicKey.startsWith("0x04") ||
    !/^0x(?:[0-9a-fA-F]{2})*$/.test(e.quote)
  )
    return false;
  const appRoot = recover(
    toBytes(`${e.purpose}:${toHex(compress(e.publicKey)).slice(2)}`),
    e.signatureChain[0],
  );
  const kmsRoot = recover(
    concat([
      toBytes("dstack-kms-issued:"),
      hexToBytes(e.appId),
      appRoot.toRawBytes(true),
    ]),
    e.signatureChain[1],
  );
  return (
    e.v === 1 &&
    e.epoch >= 1 &&
    e.purpose === "vana.ps-enclave.wallet.v1" &&
    e.userPsId === userPsId(e.chainId, e.ownerAddress) &&
    publicKeyToAddress(e.publicKey) === e.address &&
    toHex(kmsRoot.toRawBytes(true)) ===
      toHex(compress(anchors.kmsRootPubkey)) &&
    keccak256(kmsRoot.toRawBytes(false)) === e.kmsRootFingerprint &&
    anchors.appIds.includes(e.appId)
  );
}

it("makes evidence that the SDK's and the Gateway's checks accept", async () => {
  const made = await evidence();
  await expect(
    verifyEnclaveIdentityEvidence(made, keys.anchors, request),
  ).resolves.toBeUndefined();
  expect(gatewayAccepts(made, keys.anchors)).toBe(true);
});

it("is refused under another seed's or another app's anchors", async () => {
  const made = await evidence();
  const otherSeed = createFakeKeyDeriver({ seed: new Uint8Array(32).fill(7) });
  const otherApp = { ...keys.anchors, appIds: [`0x${"ee".repeat(20)}` as Hex] };
  for (const anchors of [otherSeed.anchors, otherApp]) {
    await expect(
      verifyEnclaveIdentityEvidence(made, anchors, request),
    ).rejects.toThrow();
    expect(gatewayAccepts(made, anchors)).toBe(false);
  }
});

it("seals a delivery the SDK made for this evidence, and opens it again", async () => {
  const made = await evidence();
  const signature = await owner.signMessage({ message: MASTER_KEY_MESSAGE });
  const ciphertext = await encryptMasterSignatureDelivery(
    await buildMasterSignatureDelivery(made, signature),
    made.publicKey,
    new NodeECIESProvider(),
  );
  const { envelope } = await sealDelivery(keeper, {
    ...request,
    enclaveAddress: made.address,
    ciphertext,
  });
  const opened = await unsealOwnerSecret(keeper, {
    userPsId: made.userPsId,
    epoch: request.epoch,
    sealedEnvelope: envelope,
  });
  expect(toHex(opened)).toBe(signature);
});
