import { readFileSync } from "node:fs";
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
  encodeParts,
} from "../../testing/index.js";
import { sealDelivery } from "../delivery/seal.js";
import { unsealOwnerSecret } from "../sealing/owner-secret.js";
import { attestWithKeeper, buildIdentityEvidence } from "./evidence.js";
import { userPsId } from "./paths.js";

const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const request = { ownerAddress: owner.address, chainId: 14800, epoch: 1 };
const keys = createFakeKeyDeriver();
const keeper = createFakeFrontKeeper({ host: createFakeHost(), keys });

const evidence = () =>
  buildIdentityEvidence(keeper, attestWithKeeper(keeper), request);

/** Made from the fake seed on Moksha. The Gateway's tests can read it too. */
const fixture = JSON.parse(
  readFileSync(
    new URL("../../../vectors/evidence.json", import.meta.url),
    "utf8",
  ),
) as {
  evidence: EnclaveIdentityEvidence;
  anchors: EnclaveTrustAnchors;
  expected: typeof request;
};

/**
 * The Gateway's check, reproduced: its code is not published, so it cannot be
 * imported here. Beyond the SDK's check it wants exact field sizes. Hex fields
 * compare without regard to case; the purpose compares exactly.
 */
function gatewayAccepts(
  e: EnclaveIdentityEvidence,
  anchors: EnclaveTrustAnchors,
): boolean {
  const sized = (value: Hex, size: number) =>
    new RegExp(`^0x[0-9a-fA-F]{${size * 2}}$`).test(value);
  const compress = (key: Hex) =>
    secp256k1.ProjectivePoint.fromHex(key.slice(2)).toRawBytes(true);
  const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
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
    Number.isInteger(e.chainId) &&
    e.chainId > 0 &&
    Number.isInteger(e.epoch) &&
    e.epoch >= 1 &&
    e.purpose === "vana.ps-enclave.wallet.v1" &&
    same(e.userPsId, userPsId(e.chainId, e.ownerAddress)) &&
    same(publicKeyToAddress(e.publicKey), e.address) &&
    toHex(kmsRoot.toRawBytes(true)) ===
      toHex(compress(anchors.kmsRootPubkey)) &&
    same(keccak256(kmsRoot.toRawBytes(false)), e.kmsRootFingerprint) &&
    anchors.appIds.some((appId) => same(appId, e.appId))
  );
}

it("still makes the fixed evidence, which both checks accept", async () => {
  expect(await evidence()).toEqual(fixture.evidence);
  expect(keys.anchors).toEqual(fixture.anchors);
  expect(request).toEqual(fixture.expected);
  await expect(
    verifyEnclaveIdentityEvidence(
      fixture.evidence,
      fixture.anchors,
      fixture.expected,
    ),
  ).resolves.toBeUndefined();
  expect(gatewayAccepts(fixture.evidence, fixture.anchors)).toBe(true);
});

it("binds the attestation to this wallet, under the identity purpose", async () => {
  const made = await evidence();
  const digest = hexToBytes(keccak256(concat([made.userPsId, made.address])));
  expect(made.quote).toBe(toHex(encodeParts("vana-fd/identity/v1", digest)));
});

it.each([0, 31, 33, 64])("refuses report data of %i bytes", async (length) => {
  await expect(keeper.info(new Uint8Array(length))).rejects.toMatchObject({
    reason: "not-allowed",
  });
});

it.each([
  ["a chain ID of zero", { chainId: 0 }],
  ["a negative chain ID", { chainId: -1 }],
  ["a fractional chain ID", { chainId: 1.5 }],
  ["an epoch of zero", { epoch: 0 }],
  ["a fractional epoch", { epoch: 1.5 }],
  ["a purpose in another case", { purpose: "VANA.ps-enclave.wallet.v1" }],
])("the Gateway refuses %s", (_name, change) => {
  const changed = { ...fixture.evidence, ...change };
  // The ID follows the chain where it can, so only the changed field is wrong.
  if (Number.isInteger(changed.chainId) && changed.chainId >= 0)
    changed.userPsId = userPsId(changed.chainId, changed.ownerAddress);
  expect(
    gatewayAccepts(changed as EnclaveIdentityEvidence, fixture.anchors),
  ).toBe(false);
});

it("the Gateway compares hex without regard to case", () => {
  const upper = (hex: Hex): Hex => `0x${hex.slice(2).toUpperCase()}`;
  const { evidence } = fixture;
  const shouted = {
    ...evidence,
    userPsId: upper(evidence.userPsId),
    address: upper(evidence.address),
    appId: upper(evidence.appId),
    kmsRootFingerprint: upper(evidence.kmsRootFingerprint),
  };
  expect(gatewayAccepts(shouted, fixture.anchors)).toBe(true);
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
