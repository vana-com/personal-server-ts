import { concat, hexToBytes, keccak256, toHex, type Hex } from "viem";
import type {
  ENCLAVE_IDENTITY_EVIDENCE_VERSION,
  EnclaveIdentityEvidence,
} from "@opendatalabs/vana-sdk/protocol/identity";
import type { FrontKeeper } from "../../contracts/index.js";
import type { IdentityRequestBody } from "../delivery/types.js";
import type { KeyDeriver } from "../key-deriver.js";
import { recoverAppRoot, recoverKmsRoot } from "./chain.js";
import { userPsId, WALLET_PURPOSE } from "./paths.js";
import { deriveEnclaveIdentity } from "./wallet.js";

const HEX_PREFIX = "0x";
const EVIDENCE_VERSION = 1 satisfies typeof ENCLAVE_IDENTITY_EVIDENCE_VERSION;

/** What the platform says about the running image. Hex, with or without 0x. */
export interface ImageAttestation {
  /** 20 bytes. Trust anchors list it. */
  appId: string;
  composeHash: string;
  osImageHash?: string;
  quote: Uint8Array;
  eventLog?: string;
}

/** `attest` for a front door: the keeper's document carries the report data. */
export function attestWithKeeper(
  keeper: Pick<FrontKeeper, "info">,
): (reportData: Uint8Array) => Promise<ImageAttestation> {
  return async (reportData) => {
    const { appId, composeHash, attestationDocument } =
      await keeper.info(reportData);
    return { appId, composeHash, quote: hexToBytes(attestationDocument) };
  };
}

/** `attest` gets keccak256(userPsId || wallet address), for a quote that can carry it. */
export async function buildIdentityEvidence(
  keys: KeyDeriver,
  attest: (reportData: Uint8Array) => Promise<ImageAttestation>,
  request: IdentityRequestBody,
): Promise<EnclaveIdentityEvidence> {
  const id = userPsId(request.chainId, request.ownerAddress);
  const identity = await deriveEnclaveIdentity(keys, id, request.epoch);
  const reportData = hexToBytes(keccak256(concat([id, identity.address])));
  const image = await attest(reportData);
  const signatureChain = identity.signatureChain.map((link) => toHex(link));
  const appRoot = await recoverAppRoot(
    WALLET_PURPOSE,
    identity.publicKey,
    signatureChain[0],
  );
  const kmsRoot = await recoverKmsRoot(image.appId, appRoot, signatureChain[1]);

  return {
    v: EVIDENCE_VERSION,
    userPsId: id,
    chainId: request.chainId,
    ownerAddress: request.ownerAddress,
    epoch: request.epoch,
    address: identity.address,
    publicKey: identity.publicKey,
    appId: normalizeHex(image.appId),
    composeHash: normalizeHex(image.composeHash),
    ...(image.osImageHash === undefined
      ? {}
      : { osImageHash: normalizeHex(image.osImageHash) }),
    purpose: WALLET_PURPOSE,
    signatureChain: [signatureChain[0], signatureChain[1]],
    quote: toHex(image.quote),
    ...(image.eventLog === undefined ? {} : { eventLog: image.eventLog }),
    // Fingerprint hashes the uncompressed KMS root; Gateway uses 0x04..., while SDK anchors accept either form.
    kmsRootFingerprint: keccak256(kmsRoot).toLowerCase() as Hex,
  };
}

function normalizeHex(value: string): Hex {
  const bare = value.startsWith(HEX_PREFIX)
    ? value.slice(HEX_PREFIX.length)
    : value;

  return `${HEX_PREFIX}${bare.toLowerCase()}`;
}
