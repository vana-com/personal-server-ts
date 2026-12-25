/**
 * The keeper's key derivation on a seed the caller holds, so nothing here is
 * secret or attested. Same strings, keys and signature chain as the keeper:
 * vectors/derivation.json binds both. See vectors/README.md.
 */

import { secp256k1 } from "@noble/curves/secp256k1";
import type { EnclaveTrustAnchors } from "@opendatalabs/vana-sdk/protocol/identity";
import { concat, keccak256, toBytes, toHex, type Hex } from "viem";
import { KeeperRefused, type DerivedKey } from "../contracts/index.js";
import { SEALING_PURPOSE, WALLET_PURPOSE } from "../keys/identity/paths.js";
import type { KeyDeriver } from "../keys/key-deriver.js";
import { hkdf32 } from "./encoding.js";

const DERIVATION = "vana-fd/v1";
const SEED_BYTES = 32;

export const FAKE_SEED = new Uint8Array(SEED_BYTES).fill(0x42);
/** Moksha. */
export const FAKE_CHAIN_ID = 14800;
export const FAKE_APP_ID: Hex = "0xfd00000000000000000000000000000000000001";

/** Every path a keeper derives a key for, and the purpose it signs for it. */
const PURPOSES: [path: RegExp, purpose: string][] = [
  [userPath("wallet/ethereum/secp256k1"), WALLET_PURPOSE],
  [userPath("secrets/master-signature"), SEALING_PURPOSE],
  [userPath("secrets/drk"), SEALING_PURPOSE],
  [/^mcp\/ingress\/state\/v1$/, "vana.mcp.ingress.state.v1"],
  [/^front\/state-lookup\/v1$/, "vana.front-door.state-lookup.v1"],
  [/^front\/tokens\/v1$/, "vana.front-door.tokens.v1"],
  [
    /^front\/tls\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\/v1$/,
    "vana.front-door.tls.v1",
  ],
];

function userPath(kind: string): RegExp {
  return new RegExp(`^users/0x[0-9a-f]{64}/${kind}/v[1-9][0-9]{0,8}$`);
}

export interface FakeKeyDeriver extends KeyDeriver {
  /** Refuses a `purpose` other than the keeper's own for the path. */
  deriveKey(path: string, purpose?: string): Promise<DerivedKey>;
  readonly appId: Hex;
  readonly chainId: number;
  /** Makes the SDK's and the Gateway's verifiers accept this seed's evidence. */
  readonly anchors: EnclaveTrustAnchors;
  /** What an image built for this seed would carry. */
  readonly seedCommitment: Hex;
}

export function createFakeKeyDeriver(
  options: { seed?: Uint8Array; chainId?: number; appId?: Hex } = {},
): FakeKeyDeriver {
  const seed = options.seed ?? FAKE_SEED;
  const chainId = options.chainId ?? FAKE_CHAIN_ID;
  const appId = options.appId ?? FAKE_APP_ID;
  if (seed.length !== SEED_BYTES) throw new Error("seed must be 32 bytes");
  if (!/^0x[0-9a-f]{40}$/.test(appId))
    throw new Error("appId must be 20 bytes of lowercase hex");
  if (!Number.isSafeInteger(chainId) || chainId < 1)
    throw new Error("chainId must be a positive integer");
  const derive = (...parts: string[]) =>
    hkdf32(seed, DERIVATION, String(chainId), ...parts);
  const appRoot = derive("app-root");
  const kmsRoot = derive("kms-root");
  const kmsLink = signLink(
    kmsRoot,
    concat([
      toBytes("dstack-kms-issued:"),
      toBytes(appId),
      secp256k1.getPublicKey(appRoot, true),
    ]),
  );

  return {
    appId,
    chainId,
    anchors: {
      kmsRootPubkey: toHex(secp256k1.getPublicKey(kmsRoot, false)),
      appIds: [appId],
    },
    seedCommitment: toHex(derive("commit")),
    deriveKey: async (path, asked) => {
      const purpose = PURPOSES.find(([shape]) => shape.test(path))?.[1];
      if (purpose === undefined || (asked ?? purpose) !== purpose)
        throw new KeeperRefused("not-allowed");
      const key = derive("key", path);
      const publicKey = toHex(secp256k1.getPublicKey(key, true)).slice(2);
      return {
        key,
        signatureChain: [
          signLink(appRoot, toBytes(`${purpose}:${publicKey}`)),
          kmsLink.slice(),
        ],
      };
    },
  };
}

/** r || s || recid over keccak256: RFC 6979 nonce, low s, recid 0 or 1. */
function signLink(privateKey: Uint8Array, message: Uint8Array): Uint8Array {
  const signature = secp256k1.sign(keccak256(message, "bytes"), privateKey, {
    lowS: true,
  });
  return concat([
    signature.toCompactRawBytes(),
    new Uint8Array([signature.recovery]),
  ]);
}
