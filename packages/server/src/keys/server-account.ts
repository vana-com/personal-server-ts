/**
 * ServerAccount wraps a randomly generated private key for EIP-712 signing.
 * The key is persisted to disk so the same address survives restarts.
 */

import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname } from "node:path";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { hexToBytes, type TypedDataDomain } from "viem";
import {
  NodeECIESProvider,
  WrapError,
  unwrapDelegate,
  type DelegateWrap,
} from "@opendatalabs/vana-sdk/node";

export interface SignTypedDataParams {
  domain: TypedDataDomain;
  types: Record<string, Array<{ name: string; type: string }>>;
  primaryType: string;
  message: Record<string, unknown>;
}

export interface ServerAccount {
  address: `0x${string}`;
  /** Uncompressed public key (65 bytes, 0x04 prefix). */
  publicKey: `0x${string}`;
  signTypedData(params: SignTypedDataParams): Promise<`0x${string}`>;
  /** Sign a personal message (EIP-191). */
  signMessage(message: string): Promise<`0x${string}`>;
}

interface KeyFileData {
  address: string;
  publicKey: string;
  privateKey: string;
}

/**
 * Loads an existing server keypair from disk, or generates a new random one
 * and persists it. Returns a ServerAccount suitable for EIP-712 signing.
 */
export function loadOrCreateServerAccount(keyPath: string): ServerAccount {
  let privateKey: `0x${string}`;

  if (existsSync(keyPath)) {
    const raw = readFileSync(keyPath, "utf-8");
    const data: KeyFileData = JSON.parse(raw);
    privateKey = data.privateKey as `0x${string}`;
  } else {
    privateKey = generatePrivateKey();
    const account = privateKeyToAccount(privateKey);

    // Ensure parent directories exist
    mkdirSync(dirname(keyPath), { recursive: true });

    const data: KeyFileData = {
      address: account.address,
      publicKey: account.publicKey,
      privateKey,
    };
    writeFileSync(keyPath, JSON.stringify(data, null, 2), { mode: 0o600 });
  }

  const account = privateKeyToAccount(privateKey);

  return {
    address: account.address,
    publicKey: account.publicKey,
    async signTypedData(params: SignTypedDataParams): Promise<`0x${string}`> {
      return account.signTypedData({
        domain: params.domain as Parameters<
          typeof account.signTypedData
        >[0]["domain"],
        types: params.types as Parameters<
          typeof account.signTypedData
        >[0]["types"],
        primaryType: params.primaryType,
        message: params.message,
      });
    },
    async signMessage(message: string): Promise<`0x${string}`> {
      return account.signMessage({ message });
    },
  };
}

/**
 * Opens a DRK delegate wrap addressed to this server's key.json key (spec
 * 4.4, 4.9). The private key is read from the file for this call only and is
 * never put on a {@link ServerAccount}. A wrap addressed to another public key
 * fails with `WrapError` `INVALID_INPUT` before any decryption.
 *
 * @returns The 32-byte DRK, after the SDK checked the embedded owner and drkId
 * and that the DRK hashes to that drkId (`BINDING_MISMATCH` otherwise).
 */
export async function openDelegateWrapWithKeyFile(
  keyPath: string,
  wrap: DelegateWrap,
  ct: string,
  expected: { owner: string; drkId: string },
): Promise<Uint8Array> {
  if (!existsSync(keyPath)) {
    throw new WrapError("server key file is missing", "INVALID_INPUT");
  }
  const data: KeyFileData = JSON.parse(readFileSync(keyPath, "utf-8"));
  const privateKey = data.privateKey as `0x${string}`;
  const publicKey = privateKeyToAccount(privateKey).publicKey;
  if (publicKey.slice(2).toLowerCase() !== wrap.pub.toLowerCase()) {
    throw new WrapError(
      "delegate wrap is addressed to another key",
      "INVALID_INPUT",
    );
  }
  return unwrapDelegate(
    new NodeECIESProvider(),
    hexToBytes(privateKey),
    wrap,
    ct,
    expected,
  );
}
