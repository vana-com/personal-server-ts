/**
 * ServerAccount wraps a randomly generated private key for EIP-712 signing.
 * The key is persisted to disk so the same address survives restarts.
 */

import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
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
 * The stored keypair, or null when there is none. An empty file is none: older
 * servers wrote in place, so a full disk could leave one, and it holds no key
 * to protect. Any other unreadable file throws, since it may still hold one.
 */
function readKeyFile(keyPath: string): KeyFileData | null {
  let raw: string;
  try {
    raw = readFileSync(keyPath, "utf-8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  return raw === "" ? null : (JSON.parse(raw) as KeyFileData);
}

/** Puts the whole file in place or nothing, also when the disk is full. */
function writeKeyFile(keyPath: string, data: KeyFileData): void {
  mkdirSync(dirname(keyPath), { recursive: true });
  const temporary = `${keyPath}.${process.pid}.tmp`;
  try {
    const file = openSync(temporary, "w", 0o600);
    try {
      writeFileSync(file, JSON.stringify(data, null, 2));
      fsyncSync(file);
    } finally {
      closeSync(file);
    }
    renameSync(temporary, keyPath);
  } catch (error) {
    rmSync(temporary, { force: true });
    throw error;
  }
}

/**
 * Loads an existing server keypair from disk, or generates a new random one
 * and persists it. Returns a ServerAccount suitable for EIP-712 signing.
 */
export function loadOrCreateServerAccount(keyPath: string): ServerAccount {
  let privateKey: `0x${string}`;

  const stored = readKeyFile(keyPath);
  if (stored) {
    privateKey = stored.privateKey as `0x${string}`;
  } else {
    privateKey = generatePrivateKey();
    const { address, publicKey } = privateKeyToAccount(privateKey);
    writeKeyFile(keyPath, { address, publicKey, privateKey });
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
  const data = readKeyFile(keyPath);
  if (!data) {
    throw new WrapError("server key file is missing", "INVALID_INPUT");
  }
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
