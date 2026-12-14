import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";

export function sha256Hex(value: string | Uint8Array): string {
  return bytesToHex(sha256(value));
}

export function randomHex(length: number): string {
  return bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(length)));
}
