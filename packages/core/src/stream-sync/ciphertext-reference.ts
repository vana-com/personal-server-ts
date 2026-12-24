// Names an immutable ciphertext and checks bytes against that name. Readers and
// writers share it, so it holds no storage client.
import type { CiphertextReference } from "@opendatalabs/personal-server-ts-stream-sync";
import { ciphertextSha256 } from "./log-metadata.js";

export function ciphertextReference(
  ciphertext: Uint8Array,
): CiphertextReference {
  return {
    cipherSha256: ciphertextSha256(ciphertext),
    sizeBytes: ciphertext.byteLength,
  };
}

export function assertCustodyCiphertext(
  reference: CiphertextReference,
  ciphertext: Uint8Array,
) {
  if (
    reference.sizeBytes < 1 ||
    ciphertext.byteLength !== reference.sizeBytes ||
    ciphertextSha256(ciphertext) !== reference.cipherSha256
  )
    throw new Error("Replication ciphertext differs from its length or digest");
}
