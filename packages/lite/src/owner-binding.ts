import type { Keyring } from "@opendatalabs/vana-sdk/browser";
import { recoverOwnerAddress } from "@opendatalabs/personal-server-ts-core/keys";
import { bytesToHex, getAddress, type Address } from "viem";

export interface PsLiteOwnerBindingInput {
  ownerAddress?: Address;
  /**
   * The owner's master-key signature (personal_sign of the owner master-key
   * message). The same signature seeds the legacy and stream keys, so an
   * ownerAddress check must verify this signature, not a different message.
   * Legacy boot input; `keyring` is the DRK boot input.
   */
  ownerSignature?: `0x${string}`;
  /**
   * The owner's keyring (DRK spec 4.9, 7). With a legacy signature (the
   * capsule of a migrated owner) the owner is recovered from it and checked
   * against `ownerAddress` exactly as for `ownerSignature`; without one,
   * `ownerAddress` is required and taken as given.
   */
  keyring?: Keyring;
}

export async function resolvePsLiteOwner(
  input: PsLiteOwnerBindingInput,
): Promise<Address> {
  const signature =
    input.ownerSignature ??
    (input.keyring?.legacyMasterSig
      ? bytesToHex(input.keyring.legacyMasterSig)
      : undefined);
  if (!signature) {
    if (!input.ownerAddress) {
      throw new Error(
        "ownerAddress is required to start PS Lite without an owner signature",
      );
    }
    return getAddress(input.ownerAddress);
  }
  const recovered = await recoverOwnerAddress(signature);
  if (!input.ownerAddress) {
    return recovered;
  }

  const expected = getAddress(input.ownerAddress);
  if (recovered.toLowerCase() !== expected.toLowerCase()) {
    throw new Error("PS Lite owner signature does not match ownerAddress");
  }
  return expected;
}
