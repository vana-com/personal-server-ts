import {
  createKeyring,
  deriveScopeKey,
  scopeKeyFromDrk,
  type Keyring,
  type StreamRoot,
} from "@opendatalabs/vana-sdk/browser";
import {
  assertDrkWriter,
  createOwnerKeyring,
} from "@opendatalabs/personal-server-ts-core/keys";

/**
 * The keyring's raw fields, safe to structured-clone into a worker. Rebuild a
 * validated `Keyring` on the other side with {@link keyringFromFields}.
 */
export interface PsLiteKeyringFields {
  drk?: Uint8Array;
  drkId?: string;
  legacyMasterSig?: Uint8Array;
  streamRoot?: StreamRoot;
}

/** Copies the keyring's fields into a plain object (fresh buffers, no undefined keys). */
export function keyringFields(keyring: Keyring): PsLiteKeyringFields {
  const fields: PsLiteKeyringFields = {};
  if (keyring.drk) fields.drk = Uint8Array.from(keyring.drk);
  if (keyring.drkId) fields.drkId = keyring.drkId;
  if (keyring.legacyMasterSig)
    fields.legacyMasterSig = Uint8Array.from(keyring.legacyMasterSig);
  if (keyring.streamRoot) fields.streamRoot = keyring.streamRoot;
  return fields;
}

/** Validates worker-side fields with the SDK and returns a `Keyring`. */
export function keyringFromFields(fields: PsLiteKeyringFields): Keyring {
  return createKeyring(fields);
}

/**
 * Root of the non-blob keys of spec 7 (PS-Lite identity wrap, additions
 * journal): the legacy signature of a migrated owner when present, so stored
 * state stays readable, else the DRK of an owner who never had a signature.
 * The label and the HKDF construction are unchanged.
 */
export function nonBlobKey(keyring: Keyring, label: string): Uint8Array {
  if (keyring.legacyMasterSig)
    return deriveScopeKey(keyring.legacyMasterSig, label);
  if (keyring.drk) return scopeKeyFromDrk(keyring.drk, label);
  throw new Error("PS Lite keyring holds no key");
}

/** PS-Lite key input: the legacy signature, or the keyring (which wins). */
export interface PsLiteKeyInput {
  /** Legacy boot input, turned into a keyring with `createOwnerKeyring`. */
  ownerSignature?: `0x${string}`;
  /** DRK boot input (`{ ownerAddress, keyring }`). */
  keyring?: Keyring;
  /**
   * Writer rule: write blobs framed under the DRK. Defaults to true for a
   * keyring with a DRK and no legacy signature (a new owner has no other
   * key), false otherwise (a migrated owner flips only when the host says so).
   */
  drkActive?: boolean;
}

/** Resolves the boot key input to a keyring and the writer flag. */
export function resolvePsLiteKeyring(input: PsLiteKeyInput): {
  keyring: Keyring;
  drkActive: boolean;
} {
  const keyring =
    input.keyring ??
    (input.ownerSignature
      ? createOwnerKeyring({ legacySignature: input.ownerSignature })
      : undefined);
  if (!keyring)
    throw new Error("ownerSignature or keyring is required to start PS Lite");
  const drkActive =
    input.drkActive ??
    (keyring.drk !== undefined && keyring.legacyMasterSig === undefined);
  assertWriterKeyring(keyring, drkActive);
  return { keyring, drkActive };
}

/**
 * A writer told to write under the DRK must hold it (core `assertDrkWriter`);
 * one left on the legacy key must hold the legacy signature.
 */
export function assertWriterKeyring(keyring: Keyring, drkActive: boolean) {
  assertDrkWriter(keyring, drkActive);
  if (!drkActive && !keyring.legacyMasterSig)
    throw new Error(
      "Writing with the legacy key requires a keyring with the legacy signature",
    );
}
