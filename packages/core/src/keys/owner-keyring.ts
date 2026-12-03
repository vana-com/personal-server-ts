/**
 * The owner's keyring (DRK Minimum spec 4.9): the data root key (DRK), the
 * legacy v1 signature from the capsule, or both for a migrated owner. It
 * replaces the bare `masterKey` at every core call site; the SDK's `scopeKey`
 * and `openObject` pick the key for an object.
 *
 * The legacy key material comes from `legacyMasterKey` in the owner-key
 * module, so this file names no owner-key primitive.
 */

import {
  createKeyring,
  encodeFrame,
  openObject,
  scopeKey,
  UnknownPayloadError,
  type Keyring,
  type StreamRoot,
} from "@opendatalabs/vana-sdk/browser";
import { bytesToHex, type Hex } from "viem";
import { legacyMasterKey } from "./owner-master-key.js";

export interface OwnerKeyringInput {
  /** The 32-byte data root key. */
  drk?: Uint8Array;
  /** The owner's v1 master signature (from the capsule or the env), hex or 65 raw bytes. */
  legacySignature?: Hex | Uint8Array;
  /** Stream-sync root. Defaults to `legacy-v1` when a signature is held, else `drk`. */
  streamRoot?: StreamRoot;
}

/**
 * Builds the owner's keyring. Throws when neither a DRK nor a signature is
 * given, and the SDK's `InvalidDrkError` on a malformed input.
 */
export function createOwnerKeyring(input: OwnerKeyringInput): Keyring {
  if (input.drk === undefined && input.legacySignature === undefined)
    throw new Error("createOwnerKeyring needs a DRK or a legacy signature");
  const legacyMasterSig =
    input.legacySignature === undefined
      ? undefined
      : legacyMasterKey(
          typeof input.legacySignature === "string"
            ? input.legacySignature
            : bytesToHex(input.legacySignature),
        );
  return createKeyring({
    drk: input.drk,
    legacyMasterSig,
    streamRoot:
      input.streamRoot ?? (legacyMasterSig !== undefined ? "legacy-v1" : "drk"),
  });
}

/** A writer was told to write under the DRK but its keyring holds none. */
export class DrkWriterConfigError extends Error {
  constructor() {
    super("drkActive is set but the keyring holds no DRK");
    this.name = "DrkWriterConfigError";
  }
}

/**
 * Whether a writer writes under the DRK. A host whose stanza can flip while it
 * runs passes a function, read at the moment of each write; a plain boolean
 * is fixed for the writer's life.
 */
export type DrkActive = boolean | (() => boolean);

/** The DRK write flag at this moment. Absent means false. */
export function resolveDrkActive(deps: { drkActive?: DrkActive }): boolean {
  const flag = deps.drkActive;
  return typeof flag === "function" ? flag() : (flag ?? false);
}

/**
 * Refuses a writer configuration that would write under a DRK it lacks. A
 * plain boolean is checked here (at construction); a function is checked at
 * each write, when `openpgpWriteKey` receives its resolved value.
 */
export function assertDrkWriter(
  keyring: Keyring,
  drkActive: DrkActive | undefined,
): void {
  if (drkActive === true && keyring.drk === undefined)
    throw new DrkWriterConfigError();
}

const hexPassword = (key: Uint8Array) =>
  Array.from(key, (byte) => byte.toString(16).padStart(2, "0")).join("");

/**
 * The OpenPGP password for a remote blob write, and how to store the
 * ciphertext (writer rule, blob-marker spec 3). Under the DRK the ciphertext
 * is framed with the DRK's id; on the legacy key it is stored as is, byte for
 * byte what the signature scheme wrote.
 */
export function openpgpWriteKey(
  keyring: Keyring,
  scope: string,
  drkActive: boolean,
): { password: string; store(ciphertext: Uint8Array): Uint8Array } {
  assertDrkWriter(keyring, drkActive);
  if (!drkActive)
    return {
      password: hexPassword(scopeKey(keyring, scope)),
      store: (ciphertext) => ciphertext,
    };
  const drkId = keyring.drkId!;
  return {
    password: hexPassword(scopeKey(keyring, scope, drkId)),
    store: (ciphertext) =>
      encodeFrame({ payloadKind: "openpgp", drkId }, ciphertext),
  };
}

/**
 * The OpenPGP password and inner ciphertext of a stored remote blob (reader
 * rule, blob-marker spec 4). Throws the SDK's retryable `KeyUnavailableError`
 * for a frame whose DRK the keyring lacks and `LegacyKeyUnavailableError` for
 * an unframed object without a capsule signature; `UnknownPayloadError` for
 * anything that is not an OpenPGP message.
 */
export function openpgpReadKey(
  keyring: Keyring,
  scope: string,
  bytes: Uint8Array,
): { password: string; inner: Uint8Array } {
  const opened = openObject(keyring, scope, bytes);
  if (opened.payloadKind !== "openpgp" || opened.key === undefined)
    throw new UnknownPayloadError(
      "Expected an OpenPGP object, found a STREAM part",
    );
  return { password: hexPassword(opened.key), inner: opened.inner };
}
