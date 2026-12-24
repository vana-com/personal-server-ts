/**
 * Default crypto ports: Keccak-256, SHA-256 and HMAC from @noble/hashes (the
 * same in Node and browsers), the namespace key `K_ns` and per-object
 * encryption with the per-scope key, as the legacy upload path does.
 */

import { hmac } from "@noble/hashes/hmac";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2";
import { keccak_256 } from "@noble/hashes/sha3";
import { randomBytes } from "@noble/hashes/utils";
import {
  decryptWithPassword,
  deriveScopeKey,
  drkId,
  encodeFrame,
  encryptWithPassword,
  FRAME_LENGTH,
  LegacyKeyUnavailableError,
  parseObject,
  scopeKey as sdkScopeKey,
  type Keyring,
} from "@opendatalabs/vana-sdk/browser";
import {
  NAMESPACE_KEY_LABEL,
  type HashPorts,
  type Sha256StreamFactory,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { streamMasterKey } from "../keys/owner-master-key.js";
import type { StreamSyncKeyPorts } from "./ports.js";
import { nobleStreamCrypto, type StreamCryptoPort } from "./crypto-port.js";
import { openBytes, sealBytes, StreamAeadError } from "./stream-aead.js";

export const streamSyncHashes: HashPorts = {
  sha256: async (data) => nobleSha256(data),
  keccak256: async (data) => keccak_256(data),
};

/** Incremental SHA-256 for bodies that are never held whole. */
export const streamSyncSha256Stream: Sha256StreamFactory = () => {
  const hash = nobleSha256.create();
  return {
    update: (data) => void hash.update(data),
    digest: () => hash.digest(),
  };
};

/**
 * The keyring cannot supply the stream-sync root its `streamRoot` names: a
 * `legacy-v1` root without the capsule signature, or a `drk` root without the
 * DRK. A host configuration error, raised when the ports are built.
 */
export class StreamSyncKeyConfigError extends Error {
  readonly code = "STREAM_SYNC_KEY_CONFIG";

  constructor(message: string) {
    super(message);
    this.name = "StreamSyncKeyConfigError";
  }
}

/**
 * The stream-sync root R of spec 7.1, with the drkId to frame with when R is
 * the DRK. `streamRoot` defaults as the owner keyring does: `legacy-v1` when
 * the keyring holds the signature, else `drk`.
 */
function streamRoot(keyring: Keyring): { key: Uint8Array; drkId?: string } {
  const root =
    keyring.streamRoot ??
    (keyring.legacyMasterSig !== undefined ? "legacy-v1" : "drk");
  if (root === "drk") {
    if (keyring.drk === undefined) {
      throw new StreamSyncKeyConfigError(
        "stream root drk needs the DRK in the keyring",
      );
    }
    return { key: keyring.drk, drkId: drkId(keyring.drk) };
  }
  if (keyring.legacyMasterSig === undefined) {
    throw new StreamSyncKeyConfigError(
      "stream root legacy-v1 needs the v1 signature (capsule) in the keyring",
    );
  }
  return { key: streamMasterKey(keyring.legacyMasterSig) };
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Key ports bound to the owner's stream-sync root (spec 7.1).
 *
 * The root R comes from `keyring.streamRoot`, fixed per owner for life:
 * - `legacy-v1`: R is the v1 signature in one normal form (`streamMasterKey`
 *   of `keyring.legacyMasterSig`, the capsule signature), so every encoding of
 *   one signature gives the same `ns`, `keyCheck`, head and part keys. Objects
 *   are written unframed, byte for byte as before the DRK.
 * - `drk`: R is the DRK. Heads and parts are written with the 24-byte DRK frame
 *   (flags bit 0 clear for OpenPGP, set for STREAM) in front of the unchanged
 *   ciphertext.
 * `K_ns`, `ns`, `keyCheck` and every content key derive from R with the same
 * labels. Legacy (non-stream) scope keys keep the raw signature and do not
 * use this.
 *
 * The reader never trial-decrypts: a framed object opens with the DRK scope
 * key of the drkId it names (`KeyUnavailableError`, retryable, when the
 * keyring holds another DRK or none); an unframed STREAM part or OpenPGP
 * message is legacy and opens with the signature root
 * (`LegacyKeyUnavailableError`, retryable, when the keyring holds no
 * signature).
 *
 * `port` is the chunk cipher of format-2 parts (default: noble); the bytes
 * sealed do not depend on it.
 *
 * `deriveScopeKey` is HKDF over the name; it does not validate the scope, so
 * physical names are safe here.
 *
 * @throws StreamSyncKeyConfigError when the keyring lacks the root key its
 *   `streamRoot` names.
 */
export function createStreamSyncKeyPorts(
  keyring: Keyring,
  port: StreamCryptoPort = nobleStreamCrypto,
): StreamSyncKeyPorts {
  const root = streamRoot(keyring);
  const kNs = deriveScopeKey(root.key, NAMESPACE_KEY_LABEL);
  const writeKey = (scope: string) => deriveScopeKey(root.key, scope);
  const framed = (payloadKind: "openpgp" | "stream", inner: Uint8Array) =>
    root.drkId === undefined
      ? inner
      : encodeFrame({ payloadKind, drkId: root.drkId }, inner);
  let legacyRoot: Uint8Array | undefined =
    root.drkId === undefined ? root.key : undefined;
  const legacyKey = (scope: string) => {
    if (legacyRoot === undefined) {
      if (keyring.legacyMasterSig === undefined) {
        throw new LegacyKeyUnavailableError();
      }
      legacyRoot = streamMasterKey(keyring.legacyMasterSig);
    }
    return deriveScopeKey(legacyRoot, scope);
  };
  // A format-2 part is a STREAM blob; a head and a format-1 part are
  // OpenPGP. A frame names the DRK; no frame means the signature root.
  const opened = (scope: string, cipher: Uint8Array) => {
    const parsed = parseObject(cipher);
    return parsed.kind === "framed"
      ? {
          key: sdkScopeKey(keyring, scope, parsed.drkId),
          stream: parsed.payloadKind === "stream",
          inner: parsed.inner,
        }
      : {
          key: legacyKey(scope),
          stream: parsed.kind === "legacy-stream",
          inner: parsed.inner,
        };
  };
  return {
    async namespaceHmac(message) {
      return hmac(nobleSha256, kNs, message);
    },
    async encrypt(scope, clear) {
      const inner = await encryptWithPassword(clear, hex(writeKey(scope)));
      return framed("openpgp", inner);
    },
    async encryptPart(scope, clear) {
      const inner = await sealBytes(writeKey(scope), clear, randomBytes, port);
      return framed("stream", inner);
    },
    partFrameBytes: root.drkId === undefined ? 0 : FRAME_LENGTH,
    async decryptPart(scope, cipher) {
      const { key, stream, inner } = opened(scope, cipher);
      if (!stream) throw new StreamAeadError("not a STREAM part");
      return openBytes(key, inner, port);
    },
    async decrypt(scope, cipher) {
      const { key, stream, inner } = opened(scope, cipher);
      return stream
        ? openBytes(key, inner, port)
        : decryptWithPassword(inner, hex(key));
    },
  };
}
