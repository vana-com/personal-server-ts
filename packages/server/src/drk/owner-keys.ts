/**
 * Boot resolution of the owner and the owner's keys (DRK Minimum spec 4.9):
 * `VANA_DRK` (with `OWNER_ADDRESS`, optional `VANA_DRK_CAPSULE`,
 * `VANA_STREAM_ROOT`, `VANA_DRK_ACTIVE`), then the stored stanza, then
 * `VANA_MASTER_KEY_SIGNATURE` exactly as before.
 *
 * A capsule (env or stored) must hold the owner's own master-key signature,
 * byte-equal to `VANA_MASTER_KEY_SIGNATURE` when that is set; a DRK with no
 * legacy key writes under the DRK (`VANA_DRK_ACTIVE` unset means active, `0`
 * is refused). Both refusals throw `OwnerKeyError` with its code.
 */

import { getAddress, hexToBytes, isAddress, type Hex } from "viem";
import {
  drkId as computeDrkId,
  type Keyring,
  type StreamRoot,
} from "@opendatalabs/vana-sdk/node";
import {
  createOwnerKeyring,
  legacyMasterKey,
  recoverOwnerAddress,
} from "@opendatalabs/personal-server-ts-core/keys";
import {
  assertCapsuleSignature,
  openCapsule,
  openStanza,
  readStoredStanza,
  resolveWriterFlag,
  stanzaKeyring,
  type OpenDelegateWrap,
  type StanzaCapsule,
} from "./stanza.js";

/** A DRK handed over in process (the enclave entry point reads it from env). */
export interface OwnerDrkInput {
  /** 0x-prefixed 64 hex. */
  drk: Hex;
  ownerAddress: `0x${string}`;
  capsule?: StanzaCapsule;
  streamRoot?: StreamRoot;
  /** Unset: active when the DRK is the only key, else inactive. */
  active?: boolean;
}

export interface ResolveOwnerKeysInput {
  env: NodeJS.ProcessEnv;
  /** Host-supplied signature; wins over `VANA_MASTER_KEY_SIGNATURE`. */
  ownerSignature?: Hex;
  /** Host-supplied DRK; wins over `VANA_DRK`. */
  ownerDrk?: OwnerDrkInput;
  /** `<root>/drk-stanza.json`. */
  stanzaPath: string;
  /** Opens a stored stanza's wrap with key.json. */
  openWrap: OpenDelegateWrap;
}

export interface ResolvedOwnerKeys {
  source: "drk-env" | "stanza" | "signature" | "owner-only" | "none";
  owner?: `0x${string}`;
  /** Absent for `owner-only` and `none`. */
  keyring?: Keyring;
  drkActive: boolean;
  /** The raw signature when the server was given one (dev UI only). */
  signature?: Hex;
}

function parseOwnerAddress(
  value: string | undefined,
): `0x${string}` | undefined {
  if (value === undefined || value === "") return undefined;
  if (!isAddress(value, { strict: false })) {
    throw new Error("OWNER_ADDRESS must be an address");
  }
  return getAddress(value);
}

function sameAddress(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

/** Reads `VANA_DRK` and its companions; undefined when `VANA_DRK` is unset. */
export function readDrkEnv(env: NodeJS.ProcessEnv): OwnerDrkInput | undefined {
  const drk = env.VANA_DRK;
  if (!drk) return undefined;
  if (!/^0x[0-9a-fA-F]{64}$/.test(drk)) {
    throw new Error("VANA_DRK must be 0x-prefixed 64 hex characters");
  }
  const ownerAddress = parseOwnerAddress(env.OWNER_ADDRESS);
  if (!ownerAddress) throw new Error("OWNER_ADDRESS is required with VANA_DRK");
  const input: OwnerDrkInput = { drk: drk as Hex, ownerAddress };
  if (env.VANA_DRK_CAPSULE) {
    let raw: unknown;
    try {
      raw = JSON.parse(env.VANA_DRK_CAPSULE);
    } catch {
      throw new Error("VANA_DRK_CAPSULE must be JSON {nonce, ct}");
    }
    const capsule = (raw ?? {}) as { nonce?: unknown; ct?: unknown };
    if (typeof capsule.nonce !== "string" || typeof capsule.ct !== "string") {
      throw new Error("VANA_DRK_CAPSULE must be JSON {nonce, ct}");
    }
    input.capsule = { nonce: capsule.nonce, ct: capsule.ct };
  }
  const streamRoot = env.VANA_STREAM_ROOT;
  if (streamRoot) {
    if (streamRoot !== "drk" && streamRoot !== "legacy-v1") {
      throw new Error('VANA_STREAM_ROOT must be "drk" or "legacy-v1"');
    }
    input.streamRoot = streamRoot;
  }
  const active = env.VANA_DRK_ACTIVE;
  if (
    active !== undefined &&
    active !== "" &&
    active !== "0" &&
    active !== "1"
  ) {
    throw new Error('VANA_DRK_ACTIVE must be "1" or "0"');
  }
  if (active === "1" || active === "0") input.active = active === "1";
  return input;
}

/**
 * The signature's raw bytes, when it belongs to `owner`. A signature of
 * another owner is a configuration error.
 */
async function legacyFor(
  owner: string,
  signature: Hex | undefined,
): Promise<Uint8Array | undefined> {
  if (!signature) return undefined;
  const signer = await recoverOwnerAddress(signature);
  if (!sameAddress(signer, owner)) {
    throw new Error(
      "VANA_MASTER_KEY_SIGNATURE belongs to another owner than the server's",
    );
  }
  return legacyMasterKey(signature);
}

export async function resolveOwnerKeys(
  input: ResolveOwnerKeysInput,
): Promise<ResolvedOwnerKeys> {
  // As before: an empty value is no signature.
  const signatureOrUndefined: Hex | undefined =
    (input.ownerSignature ??
      (input.env.VANA_MASTER_KEY_SIGNATURE as Hex | undefined)) ||
    undefined;

  // 1. VANA_DRK (development and enclave injection).
  const drkInput = input.ownerDrk ?? readDrkEnv(input.env);
  if (drkInput) {
    const owner = getAddress(drkInput.ownerAddress);
    const drk = hexToBytes(drkInput.drk);
    let capsuleSignature: Uint8Array | undefined;
    if (drkInput.capsule) {
      capsuleSignature = await openCapsule(drkInput.capsule, drk, {
        owner,
        drkId: computeDrkId(drk),
      }).catch(() => {
        throw new Error("VANA_DRK_CAPSULE does not open under VANA_DRK");
      });
    }
    // The owner check runs whenever a signature is present (it also goes
    // to the dev UI), even when the capsule supplies the legacy key.
    const signatureLegacy = await legacyFor(owner, signatureOrUndefined);
    if (capsuleSignature) {
      await assertCapsuleSignature(capsuleSignature, owner, signatureLegacy);
    }
    const legacy = capsuleSignature ?? signatureLegacy;
    if (drkInput.streamRoot === "legacy-v1" && !legacy) {
      throw new Error(
        "VANA_STREAM_ROOT=legacy-v1 needs VANA_DRK_CAPSULE or the owner's VANA_MASTER_KEY_SIGNATURE",
      );
    }
    const keyring = createOwnerKeyring({
      drk,
      ...(legacy ? { legacySignature: legacy } : {}),
      ...(drkInput.streamRoot ? { streamRoot: drkInput.streamRoot } : {}),
    });
    return {
      source: "drk-env",
      owner,
      keyring,
      drkActive: resolveWriterFlag(keyring, drkInput.active),
      ...(signatureOrUndefined ? { signature: signatureOrUndefined } : {}),
    };
  }

  const configuredOwner = parseOwnerAddress(input.env.OWNER_ADDRESS);

  // 2. The stored stanza.
  const stored = await readStoredStanza(input.stanzaPath);
  if (stored) {
    if (configuredOwner && !sameAddress(configuredOwner, stored.owner)) {
      throw new Error("OWNER_ADDRESS differs from the stored DRK stanza owner");
    }
    const owner = configuredOwner ?? getAddress(stored.owner);
    const opened = await openStanza(
      {
        owner: stored.owner,
        drkId: stored.drkId,
        wrap: stored.wrap!,
        capsule: stored.capsule,
      },
      input.openWrap,
    ).catch((error: unknown) => {
      throw new Error(
        `The stored DRK stanza does not open with this server's key: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    });
    const signatureLegacy = await legacyFor(owner, signatureOrUndefined);
    if (opened.capsuleSignature) {
      await assertCapsuleSignature(
        opened.capsuleSignature,
        owner,
        signatureLegacy,
      );
    }
    const fallback = opened.capsuleSignature ? undefined : signatureLegacy;
    if (
      stored.streamRoot === "legacy-v1" &&
      !opened.capsuleSignature &&
      !fallback
    ) {
      throw new Error(
        "The stored DRK stanza has stream root legacy-v1 but no capsule, and VANA_MASTER_KEY_SIGNATURE of its owner is not set",
      );
    }
    const keyring = stanzaKeyring(opened, stored.streamRoot, fallback);
    return {
      source: "stanza",
      owner,
      keyring,
      drkActive: resolveWriterFlag(keyring, stored.active),
      ...(signatureOrUndefined ? { signature: signatureOrUndefined } : {}),
    };
  }

  // 3. The signature, exactly as before.
  if (signatureOrUndefined) {
    const owner = await recoverOwnerAddress(signatureOrUndefined);
    if (configuredOwner && !sameAddress(configuredOwner, owner)) {
      throw new Error(
        "OWNER_ADDRESS does not match VANA_MASTER_KEY_SIGNATURE owner",
      );
    }
    return {
      source: "signature",
      owner,
      keyring: createOwnerKeyring({ legacySignature: signatureOrUndefined }),
      drkActive: false,
      signature: signatureOrUndefined,
    };
  }

  // 4. An owner with no keys yet: it can take its first stanza.
  if (configuredOwner) {
    return { source: "owner-only", owner: configuredOwner, drkActive: false };
  }
  return { source: "none", drkActive: false };
}
