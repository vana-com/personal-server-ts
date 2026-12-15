import { userPsId } from "@opendatalabs/vana-sdk/protocol/identity";
import type {
  McpOwnerBinding,
  McpWakeupIdentity,
} from "@opendatalabs/personal-server-ts-server/mcp/tee";
import { toHex } from "viem";
import { recoverOwnerAddress } from "@opendatalabs/personal-server-ts-core/keys";
import type { DstackClient } from "../dstack/client.js";
import { deriveEnclaveIdentity } from "../identity/wallet.js";
import type { SealedEnvelope } from "../sealing/envelope.js";
import type { SealedSecretVersion } from "../identity/paths.js";
import { decodeDrkSecret, unsealOwnerSecret } from "../sealing/owner-secret.js";

export interface McpRollbackIdentityDeps {
  client: DstackClient;
  chainId: number;
  gatewayUrl: string;
  nodeId: string;
  nodeSecret: string;
  fetch?: typeof fetch;
}

const MAX_RESPONSE_BYTES = 16 * 1024;
const MAX_PUBLIC_IDENTITY_RESPONSE_BYTES = 256 * 1024;

/** Proves rollback can serve the current owner before any cache is committed. */
export async function resolveMcpRollbackIdentity(
  binding: McpOwnerBinding,
  deps: McpRollbackIdentityDeps,
): Promise<{ identity: McpWakeupIdentity; generation: number }> {
  if (binding.chainId !== deps.chainId) throw invalid();
  const id = userPsId(binding.chainId, binding.owner);
  const identityUrl = new URL("/v1/identity", deps.gatewayUrl);
  identityUrl.searchParams.set("owner", binding.owner);
  identityUrl.searchParams.set("chainId", String(binding.chainId));
  const live = record(
    await readJson(identityUrl, {}, deps, MAX_PUBLIC_IDENTITY_RESPONSE_BYTES),
  );
  const current = record(live.identity);
  if (
    live.state !== "sealed" ||
    live.sealed !== true ||
    current.userPsId !== id ||
    current.chainId !== binding.chainId ||
    !sameHex(current.ownerAddress, binding.owner) ||
    !positiveInteger(current.epoch) ||
    !isHex(current.address, 20) ||
    !isHex(current.publicKey, 65)
  )
    throw invalid();

  const owner = {
    chainId: binding.chainId,
    userPsId: id,
    identityEpoch: current.epoch,
  };
  const material = record(
    await readJson(
      new URL("/v1/fleet?action=recovery-envelope", deps.gatewayUrl),
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Node-Id": deps.nodeId,
          Authorization: `Bearer ${deps.nodeSecret}`,
        },
        body: JSON.stringify({ owner }),
      },
      deps,
    ),
  );
  const recoveryOwner = record(material.owner);
  const recovered = record(material.identity);
  if (
    recoveryOwner.chainId !== owner.chainId ||
    recoveryOwner.userPsId !== id ||
    recoveryOwner.identityEpoch !== owner.identityEpoch ||
    !Number.isSafeInteger(material.generation) ||
    typeof material.generation !== "number" ||
    material.generation < 0 ||
    recovered.userPsId !== id ||
    recovered.epoch !== current.epoch ||
    !sameHex(recovered.enclaveAddress, current.address) ||
    !sameHex(recovered.enclavePublicKey, current.publicKey)
  )
    throw invalid();
  const version = secretVersion(recovered.sealedEnvelopeVersion);
  const identity: McpWakeupIdentity & {
    sealedEnvelopeVersion?: SealedSecretVersion;
  } = {
    userPsId: id,
    epoch: current.epoch,
    enclaveAddress: current.address,
    enclavePublicKey: current.publicKey,
    sealedEnvelope: envelope(recovered.sealedEnvelope, version),
    ...(recovered.sealedEnvelopeVersion === undefined
      ? {}
      : { sealedEnvelopeVersion: version }),
  };
  const derived = await deriveEnclaveIdentity(deps.client, id, identity.epoch);
  if (
    !sameHex(derived.address, identity.enclaveAddress) ||
    !sameHex(derived.publicKey, identity.enclavePublicKey)
  )
    throw invalid();
  const secret = await unsealOwnerSecret(deps.client, identity);
  try {
    // v1: the signature must recover to the bound owner; v2: the sealed
    // DRK secret's ownerAddress must be the bound owner.
    const signer =
      version === 2
        ? decodeOwner(secret)
        : secret.length === 65
          ? await recoverOwnerAddress(toHex(secret))
          : undefined;
    if (!sameHex(signer, binding.owner)) throw invalid();
  } finally {
    secret.fill(0);
  }
  return { identity, generation: material.generation };
}

async function readJson(
  url: URL,
  init: RequestInit,
  deps: McpRollbackIdentityDeps,
  maxBytes = MAX_RESPONSE_BYTES,
): Promise<unknown> {
  const response = await (deps.fetch ?? fetch)(url, {
    ...init,
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok || !response.body) throw invalid();
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > maxBytes) throw invalid();
      chunks.push(chunk.value);
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw invalid();
  return value as Record<string, unknown>;
}

function positiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function isHex(value: unknown, bytes: number): value is `0x${string}` {
  return (
    typeof value === "string" &&
    new RegExp(`^0x[0-9a-fA-F]{${bytes * 2}}$`).test(value)
  );
}

function sameHex(value: unknown, expected: string): boolean {
  return (
    typeof value === "string" && value.toLowerCase() === expected.toLowerCase()
  );
}

function base64(value: unknown, bytes: number): string {
  if (typeof value !== "string") throw invalid();
  const decoded = Buffer.from(value, "base64");
  if (decoded.length !== bytes || decoded.toString("base64") !== value)
    throw invalid();
  return value;
}

function secretVersion(value: unknown): SealedSecretVersion {
  if (value === undefined || value === 1) return 1;
  if (value === 2) return 2;
  throw invalid();
}

function decodeOwner(secret: Uint8Array): string {
  try {
    return decodeDrkSecret(secret).ownerAddress;
  } catch {
    throw invalid();
  }
}

/** Upper bound of a sealed DRK secret: JSON of the DRK, drkId, owner,
 * streamRoot and capsule is under 512 bytes. */
const MAX_DRK_SECRET_BYTES = 1024;

function base64Bounded(value: unknown, maxBytes: number): string {
  if (typeof value !== "string") throw invalid();
  const decoded = Buffer.from(value, "base64");
  if (
    decoded.length === 0 ||
    decoded.length > maxBytes ||
    decoded.toString("base64") !== value
  )
    throw invalid();
  return value;
}

function envelope(
  value: unknown,
  version: SealedSecretVersion,
): SealedEnvelope {
  const box = record(value);
  const wrapped = record(box.wrappedContentKey);
  if (box.v !== 1) throw invalid();
  return {
    v: 1,
    iv: base64(box.iv, 12),
    tag: base64(box.tag, 16),
    ciphertext:
      version === 2
        ? base64Bounded(box.ciphertext, MAX_DRK_SECRET_BYTES)
        : base64(box.ciphertext, 65),
    wrappedContentKey: {
      iv: base64(wrapped.iv, 12),
      tag: base64(wrapped.tag, 16),
      ciphertext: base64(wrapped.ciphertext, 32),
    },
  };
}

function invalid(): Error {
  return new Error("MCP rollback identity is unavailable or no longer current");
}
