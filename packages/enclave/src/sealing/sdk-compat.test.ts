/**
 * An unsealed signature re-derives the SDK scope key and decrypts a real SDK
 * OpenPGP blob:
 *
 *   owner wallet ─sign "vana-master-key-v1"─> signature (65 bytes)
 *   signature ─deriveScopeKey─> scope key ─OpenPGP─> blob ciphertext (fixture)
 *   node A: seal(signature)            node B: unseal -> re-derive -> decrypt
 */

import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  DRK_SEALED_ENVELOPE_VERSION,
  MASTER_KEY_MESSAGE,
  NodeECIESProvider,
  buildDrkDelivery,
  createKeyring,
  decryptWithPassword,
  deriveMasterKey,
  deriveScopeKey,
  encryptDrkDelivery,
  encryptWithPassword,
  openObject,
  unwrapCapsule,
} from "@opendatalabs/vana-sdk/node";
import { bytesToHex, hexToBytes } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { buildEvidence } from "../agent/evidence.js";
import { sealDelivery } from "../agent/seal.js";
import { createFakeDstackClient } from "../dstack/fake.js";
import { FIRST_EPOCH, userPsId } from "../identity/paths.js";
import { seal, unseal } from "./envelope.js";
import { decodeDrkSecret, unsealOwnerSecret } from "./owner-secret.js";

interface CoreFixture {
  version: number;
  inputs: { drk: string; ownerKeyIndex: number; ownerAddress: string };
  drkId: { value: string };
  scopeKey: { scope: string; value: string };
  legacyScopeKey: { scope: string; value: string };
  framedOpenpgpVector: {
    scope: string;
    drkId: string;
    password: string;
    plaintextJson: string;
    bytes: string;
  };
}

interface WrapsFixture {
  version: number;
  capsule: {
    signature: string;
    wrap: { kind: "legacy-v1"; id: "legacy-v1"; nonce: string; ct: string };
  };
}

function fixtureJson<T>(name: string): T {
  return JSON.parse(
    readFileSync(new URL(`./__fixtures__/${name}`, import.meta.url), "utf8"),
  ) as T;
}

const CORE = fixtureJson<CoreFixture>("drk-v1.core.json");
const WRAPS = fixtureJson<WrapsFixture>("drk-v1.wraps.json");

const APP = "0000000000000000000000000000000000000001";
const CHAIN_ID = 14800;
const SCOPE = "fixture";
const BLOB_BYTES = 1024;
const MASTER_SIGNATURE_BYTES = 65;

// PS hex-encodes the scope key without 0x as the OpenPGP password
// (packages/core/src/sync/workers/upload.ts).
function scopePassword(signature: `0x${string}`): string {
  return Buffer.from(
    deriveScopeKey(deriveMasterKey(signature), SCOPE),
  ).toString("hex");
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

// ~1 KB JSON document, padded to the target size.
function fixtureBlob(): Uint8Array {
  const doc = { scope: SCOPE, items: [] as string[] };
  while (JSON.stringify(doc).length < BLOB_BYTES) {
    doc.items.push(`item-${doc.items.length}`);
  }

  return new TextEncoder().encode(JSON.stringify(doc));
}

describe("SDK sealing compatibility", () => {
  it("seals on node A, unseals on node B, decrypts the blob", async () => {
    const owner = privateKeyToAccount(generatePrivateKey());
    const signature = await owner.signMessage({ message: MASTER_KEY_MESSAGE });
    const id = userPsId(CHAIN_ID, owner.address);

    const plaintext = fixtureBlob();
    const blob = await encryptWithPassword(plaintext, scopePassword(signature));

    const nodeA = createFakeDstackClient({ appId: APP, instanceId: "node-a" });
    const envelope = await seal(
      nodeA,
      id,
      FIRST_EPOCH,
      deriveMasterKey(signature),
    );

    const nodeB = createFakeDstackClient({ appId: APP, instanceId: "node-b" });
    const unsealed = await unseal(nodeB, id, FIRST_EPOCH, envelope);
    const recovered = `0x${Buffer.from(unsealed).toString("hex")}` as const;
    const decrypted = await decryptWithPassword(blob, scopePassword(recovered));

    expect(unsealed).toHaveLength(MASTER_SIGNATURE_BYTES);
    expect(recovered).toBe(signature);
    expect(sha256(decrypted)).toBe(sha256(plaintext));
    expect(plaintext.length).toBeGreaterThanOrEqual(BLOB_BYTES);
    expect(JSON.stringify(envelope).length).toBeLessThan(BLOB_BYTES);
  });

  it("negative: envelope re-labelled for another user does not open", async () => {
    const owner = privateKeyToAccount(generatePrivateKey());
    const signature = await owner.signMessage({ message: MASTER_KEY_MESSAGE });
    const node = createFakeDstackClient({ appId: APP });

    const envelope = await seal(
      node,
      userPsId(CHAIN_ID, owner.address),
      FIRST_EPOCH,
      deriveMasterKey(signature),
    );
    const other = userPsId(
      CHAIN_ID,
      privateKeyToAccount(generatePrivateKey()).address,
    );

    await expect(unseal(node, other, FIRST_EPOCH, envelope)).rejects.toThrow();
  });
});

describe("SDK DRK sealing compatibility (DrkDelivery v2)", () => {
  it("pins the SDK fixture versions", () => {
    expect(CORE.version).toBe(2);
    expect(WRAPS.version).toBe(3);
  });

  it("seals v2 on node A, unseals on node B, opens a framed SDK blob and the capsule", async () => {
    const owner = privateKeyToAccount(
      `0x${CORE.inputs.ownerKeyIndex.toString(16).padStart(64, "0")}`,
    );
    expect(owner.address.toLowerCase()).toBe(CORE.inputs.ownerAddress);
    const drk = hexToBytes(`0x${CORE.inputs.drk}`);
    const id = userPsId(CHAIN_ID, owner.address);

    const nodeA = createFakeDstackClient({ appId: APP, instanceId: "node-a" });
    const evidence = await buildEvidence(nodeA, {
      ownerAddress: owner.address,
      chainId: CHAIN_ID,
      epoch: FIRST_EPOCH,
    });
    const ciphertext = await encryptDrkDelivery(
      buildDrkDelivery(evidence, {
        drk,
        streamRoot: "legacy-v1",
        capsule: { nonce: WRAPS.capsule.wrap.nonce, ct: WRAPS.capsule.wrap.ct },
      }),
      evidence.publicKey,
      new NodeECIESProvider(),
    );
    const { envelope } = await sealDelivery(nodeA, {
      ownerAddress: owner.address,
      chainId: CHAIN_ID,
      epoch: FIRST_EPOCH,
      enclaveAddress: evidence.address,
      ciphertext,
      envelopeVersion: DRK_SEALED_ENVELOPE_VERSION,
      boundSigner: owner.address.toLowerCase() as `0x${string}`,
    });

    const nodeB = createFakeDstackClient({ appId: APP, instanceId: "node-b" });
    const secret = decodeDrkSecret(
      await unsealOwnerSecret(nodeB, {
        userPsId: id,
        epoch: FIRST_EPOCH,
        sealedEnvelope: envelope,
        sealedEnvelopeVersion: DRK_SEALED_ENVELOPE_VERSION,
      }),
    );
    expect(secret.drkId).toBe(CORE.drkId.value);
    expect(secret.streamRoot).toBe("legacy-v1");

    const legacyMasterSig = await unwrapCapsule(
      WRAPS.capsule.wrap,
      hexToBytes(secret.drk),
      { owner: secret.ownerAddress, drkId: secret.drkId },
    );
    expect(bytesToHex(legacyMasterSig)).toBe(WRAPS.capsule.signature);
    const keyring = createKeyring({
      drk: hexToBytes(secret.drk),
      legacyMasterSig,
      streamRoot: secret.streamRoot,
    });

    const vector = CORE.framedOpenpgpVector;
    const opened = openObject(
      keyring,
      vector.scope,
      hexToBytes(`0x${vector.bytes}`),
    );
    expect(opened.kind).toBe("framed");
    expect(Buffer.from(opened.key ?? []).toString("hex")).toBe(
      CORE.scopeKey.value,
    );
    const plaintext = await decryptWithPassword(
      opened.inner,
      Buffer.from(opened.key ?? []).toString("hex"),
    );
    expect(new TextDecoder().decode(plaintext)).toBe(vector.plaintextJson);
    expect(
      Buffer.from(
        deriveScopeKey(legacyMasterSig, CORE.legacyScopeKey.scope),
      ).toString("hex"),
    ).toBe(CORE.legacyScopeKey.value);
  });

  it("negative: a v2 envelope does not open from the master-signature path", async () => {
    const owner = privateKeyToAccount(generatePrivateKey());
    const id = userPsId(CHAIN_ID, owner.address);
    const node = createFakeDstackClient({ appId: APP });
    const envelope = await seal(
      node,
      id,
      FIRST_EPOCH,
      new Uint8Array(8),
      DRK_SEALED_ENVELOPE_VERSION,
    );

    await expect(
      unsealOwnerSecret(node, {
        userPsId: id,
        epoch: FIRST_EPOCH,
        sealedEnvelope: envelope,
      }),
    ).rejects.toThrow();
  });
});
