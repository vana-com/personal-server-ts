import { readFileSync } from "node:fs";
import { secp256k1 } from "@noble/curves/secp256k1";
import { expect, it } from "vitest";
import { encodeParts, hkdf32, sha256 } from "./encoding.js";
import { createFakeKeyDeriver } from "./fake-keys.js";

interface RootVector {
  info: string;
  key: string;
  publicKey: string;
}
interface DerivationVectors {
  seed: string;
  appId: string;
  seedCommitment: { info: string; value: string };
  appRoot: RootVector;
  kmsRoot: RootVector;
  composeHash: { pcr0: string; value: string };
  keys: (RootVector & {
    path: string;
    purpose: string;
    signatureChain: string[];
  })[];
  refusedPaths: string[];
}
const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, "hex"));
const hex = (value: Uint8Array) => Buffer.from(value).toString("hex");
const publicKey = (key: Uint8Array) => hex(secp256k1.getPublicKey(key, true));

const derivation = JSON.parse(
  readFileSync(
    new URL("../../vectors/derivation.json", import.meta.url),
    "utf8",
  ),
) as DerivationVectors;
const deriver = createFakeKeyDeriver({
  seed: bytes(derivation.seed),
  appId: `0x${derivation.appId}`,
});

it("never joins two different lists of parts to the same bytes", () => {
  expect(hex(encodeParts("ab", "c"))).toBe("00000002616200000001" + "63");
  expect(encodeParts("ab", "c")).not.toEqual(encodeParts("a", "bc"));
  expect(encodeParts("ab", "")).not.toEqual(encodeParts("ab"));
});

it.each(derivation.keys)("derives $path", async (vector) => {
  const derived = await deriver.deriveKey(vector.path);
  expect(hex(encodeParts("vana-fd/v1", "key", vector.path))).toBe(vector.info);
  expect(hex(derived.key)).toBe(vector.key);
  expect(publicKey(derived.key)).toBe(vector.publicKey);
  expect(derived.signatureChain.map(hex)).toEqual(vector.signatureChain);
  await deriver.deriveKey(vector.path, vector.purpose);
  await expect(deriver.deriveKey(vector.path, "other")).rejects.toThrow(
    "not-allowed",
  );
});

it.each(derivation.refusedPaths)("refuses the path %j", async (path) => {
  await expect(deriver.deriveKey(path)).rejects.toThrow("not-allowed");
});

it("derives the roots, the seed commitment and the compose hash", () => {
  const seed = bytes(derivation.seed);
  for (const [label, root] of [
    ["app-root", derivation.appRoot],
    ["kms-root", derivation.kmsRoot],
  ] as const) {
    const key = hkdf32(seed, "vana-fd/v1", label);
    expect(hex(key)).toBe(root.key);
    expect(publicKey(key)).toBe(root.publicKey);
  }
  expect(deriver.seedCommitment).toBe(`0x${derivation.seedCommitment.value}`);
  const { pcr0, value } = derivation.composeHash;
  expect(hex(sha256(bytes(pcr0)))).toBe(value);
});
