import { readFileSync } from "node:fs";
import { secp256k1 } from "@noble/curves/secp256k1";
import { describe, expect, it } from "vitest";
import { encodeParts, hkdf32, sha256 } from "./encoding.js";
import { createFakeKeyDeriver } from "./fake-keys.js";

interface RootVector {
  info: string;
  key: string;
  publicKey: string;
}
interface NetworkVectors {
  chainId: number;
  appId: string;
  seedCommitment: { info: string; value: string };
  appRoot: RootVector;
  kmsRoot: RootVector;
  keys: (RootVector & {
    path: string;
    purpose: string;
    signatureChain: string[];
  })[];
}
interface DerivationVectors {
  seed: string;
  composeHash: { pcr0: string; value: string };
  identityUserData: { reportData: string; value: string };
  networks: NetworkVectors[];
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
const seed = bytes(derivation.seed);
const deriverOf = (network: NetworkVectors) =>
  createFakeKeyDeriver({
    seed,
    chainId: network.chainId,
    appId: `0x${network.appId}`,
  });

it("never joins two different lists of parts to the same bytes", () => {
  expect(hex(encodeParts("ab", "c"))).toBe("00000002616200000001" + "63");
  expect(encodeParts("ab", "c")).not.toEqual(encodeParts("a", "bc"));
  expect(encodeParts("ab", "")).not.toEqual(encodeParts("ab"));
});

it("has vectors for mainnet and Moksha that share no key", () => {
  const { networks } = derivation;
  expect(networks.map(({ chainId }) => chainId)).toEqual([1480, 14800]);
  const values = networks.flatMap((n) => [
    n.seedCommitment.value,
    n.appRoot.key,
    n.kmsRoot.key,
    ...n.keys.map(({ key }) => key),
  ]);
  expect(new Set(values).size).toBe(values.length);
});

describe.each(derivation.networks)("chain $chainId", (network) => {
  const deriver = deriverOf(network);
  const chain = String(network.chainId);

  it.each(network.keys)("derives $path", async (vector) => {
    const derived = await deriver.deriveKey(vector.path);
    expect(hex(encodeParts("vana-fd/v1", chain, "key", vector.path))).toBe(
      vector.info,
    );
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

  it("derives the roots and the seed commitment", () => {
    for (const [label, root] of [
      ["app-root", network.appRoot],
      ["kms-root", network.kmsRoot],
    ] as const) {
      const key = hkdf32(seed, "vana-fd/v1", chain, label);
      expect(hex(encodeParts("vana-fd/v1", chain, label))).toBe(root.info);
      expect(hex(key)).toBe(root.key);
      expect(publicKey(key)).toBe(root.publicKey);
    }
    expect(hex(encodeParts("vana-fd/v1", chain, "commit"))).toBe(
      network.seedCommitment.info,
    );
    expect(deriver.seedCommitment).toBe(`0x${network.seedCommitment.value}`);
  });
});

it("refuses a chain ID that is not a positive integer", () => {
  for (const chainId of [0, -1, 1.5, NaN])
    expect(() => createFakeKeyDeriver({ chainId })).toThrow("chainId");
});

it("hashes PCR0 into the compose hash", () => {
  const { pcr0, value } = derivation.composeHash;
  expect(hex(sha256(bytes(pcr0)))).toBe(value);
});

it("encodes the user_data of an identity document", () => {
  const { reportData, value } = derivation.identityUserData;
  expect(hex(encodeParts("vana-fd/identity/v1", bytes(reportData)))).toBe(
    value,
  );
});
