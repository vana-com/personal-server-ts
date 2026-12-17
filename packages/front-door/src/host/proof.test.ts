import { generateKeyPairSync, sign } from "node:crypto";
import { expect, it, vi } from "vitest";
import { findPcr0 } from "./proof.js";

const { publicKey, privateKey } = generateKeyPairSync("ec", {
  namedCurve: "secp384r1",
});
// Substitute the certificate boundary only. Verify the real ES384 signature.
vi.mock("./system.js", () => ({ linux: { run: vi.fn() } }));
vi.mock("node:crypto", async (original) => ({
  ...(await original<object>()),
  X509Certificate: class {
    constructor(readonly raw: Buffer) {}
    publicKey = publicKey;
    fingerprint256 =
      "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";
  },
}));
const challenge = Buffer.alloc(32, 2),
  image = Buffer.alloc(48, 3);
const bytes = (...parts: (number[] | Buffer | string)[]) =>
  Buffer.concat(
    parts.map((p) => (typeof p === "string" ? Buffer.from(p) : Buffer.from(p))),
  );
function proof(extra: number[] = [], end = [255]) {
  const payload = bytes(
    [191, 107],
    "certificate",
    [89, 1, 0],
    Buffer.alloc(256),
    [104],
    "cabundle",
    [129, 65, 1, 102],
    "digest",
    [102],
    "SHA384",
    [101],
    "nonce",
    [88, 32],
    challenge,
    [100],
    "pcrs",
    [191, 0, 88, 48],
    image,
    [255],
    extra,
    end,
  );
  const header = [68, 161, 1, 56, 34],
    body = bytes([89, payload.length >> 8, payload.length & 255], payload);
  const signature = sign(
    "sha384",
    bytes([132, 106], "Signature1", header, [64], body),
    { key: privateKey, dsaEncoding: "ieee-p1363" },
  );
  return bytes([210, 132], header, [160], body, [88, 96], signature);
}
it("verifies signed indefinite maps including nested PCRs", async () => {
  const doc = proof();
  expect(await findPcr0(doc, challenge)).toBe(image.toString("hex"));
  doc[doc.length - 1] ^= 1;
  await expect(findPcr0(doc, challenge)).rejects.toThrow();
});

it("rejects signed duplicate keys, missing breaks, excess depth, trailing bytes and oversized maps", async () => {
  for (const doc of [
    proof([0, 1, 0, 2]),
    proof([], []),
    proof([0, 129, 129, 129, 129, 129, 129, 1]),
    proof([], [255, 0]),
    proof(Array.from({ length: 60 }, (_, i) => [24, i, 1]).flat()),
    proof([0, 159, 1, 255]),
  ])
    await expect(findPcr0(doc, challenge)).rejects.toThrow();
});
