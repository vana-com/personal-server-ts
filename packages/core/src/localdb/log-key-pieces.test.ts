import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import { canonicalJson } from "@opendatalabs/personal-server-ts-stream-sync";
import { expect, it } from "vitest";
import {
  createKeyPieceTransport,
  phoneKeyPieceBudget,
} from "./log-key-pieces.js";

const size = 17 * 1024 * 1024;
const hashKey = (key: readonly (string | number | boolean)[]) =>
  bytesToHex(sha256(new TextEncoder().encode(canonicalJson(key))));

it("streams two 17 MiB typed keys, consuming one verified key at a time", async () => {
  const objects = new Map<string, Uint8Array>();
  let inFlight = 0;
  let mostInFlight = 0;
  const transport = createKeyPieceTransport(phoneKeyPieceBudget(2 * size), {
    async seal(bytes) {
      return bytes.slice();
    },
    async open(bytes) {
      return bytes;
    },
    async read(name, maxBytes) {
      mostInFlight = Math.max(mostInFlight, ++inFlight);
      await Promise.resolve();
      inFlight--;
      const bytes = objects.get(name)!;
      expect(bytes.length).toBeLessThanOrEqual(maxBytes);
      return bytes;
    },
  });

  for (const prefix of ["a", "b"]) {
    const key = [prefix.repeat(size), "x😀\uD800\uFEFF\u0000", false, 41];
    const ref = await transport.write(key, async (name, cipher) => {
      objects.set(name, cipher);
    });
    expect(ref.pieces.length).toBeGreaterThan(1);
    const resolved = await transport.read(ref, hashKey(key), [
      "string",
      "string",
      "boolean",
      "integer",
    ]);
    expect(resolved).toEqual(key);
  }
  expect(mostInFlight).toBe(1);
});

it("refuses absent, substituted, reordered and incorrectly typed key pieces", async () => {
  const objects = new Map<string, Uint8Array>();
  const transport = createKeyPieceTransport(
    { maxSealedPieceBytes: 64, maxKeyBytes: 256 },
    {
      async seal(bytes) {
        return bytes.slice();
      },
      async open(bytes) {
        return bytes;
      },
      async read(name) {
        return objects.get(name) ?? null;
      },
    },
  );
  const key = ["x".repeat(25) + "y".repeat(33), 2.5, true];
  const ref = await transport.write(key, async (name, cipher) => {
    objects.set(name, cipher);
  });
  const hash = hashKey(key);
  const types = ["string", "number", "boolean"] as const;
  expect(await transport.read(ref, hash, types)).toEqual(key);
  await expect(
    transport.read(ref, hash, ["string", "integer", "boolean"]),
  ).rejects.toThrow(/type/);
  const [first, second, ...rest] = ref.pieces;
  await expect(
    transport.read({ ...ref, pieces: [second!, first!, ...rest] }, hash, types),
  ).rejects.toThrow(/hash/);
  const name = objects.keys().next().value!;
  const held = objects.get(name)!;
  objects.delete(name);
  await expect(transport.read(ref, hash, types)).rejects.toThrow(/missing/);
  objects.set(
    name,
    held.map((byte) => byte ^ 1),
  );
  await expect(transport.read(ref, hash, types)).rejects.toThrow(/digest/);
});
