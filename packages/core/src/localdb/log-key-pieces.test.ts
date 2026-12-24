import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import { canonicalJson } from "@opendatalabs/personal-server-ts-stream-sync";
import { createKeyring } from "@opendatalabs/vana-sdk/browser";
import { expect, it } from "vitest";
import { createStreamSyncKeyPorts } from "../stream-sync/crypto.js";
import type { CiphertextReference } from "../stream-sync/lifetime-custody.js";
import type { LocalReadDeps } from "./deps.js";
import {
  connectionKeyPieces,
  createKeyPieceTransport,
} from "./log-key-piece-writer.js";
import { phoneKeyPieceBudget } from "./log-key-pieces.js";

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

const ownerKeys = {
  "the signature": createKeyring({
    // Anvil account #0 over "vana-master-key-v1".
    legacyMasterSig:
      "0x1f5c9b3bafc291e8ea7aa4e0c5700a109e68aa2431fdbea08b49f9bf91b5c7db2aaa192de5cdf866e5f9f5f39502a66bd696a1399a537eac8ffb826c00e4e1d51b",
    streamRoot: "legacy-v1",
  }),
  "a data root key": createKeyring({
    drk: new Uint8Array(32).fill(9),
    streamRoot: "drk",
  }),
};

it.each(Object.entries(ownerKeys))(
  "reads back a large key from custody that checks the exact size, for an owner rooted in %s",
  async (_, keyring) => {
    const keys = createStreamSyncKeyPorts(keyring);
    const objects = new Map<string, Uint8Array>();
    const pieces = connectionKeyPieces(
      {
        keys,
        keyPieceBudget: { maxSealedPieceBytes: 512, maxKeyBytes: 4096 },
        blobs: {} as LocalReadDeps["blobs"],
        replication: {
          custody: () => ({
            get: async ({ cipherSha256 }: CiphertextReference) =>
              objects.get(`~${cipherSha256.slice(2)}`) ?? null,
          }),
        } as unknown as LocalReadDeps["replication"],
      },
      "source.~log",
    )!;
    const key = ["k".repeat(2000)];
    const ref = await pieces.write(key, async (name, cipher) => {
      expect(cipher.length).toBeLessThanOrEqual(512);
      objects.set(`~${name.slice(2)}`, cipher);
    });
    expect(ref.pieces.length).toBeGreaterThan(1);
    expect(await pieces.read(ref, hashKey(key), ["string"])).toEqual(key);
  },
);
