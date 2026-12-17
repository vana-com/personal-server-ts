import { createHash, hkdfSync } from "node:crypto";

export type Part = string | Uint8Array;

/**
 * How parts are joined before a key derivation: each part is
 * `u32 big-endian length || bytes`, a string as UTF-8. See vectors/README.md.
 */
export function encodeParts(...parts: Part[]): Uint8Array {
  return Buffer.concat(
    parts.flatMap((part) => {
      const bytes = Buffer.from(part);
      const length = Buffer.alloc(4);
      length.writeUInt32BE(bytes.length);
      return [length, bytes];
    }),
  );
}

export function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

/** HKDF-SHA256, empty salt, 32 bytes out, `info` being the encoded parts. */
export function hkdf32(ikm: Uint8Array, ...info: Part[]): Uint8Array {
  return new Uint8Array(
    hkdfSync("sha256", ikm, new Uint8Array(0), encodeParts(...info), 32),
  );
}
