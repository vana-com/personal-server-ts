import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { copyKey } from "./sign-in-keys.js";
import type { Item, Key } from "./state-table.js";

const VERSION = 1;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const CIPHER = "aes-256-gcm";

/** The record was moved, altered, given another revision, or is not ours. */
export class UnreadableRecordError extends Error {
  override readonly name = "UnreadableRecordError";
  constructor() {
    super("A state record could not be read");
  }
}

export interface RecordCodec {
  /** Encrypts with a fresh random nonce every time. */
  seal(record: Key & { rev: number; ttl?: number; value: unknown }): Item;
  /** Throws `UnreadableRecordError`. */
  open(item: Item): unknown;
}

/**
 * A record's body: version byte, 12 random bytes, AES-256-GCM ciphertext and
 * tag. The additional data is table, pk, sk and rev, each after its length as
 * a big-endian u32, with rev as a big-endian u64. So a record opens only in
 * the table, at the key and with the revision it was written for.
 *
 * This does NOT detect an old record put back whole, revision included. Only
 * raising the sign-in era after a restore protects against that; see
 * sign-in-era.ts.
 */
export function createRecordCodec(options: {
  key: Uint8Array;
  table: string;
}): RecordCodec {
  const key = copyKey(options.key);
  const additionalData = ({ pk, sk, rev }: Key & { rev: number }) => {
    const revision = Buffer.alloc(8);
    revision.writeBigUInt64BE(BigInt(rev));
    return lengthPrefixed(options.table, pk, sk, revision);
  };

  return {
    seal({ value, ...item }) {
      const nonce = randomBytes(NONCE_BYTES);
      const cipher = createCipheriv(CIPHER, key, nonce);
      cipher.setAAD(additionalData(item));
      const body = Buffer.concat([
        Buffer.of(VERSION),
        nonce,
        cipher.update(JSON.stringify(value), "utf8"),
        cipher.final(),
        cipher.getAuthTag(),
      ]);
      return { ...item, body: Uint8Array.from(body) };
    },

    open(item) {
      const body = Buffer.from(item.body);
      const start = 1 + NONCE_BYTES;
      if (body[0] !== VERSION || body.length < start + TAG_BYTES)
        throw new UnreadableRecordError();
      try {
        const decipher = createDecipheriv(CIPHER, key, body.subarray(1, start));
        decipher.setAAD(additionalData(item));
        decipher.setAuthTag(body.subarray(-TAG_BYTES));
        const plaintext = Buffer.concat([
          decipher.update(body.subarray(start, -TAG_BYTES)),
          decipher.final(),
        ]);
        return JSON.parse(plaintext.toString("utf8"));
      } catch {
        // The cause could quote what it failed to parse.
        throw new UnreadableRecordError();
      }
    },
  };
}

/** Each part after its length as a big-endian u32, so parts cannot run together. */
export function lengthPrefixed(...parts: (string | Uint8Array)[]): Buffer {
  return Buffer.concat(
    parts.flatMap((part) => {
      const bytes = typeof part === "string" ? Buffer.from(part) : part;
      const length = Buffer.alloc(4);
      length.writeUInt32BE(bytes.length);
      return [length, bytes];
    }),
  );
}
