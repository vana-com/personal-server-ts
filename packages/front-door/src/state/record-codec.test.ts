import { createCipheriv } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createRecordCodec, UnreadableRecordError } from "./record-codec.js";

const key = new Uint8Array(32).fill(7);
const codec = createRecordCodec({ key, table: "sign-ins" });
const record = { pk: "C#1", sk: "conn", rev: 3, value: { secret: "marker" } };

describe("state record codec", () => {
  it("writes version 1, nonce, then AES-256-GCM over the length-prefixed place", () => {
    const { body } = codec.seal(record);
    const nonce = body.subarray(1, 13);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(
      Buffer.from(
        "00000008" +
          Buffer.from("sign-ins").toString("hex") +
          "00000003" +
          Buffer.from("C#1").toString("hex") +
          "00000004" +
          Buffer.from("conn").toString("hex") +
          "00000008" +
          "0000000000000003",
        "hex",
      ),
    );
    const expected = Buffer.concat([
      Buffer.of(1),
      nonce,
      cipher.update('{"secret":"marker"}'),
      cipher.final(),
      cipher.getAuthTag(),
    ]);
    expect(Buffer.from(body)).toEqual(expected);
    expect(Buffer.from(body).includes("marker")).toBe(false);
  });

  it("opens a record only where and as it was written", () => {
    const item = codec.seal({ ...record, ttl: 99 });
    expect(codec.open(item)).toEqual(record.value);
    // Not authenticated, so nothing may rely on it.
    expect(codec.open({ ...item, ttl: 1 })).toEqual(record.value);

    const flipped = (index: number) => {
      const body = Uint8Array.from(item.body);
      body[index]! ^= 1;
      return { ...item, body };
    };
    const refused = [
      { ...item, pk: "C#2" },
      { ...item, sk: "auth" },
      { ...item, rev: 2 },
      { ...item, rev: 4 },
      // The same characters, cut at another place.
      { ...item, pk: "C#1c", sk: "onn" },
      { ...item, body: new Uint8Array() },
      { ...item, body: item.body.subarray(0, 20) },
      { ...item, body: item.body.subarray(0, -1) },
      ...Array.from(item.body.keys(), flipped),
    ];
    for (const changed of refused)
      expect(() => codec.open(changed)).toThrow(UnreadableRecordError);
    for (const other of [
      createRecordCodec({ key, table: "other" }),
      createRecordCodec({ key: new Uint8Array(32), table: "sign-ins" }),
    ])
      expect(() => other.open(item)).toThrow(UnreadableRecordError);
  });

  it("never repeats a nonce, not even for the same record", () => {
    const nonces = Array.from({ length: 20_000 }, () =>
      Buffer.from(codec.seal(record).body.subarray(1, 13)).toString("hex"),
    );
    expect(new Set(nonces).size).toBe(nonces.length);
  });

  it("refuses a key that is not 32 bytes", () => {
    expect(() =>
      createRecordCodec({ key: new Uint8Array(16), table: "t" }),
    ).toThrow();
  });
});
