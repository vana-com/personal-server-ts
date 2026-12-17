// Makes handoff-v3.json from PROTOCOL.md with Node's own crypto: a second
// implementation, so a mistake in the Rust code cannot hide in its own vectors.
//
//   node generate.mjs          write the file
//   node generate.mjs --check  fail if the file differs
import * as crypto from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const FILE = new URL("handoff-v3.json", import.meta.url);
const VERSION = "handoff-v3";

const bytes = (value) =>
  typeof value === "string" ? Buffer.from(value) : Buffer.from(value);
const u32 = (n) => {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(n);
  return out;
};
const enc = (...parts) =>
  Buffer.concat(
    parts.flatMap((part) => [u32(bytes(part).length), bytes(part)]),
  );
const sha256 = (data) => crypto.createHash("sha256").update(data).digest();
const H = (...parts) => sha256(enc(...parts));
const hkdf = (ikm, info) =>
  Buffer.from(crypto.hkdfSync("sha256", ikm, Buffer.alloc(0), info, 32));
const hmac = (key, data) =>
  crypto.createHmac("sha256", key).update(data).digest();
const fill = (first) =>
  Buffer.from(Array.from({ length: 32 }, (_, i) => first + i));

// --- X25519 from raw keys
const PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI = Buffer.from("302a300506032b656e032100", "hex");
const privateKey = (raw) =>
  crypto.createPrivateKey({
    key: Buffer.concat([PKCS8, raw]),
    format: "der",
    type: "pkcs8",
  });
const publicKey = (raw) =>
  crypto.createPublicKey({
    key: Buffer.concat([SPKI, raw]),
    format: "der",
    type: "spki",
  });
const publicOf = (raw) =>
  crypto
    .createPublicKey(privateKey(raw))
    .export({ format: "der", type: "spki" })
    .subarray(-32);

// --- HPKE base mode, single shot (RFC 9180 sections 4, 5.1 and 6.1)
const u16 = (n) => Buffer.from([n >> 8, n & 255]);
const KEM_SUITE = Buffer.concat([bytes("KEM"), u16(0x20)]);
const HPKE_SUITE = Buffer.concat([bytes("HPKE"), u16(0x20), u16(1), u16(2)]);
const extract = (suite, salt, label, ikm) =>
  hmac(
    salt.length ? salt : Buffer.alloc(32),
    Buffer.concat([bytes("HPKE-v1"), suite, bytes(label), ikm]),
  );
const expand = (suite, prk, label, info, length) =>
  hmac(
    prk,
    Buffer.concat([
      u16(length),
      bytes("HPKE-v1"),
      suite,
      bytes(label),
      info,
      Buffer.from([1]),
    ]),
  ).subarray(0, length);
const NONE = Buffer.alloc(0);

function hpkeSeal(recipientPublic, ephemeralPrivate, info, plaintext) {
  const encapsulated = publicOf(ephemeralPrivate);
  const dh = crypto.diffieHellman({
    privateKey: privateKey(ephemeralPrivate),
    publicKey: publicKey(recipientPublic),
  });
  const shared = expand(
    KEM_SUITE,
    extract(KEM_SUITE, NONE, "eae_prk", dh),
    "shared_secret",
    Buffer.concat([encapsulated, recipientPublic]),
    32,
  );
  const context = Buffer.concat([
    Buffer.from([0]),
    extract(HPKE_SUITE, NONE, "psk_id_hash", NONE),
    extract(HPKE_SUITE, NONE, "info_hash", info),
  ]);
  const secret = extract(HPKE_SUITE, shared, "secret", NONE);
  const key = expand(HPKE_SUITE, secret, "key", context, 32);
  const nonce = expand(HPKE_SUITE, secret, "base_nonce", context, 12);
  return Buffer.concat([encapsulated, gcm(key, nonce, plaintext)]);
}

function gcm(key, nonce, plaintext) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  return Buffer.concat([
    cipher.update(plaintext),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
}

function record(key, counter, plaintext) {
  const number = Buffer.alloc(8);
  number.writeBigUInt64BE(BigInt(counter));
  return Buffer.concat([
    number,
    gcm(key, Buffer.concat([Buffer.alloc(4), number]), bytes(plaintext)),
  ]);
}

// --- one handoff with fixed "random" values; the documents are placeholders
const input = {
  assignment: fill(0x00),
  nonceF: fill(0x20),
  nonceS: fill(0x40),
  personPrivateKey: fill(0x60),
  frontPrivateKey: fill(0x80),
  a: fill(0xa0),
  b: fill(0xc0),
  ephemeralForA: fill(0x11),
  ephemeralForB: fill(0x31),
  docS: bytes("placeholder for the person sandbox's document"),
  docF: bytes("placeholder for the front door's document"),
};
const pkS = publicOf(input.personPrivateKey);
const pkF = publicOf(input.frontPrivateKey);

const t1Parts = [VERSION, "sandbox", input.assignment, input.nonceF];
const t1 = H(...t1Parts);
const t2Parts = [
  VERSION,
  "front",
  input.assignment,
  input.nonceF,
  input.nonceS,
  pkS,
  sha256(input.docS),
];
const t2 = H(...t2Parts);
const trParts = [t2, sha256(input.docF)];
const tr = H(...trParts);

const extended = (data) =>
  crypto
    .createHash("sha384")
    .update(Buffer.concat([Buffer.alloc(48), bytes(data)]))
    .digest();

const streams = [
  ["requests", "sb->fd", ["confirm", "ready", "from the person"]],
  ["requests", "fd->sb", ['{"v":1}', "from the front door"]],
  ["callbacks", "fd->sb", ["link", "from the front door"]],
  ["callbacks", "sb->fd", ["link-ok", "from the person"]],
].map(([label, direction, plaintexts]) => {
  const info = enc(VERSION, label, direction);
  const key = hkdf(Buffer.concat([input.a, input.b, tr]), info);
  return {
    label,
    direction,
    info,
    key,
    records: plaintexts.map((plaintext, counter) => ({
      counter,
      plaintext,
      record: record(key, counter, plaintext),
    })),
  };
});
const confirm = streams[0].records[0].record;
const sealedA = hpkeSeal(pkS, input.ephemeralForA, tr, input.a);
const sealedB = hpkeSeal(pkF, input.ephemeralForB, tr, input.b);

const vectors = {
  version: VERSION,
  input,
  pcr: {
    assignment: extended(input.assignment),
    front: extended("front"),
    user: extended("user"),
  },
  personPublicKey: pkS,
  frontPublicKey: pkF,
  t1: { encoded: enc(...t1Parts), hash: t1 },
  t2: { encoded: enc(...t2Parts), hash: t2 },
  tr: { encoded: enc(...trParts), hash: tr },
  sealedA,
  sealedB,
  payloads: {
    d2: Buffer.concat([input.nonceS, input.docS]),
    f2: Buffer.concat([u32(input.docF.length), input.docF, sealedA]),
    c2: Buffer.concat([u32(sealedB.length), sealedB, confirm]),
  },
  streams,
};

// Buffers reach the replacer as { type: "Buffer", data }; write them as hex.
const text =
  JSON.stringify(
    vectors,
    (_, value) =>
      value?.type === "Buffer"
        ? Buffer.from(value.data).toString("hex")
        : value,
    2,
  ) + "\n";

if (process.argv.includes("--check")) {
  if (readFileSync(FILE, "utf8") !== text) {
    console.error("handoff-v3.json differs from generate.mjs");
    process.exit(1);
  }
} else {
  writeFileSync(FILE, text);
}
