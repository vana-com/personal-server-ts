/** PCR check for the experimental image. No test roots or debug mode. */
import { verify, X509Certificate } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { linux } from "./system.js";

// SHA-256 of the DER AWS Nitro Enclaves root used by the keeper.
const ROOT = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";
const ES384 = Buffer.from("a1013822", "hex");

function requireProof(ok: unknown): asserts ok {
  if (!ok) throw new Error("invalid Nitro proof");
}

// The CBOR subset in NSM documents. Reject duplicate map
// keys, unsupported types, truncated values, deep nesting and trailing bytes.
function decode(data: Buffer): unknown {
  let pos = 0;
  function take(n: number) {
    requireProof(n >= 0 && n <= data.length - pos);
    pos += n;
    return data.subarray(pos - n, pos);
  }
  function item(depth: number): unknown {
    requireProof(depth <= 6);
    const byte = take(1)[0]!;
    if (byte === 0xf6) return null;
    const type = byte >> 5,
      arg = byte & 31;
    const indefinite = byte === 0xbf;
    requireProof(indefinite || arg <= 27);
    const n = indefinite
      ? 64
      : arg < 24
        ? arg
        : arg === 27
          ? Number(take(8).readBigUInt64BE())
          : take(1 << (arg - 24)).readUIntBE(0, 1 << (arg - 24));
    requireProof(Number.isSafeInteger(n));
    if (type === 0) return n;
    if (type === 2) return take(n);
    if (type === 3)
      return new TextDecoder("utf8", { fatal: true }).decode(take(n));
    requireProof(n <= 64);
    if (type === 4) return Array.from({ length: n }, () => item(depth + 1));
    requireProof(type === 5);
    const map = new Map<unknown, unknown>();
    while (indefinite ? data[pos] !== 0xff : map.size < n) {
      requireProof(map.size < 64);
      const key = item(depth + 1);
      requireProof(
        (typeof key === "string" || typeof key === "number") && !map.has(key),
      );
      map.set(key, item(depth + 1));
    }
    if (indefinite) pos++;
    return map;
  }
  const value = item(0);
  requireProof(pos === data.length);
  return value;
}

function cert(value: unknown) {
  requireProof(Buffer.isBuffer(value) && value.length <= 1024);
  const certificate = new X509Certificate(value);
  requireProof(certificate.raw.equals(value));
  return certificate;
}

async function verifyChain(leaf: X509Certificate, chain: X509Certificate[]) {
  const root = chain.find(
    (c) => c.fingerprint256.replaceAll(":", "").toLowerCase() === ROOT,
  );
  requireProof(root && !leaf.ca);
  // Use only the pinned root. OpenSSL checks time, constraints and signatures.
  const dir = await mkdtemp(join(tmpdir(), "nitro-proof-"));
  try {
    const trusted = join(dir, "root.pem"),
      other = join(dir, "chain.pem"),
      subject = join(dir, "leaf.pem");
    await writeFile(trusted, root.toString());
    await writeFile(subject, leaf.toString());
    await writeFile(other, chain.filter((c) => c !== root).join("\n"));
    await linux.run("openssl", [
      "verify",
      "-trusted",
      trusted,
      ...(chain.length > 1 ? ["-untrusted", other] : []),
      subject,
    ]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

export async function findPcr0(
  document: Buffer,
  challenge: Buffer,
): Promise<string> {
  requireProof(document.length <= 16384 && challenge.length === 32);
  const tuple = decode(document[0] === 0xd2 ? document.subarray(1) : document);
  requireProof(Array.isArray(tuple) && tuple.length === 4);
  const [header, unprotected, payload, signature] = tuple;
  requireProof(
    Buffer.isBuffer(header) &&
      header.equals(ES384) &&
      unprotected instanceof Map &&
      Buffer.isBuffer(payload) &&
      payload.length >= 256 &&
      Buffer.isBuffer(signature) &&
      signature.length === 96,
  );
  const claims = decode(payload);
  requireProof(claims instanceof Map);
  const leaf = cert(claims.get("certificate"));
  const bundle: unknown = claims.get("cabundle");
  requireProof(
    Array.isArray(bundle) && bundle.length >= 1 && bundle.length <= 8,
  );
  const key = leaf.publicKey;
  requireProof(key.asymmetricKeyDetails?.namedCurve === "secp384r1");
  // RFC 9052 Sig_structure = ["Signature1", protected, empty bstr, payload].
  const signed = Buffer.concat([
    Buffer.from([0x84, 0x6a]),
    Buffer.from("Signature1"),
    Buffer.from([0x44]),
    header,
    Buffer.from([0x40, 0x59, payload.length >> 8, payload.length & 255]),
    payload,
  ]);
  requireProof(
    verify("sha384", signed, { key, dsaEncoding: "ieee-p1363" }, signature),
  );
  await verifyChain(leaf, bundle.map(cert));
  const nonce: unknown = claims.get("nonce");
  requireProof(
    Buffer.isBuffer(nonce) &&
      nonce.equals(challenge) &&
      claims.get("digest") === "SHA384",
  );
  const pcrs: unknown = claims.get("pcrs");
  requireProof(pcrs instanceof Map);
  const image: unknown = pcrs.get(0);
  requireProof(
    Buffer.isBuffer(image) && image.length === 48 && image.some((b) => b !== 0),
  );
  return image.toString("hex");
}
