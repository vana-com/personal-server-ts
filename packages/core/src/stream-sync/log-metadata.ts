import {
  canonicalJson,
  type WireOperation,
  type WireEntry,
  type SnapshotPartRef,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import { nobleStreamCrypto, type StreamCryptoPort } from "./crypto-port.js";

export interface RunStampDeclaration {
  readonly maxRunStamp: number;
  readonly runStampsDigest: `0x${string}`;
}
/** Encrypted declaration; ciphertext size is measured outside the envelope. */
export interface StreamLogDeclaration extends RunStampDeclaration {
  readonly v: 2;
  readonly scope: string;
  readonly collectedAt: string;
}
export type CiphertextLogMetadata = Omit<StreamLogDeclaration, "v"> & {
  readonly v: 3;
  readonly cipherSha256: `0x${string}`;
  readonly sizeBytes: number;
};

export type StreamLogMetadata =
  | (StreamLogDeclaration & { readonly sizeBytes: number })
  | CiphertextLogMetadata;

export const ciphertextSha256 = (bytes: Uint8Array): `0x${string}` =>
  `0x${bytesToHex(sha256(bytes))}`;

export function ciphertextLogMetadata(
  value: unknown,
  scope: string,
): CiphertextLogMetadata | undefined {
  if (
    value === null ||
    typeof value !== "object" ||
    !("v" in value) ||
    value.v !== 3
  )
    return undefined;
  const m = value as Partial<CiphertextLogMetadata>;
  if (
    Object.keys(m).sort().join(",") !==
      "cipherSha256,collectedAt,maxRunStamp,runStampsDigest,scope,sizeBytes,v" ||
    m.scope !== scope ||
    typeof m.cipherSha256 !== "string" ||
    !/^0x[0-9a-f]{64}$/.test(m.cipherSha256) ||
    !Number.isSafeInteger(m.sizeBytes) ||
    m.sizeBytes! <= 0 ||
    typeof m.collectedAt !== "string" ||
    !Number.isFinite(Date.parse(m.collectedAt)) ||
    !Number.isSafeInteger(m.maxRunStamp) ||
    m.maxRunStamp! < 0 ||
    typeof m.runStampsDigest !== "string" ||
    !/^0x[0-9a-f]{64}$/.test(m.runStampsDigest)
  )
    throw new Error("invalid ciphertext log metadata");
  return m as CiphertextLogMetadata;
}

export function streamLogRunStamps(
  operations: readonly (WireOperation | WireEntry)[],
): number[] {
  const stamps = new Set<number>();
  for (const op of operations) {
    stamps.add(op.kind === "complete" ? op.cutoff.o : op.stamp.o);
    if (
      (op.kind === "upsert" || op.kind === "upsert-ref") &&
      op.firstSeen !== null
    )
      stamps.add(op.firstSeen);
  }
  return [...stamps].sort((a, b) => a - b);
}
function hashJson(value: unknown, port?: StreamCryptoPort): `0x${string}` {
  const digest = (port ?? nobleStreamCrypto).keccak256(
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `0x${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}
/** Digest only the entries physically in this object, in numeric set order. */
export function streamLogRunStampsDigest(
  stamps: readonly number[],
  port?: StreamCryptoPort,
): `0x${string}` {
  if (stamps.some((stamp) => !Number.isSafeInteger(stamp) || stamp < 0))
    throw new Error("invalid run stamp");
  return hashJson(
    [...new Set(stamps)].sort((a, b) => a - b),
    port,
  );
}
export async function streamLogMetadataHash(
  metadata: StreamLogMetadata,
  port?: StreamCryptoPort,
): Promise<`0x${string}`> {
  return hashJson(metadata, port);
}
export function snapshotPartDeclaration(
  ref: SnapshotPartRef,
): RunStampDeclaration | undefined {
  if (ref.maxRunStamp === undefined && ref.runStampsDigest === undefined)
    return undefined;
  if (
    !Number.isSafeInteger(ref.maxRunStamp) ||
    ref.maxRunStamp! < 0 ||
    typeof ref.runStampsDigest !== "string" ||
    !/^0x[0-9a-f]{64}$/.test(ref.runStampsDigest)
  )
    throw new Error("invalid snapshot ref declaration");
  return {
    maxRunStamp: ref.maxRunStamp!,
    runStampsDigest: ref.runStampsDigest,
  };
}
export function assertStreamLogDeclaration(
  declaration: unknown,
  scope: string,
  operations: readonly (WireOperation | WireEntry)[],
  copiedMax = 0,
  port?: StreamCryptoPort,
): asserts declaration is StreamLogDeclaration {
  const m = declaration as Partial<StreamLogDeclaration> | null;
  if (
    !m ||
    typeof m !== "object" ||
    Array.isArray(m) ||
    Object.keys(m).sort().join(",") !==
      "collectedAt,maxRunStamp,runStampsDigest,scope,v" ||
    m.v !== 2 ||
    m.scope !== scope ||
    typeof m.collectedAt !== "string" ||
    !Number.isFinite(Date.parse(m.collectedAt)) ||
    !Number.isSafeInteger(m.maxRunStamp) ||
    m.maxRunStamp! < 0 ||
    typeof m.runStampsDigest !== "string" ||
    !/^0x[0-9a-f]{64}$/.test(m.runStampsDigest)
  )
    throw new Error("invalid stream-log declaration");
  const stamps = streamLogRunStamps(operations);
  if (
    streamLogRunStampsDigest(stamps, port) !== m.runStampsDigest ||
    Math.max(stamps.at(-1) ?? 0, copiedMax) !== m.maxRunStamp
  )
    throw new Error("stream-log declaration differs from payload stamps");
}
