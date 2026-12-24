import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import {
  isKeyPieces,
  keyPieceName,
  type KeyFieldType,
  type LogKey,
  type LogKeyPieces,
  type LogEntry,
  type LogUpsertByRef,
  type LogStreamMeta,
  type WireEntry,
  type WireKey,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { readCustodyObject } from "./log-custody.js";
import type { LocalReadDeps } from "./deps.js";
import { SPOOL_CHUNK } from "./log-spool.js";
import { streamSealedBytes } from "../stream-sync/stream-aead.js";

export interface KeyPieceBudget {
  readonly maxSealedPieceBytes: number;
  /** Canonical tuple admission, including JSON escaping and delimiters. */
  readonly maxKeyBytes: number;
}

export function phoneKeyPieceBudget(maxKeyBytes: number): KeyPieceBudget {
  // The phone driver has a 4 MiB JSON frame and the spool writes one 1 MiB
  // binary row per request (base64 expands this to < 1.34 MiB, with the rest
  // for the SQL envelope). Keep a sealed piece within one spool row. AEAD
  // framing and tags are deducted when deriving the clear piece size below.
  return { maxSealedPieceBytes: SPOOL_CHUNK, maxKeyBytes };
}

// The bridge sends each stage piece within a frame and caps a request's
// staged values at 64 MiB. Reserve half for the accompanying record body.
const PHONE_STAGED_REQUEST_BYTES = 64 * SPOOL_CHUNK;
export const DEFAULT_KEY_PIECE_BUDGET = phoneKeyPieceBudget(
  PHONE_STAGED_REQUEST_BYTES / 2,
);

export interface KeyPieceReadIO {
  /** Bytes a sealed piece carries beside the STREAM ciphertext. Default 0. */
  readonly frameBytes?: number;
  open(sealed: Uint8Array): Promise<Uint8Array>;
  /** The port bounds download bytes at the transport, before buffering. */
  read(name: string, maxBytes: number): Promise<Uint8Array | null>;
}

const encoder = new TextEncoder();
export const sha256Hex = (bytes: Uint8Array) => bytesToHex(sha256(bytes));

/** Canonical JSON for a tuple of scalars, encoded with bounded string slices. */
export function* keyBytes(
  key: LogKey,
  pieceBytes: number,
): Generator<Uint8Array> {
  // One UTF-16 code unit produces at most six bytes when JSON escapes it.
  // A cut may move by one code unit to keep a surrogate pair together.
  const stringUnits = Math.max(2, Math.floor(pieceBytes / 6) - 1);
  const quote = encoder.encode('"');
  yield encoder.encode("[");
  for (const [index, value] of key.entries()) {
    if (index > 0) yield encoder.encode(",");
    if (typeof value !== "string") {
      yield encoder.encode(JSON.stringify(value));
      continue;
    }
    yield quote;
    for (let at = 0; at < value.length;) {
      let end = Math.min(value.length, at + stringUnits);
      const high = value.charCodeAt(end - 1);
      const low = value.charCodeAt(end);
      if (high >= 0xd800 && high <= 0xdbff && low >= 0xdc00 && low <= 0xdfff)
        end++;
      yield encoder.encode(JSON.stringify(value.slice(at, end)).slice(1, -1));
      at = end;
    }
    yield quote;
  }
  yield encoder.encode("]");
}

function clearLimit(sealedLimit: number): number {
  let low = 0;
  let high = sealedLimit;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (streamSealedBytes(mid) > sealedLimit) high = mid - 1;
    else low = mid;
  }
  return low;
}

function scalarMatches(value: unknown, expected: KeyFieldType | null): boolean {
  if (typeof value === "string" || typeof value === "boolean")
    return expected === null || typeof value === expected;
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    (expected === null ||
      expected === "number" ||
      (expected === "integer" && Number.isInteger(value)))
  );
}

/** Clear bytes one piece may hold on a host with this budget. */
export function clearPieceBytes(
  budget: KeyPieceBudget,
  frameBytes = 0,
): number {
  if (
    !Number.isSafeInteger(budget.maxSealedPieceBytes) ||
    !Number.isSafeInteger(budget.maxKeyBytes) ||
    budget.maxKeyBytes <= 0
  )
    throw new RangeError("invalid key piece budget");
  const pieceBytes = clearLimit(budget.maxSealedPieceBytes - frameBytes);
  if (pieceBytes <= 0) throw new RangeError("invalid key piece budget");
  return pieceBytes;
}

export function createKeyPieceReader(
  budget: KeyPieceBudget,
  io: KeyPieceReadIO,
) {
  const frameBytes = io.frameBytes ?? 0;
  const pieceBytes = clearPieceBytes(budget, frameBytes);
  // This also bounds the number of storage requests a locator can claim.
  const maxPieces = Math.ceil(budget.maxKeyBytes / pieceBytes);

  return {
    async read(
      ref: LogKeyPieces,
      pkHash: string,
      types: readonly (KeyFieldType | null)[],
    ): Promise<LogKey> {
      if (
        !Number.isSafeInteger(ref.bytes) ||
        ref.bytes < 1 ||
        ref.bytes > budget.maxKeyBytes ||
        !Number.isSafeInteger(ref.pieceBytes) ||
        ref.pieceBytes < 1 ||
        ref.pieceBytes > pieceBytes ||
        ref.pieces.length !== Math.ceil(ref.bytes / ref.pieceBytes) ||
        ref.pieces.length > maxPieces
      )
        throw new Error("invalid typed key length or piece count");
      const hash = sha256.create();
      const decoder = new TextDecoder("utf-8", {
        fatal: true,
        ignoreBOM: true,
      });
      // The SQL apply boundary consumes one complete typed tuple. Ciphertext
      // and clear piece reads are sequential and bounded independently of that
      // materialization. The caller must finish with this key before reading another.
      let json = "";
      let remaining = ref.bytes;
      for (const [digest, bytes] of ref.pieces) {
        if (
          bytes !== Math.min(ref.pieceBytes, remaining) ||
          !/^[a-f0-9]{64}$/.test(digest)
        )
          throw new Error("invalid ordered key piece length or digest");
        const sealedBytes = frameBytes + streamSealedBytes(bytes);
        const cipher = await io.read(keyPieceName(digest), sealedBytes);
        if (!cipher) throw new Error("missing typed key piece");
        if (cipher.length > sealedBytes || sha256Hex(cipher) !== digest)
          throw new Error("invalid typed key piece digest");
        const clear = await io.open(cipher);
        if (clear.length !== bytes)
          throw new Error("incorrect clear key piece length");
        hash.update(clear);
        json += decoder.decode(clear, { stream: true });
        remaining -= bytes;
      }
      json += decoder.decode();
      if (remaining !== 0 || bytesToHex(hash.digest()) !== pkHash)
        throw new Error("invalid full typed key hash");
      const key: unknown = JSON.parse(json);
      if (
        !Array.isArray(key) ||
        types.length === 0 ||
        key.length !== types.length ||
        !types.every((type, index) => scalarMatches(key[index], type))
      )
        throw new Error("invalid primary key arity or type");
      const canonical = sha256.create();
      for (const fragment of keyBytes(key, pieceBytes))
        canonical.update(fragment);
      if (bytesToHex(canonical.digest()) !== pkHash)
        throw new Error("typed key is not canonical JSON");
      return key as LogKey;
    },
  };
}

type KeyPieceReadDeps = Pick<
  LocalReadDeps,
  "blobs" | "keys" | "keyPieceBudget" | "replication"
>;

function boundedReads(deps: KeyPieceReadDeps) {
  const { getBounded } = deps.blobs;
  const { decryptPart } = deps.keys;
  if ((!getBounded && !deps.replication?.custody) || !decryptPart)
    throw new Error("key pieces require bounded STREAM object reads");
  return { getBounded, decryptPart };
}

/** Refuses a host that could not read back the pieces it writes. */
export function assertBoundedKeyReads(deps: KeyPieceReadDeps): void {
  boundedReads(deps);
}

export function connectionKeyReadIO(
  deps: KeyPieceReadDeps,
  scope: string,
): KeyPieceReadIO {
  return {
    frameBytes: deps.keys.partFrameBytes,
    open: (cipher) =>
      boundedReads(deps).decryptPart.call(deps.keys, scope, cipher),
    read: (name, maxBytes) => {
      if (deps.replication?.custody)
        return readCustodyObject(deps, scope, {
          cipherSha256: `0x${name.slice(2)}`,
          sizeBytes: maxBytes,
        });
      return boundedReads(deps).getBounded!.call(
        deps.blobs,
        `${scope}/${name}`,
        { limit: () => maxBytes, took: () => undefined },
      );
    },
  };
}

export function logKeyReader(
  deps: KeyPieceReadDeps,
  scope: string,
  streams: readonly LogStreamMeta[],
) {
  const pieces =
    deps.keyPieceBudget &&
    createKeyPieceReader(deps.keyPieceBudget, connectionKeyReadIO(deps, scope));
  const types = new Map(
    streams.map((meta) => [
      meta.stream,
      meta.keyTypes ?? meta.primaryKey.map(() => null),
    ]),
  );
  return async (
    stream: string,
    pkHash: string,
    key: WireKey,
  ): Promise<LogKey> => {
    if (!isKeyPieces(key)) return key;
    if (!pieces)
      throw new Error("large typed keys are unavailable on this host");
    return pieces.read(key, pkHash, types.get(stream) ?? []);
  };
}

export async function resolveFoldKey(
  read: ReturnType<typeof logKeyReader>,
  entry: WireEntry,
): Promise<LogEntry | LogUpsertByRef> {
  if (entry.kind === "delete" || entry.kind === "omitted")
    return { ...entry, key: await read(entry.stream, entry.pkHash, entry.key) };
  if (entry.kind === "upsert-ref" && entry.keyRef)
    await read(entry.stream, entry.pkHash, entry.keyRef);
  return entry;
}
