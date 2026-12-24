// The write half of `log-key-pieces.ts`: sizes a typed key, and seals one that
// is too large to travel inline.
import {
  isKeyPieces,
  keyPieceName,
  type LogKey,
  type LogKeyPieces,
  type WireEntry,
  type WireKey,
  type WireOperation,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type { LocalSyncDeps } from "./deps.js";
import {
  assertBoundedKeyReads,
  clearPieceBytes,
  connectionKeyReadIO,
  createKeyPieceReader,
  keyBytes,
  sha256Hex,
  type KeyPieceBudget,
  type KeyPieceReadIO,
} from "./log-key-pieces.js";

interface KeyPieceIO extends KeyPieceReadIO {
  seal(clear: Uint8Array): Promise<Uint8Array>;
}

export function createKeyPieceTransport(
  budget: KeyPieceBudget,
  io: KeyPieceIO,
) {
  const pieceBytes = clearPieceBytes(budget, io.frameBytes);

  return {
    ...createKeyPieceReader(budget, io),
    encodedSize(key: LogKey): number {
      if (
        key.reduce<number>(
          (n, value) =>
            n + (typeof value === "string" ? 6 * value.length + 3 : 26),
          2,
        ) <= pieceBytes
      )
        return JSON.stringify(key).length;
      let bytes = 0;
      for (const fragment of keyBytes(key, pieceBytes))
        bytes += fragment.length;
      if (bytes <= pieceBytes) return bytes;
      const envelope = JSON.stringify({ bytes, pieceBytes, pieces: [] }).length;
      const entry = JSON.stringify(["0".repeat(64), pieceBytes]).length;
      return envelope + Math.ceil(bytes / pieceBytes) * (entry + 1);
    },
    needsPieces(key: LogKey): boolean {
      // Every code unit encodes to at most six bytes. Skip byte counting
      // for the common small keys and use the same encoder near the limit.
      if (
        key.reduce<number>(
          (n, value) =>
            n + (typeof value === "string" ? 6 * value.length + 3 : 26),
          2,
        ) <= pieceBytes
      )
        return false;
      let bytes = 0;
      for (const fragment of keyBytes(key, pieceBytes)) {
        bytes += fragment.length;
        if (bytes > pieceBytes) return true;
      }
      return false;
    },
    async write(
      key: LogKey,
      put: (name: string, cipher: Uint8Array) => Promise<void>,
    ): Promise<LogKeyPieces> {
      const pieces: [string, number][] = [];
      const clear = new Uint8Array(pieceBytes);
      let bytes = 0;
      let used = 0;
      const flush = async () => {
        const cipher = await io.seal(clear.subarray(0, used));
        if (cipher.length > budget.maxSealedPieceBytes)
          throw new Error("sealed key piece exceeds the host limit");
        const hash = sha256Hex(cipher);
        await put(keyPieceName(hash), cipher);
        pieces.push([hash, used]);
        used = 0;
      };
      for (const fragment of keyBytes(key, pieceBytes)) {
        bytes += fragment.length;
        if (bytes > budget.maxKeyBytes)
          throw new Error("typed key exceeds the host limit");
        for (let at = 0; at < fragment.length;) {
          const count = Math.min(pieceBytes - used, fragment.length - at);
          clear.set(fragment.subarray(at, at + count), used);
          at += count;
          used += count;
          if (used === pieceBytes) await flush();
        }
      }
      if (used > 0) await flush();
      return { bytes, pieceBytes, pieces };
    },
  };
}

type KeyPieceDeps = Pick<
  LocalSyncDeps,
  "blobs" | "keys" | "keyPieceBudget" | "replication"
>;

export function connectionKeyPieces(deps: KeyPieceDeps, scope: string) {
  if (!deps.keyPieceBudget) return undefined;
  return createKeyPieceTransport(deps.keyPieceBudget, {
    ...connectionKeyReadIO(deps, scope),
    seal: (clear) => {
      assertBoundedKeyReads(deps);
      if (!deps.keys.encryptPart)
        throw new Error("this host cannot write key pieces");
      return deps.keys.encryptPart(scope, clear);
    },
  });
}

export function spillLogKeys(
  deps: KeyPieceDeps,
  scope: string,
  operations: readonly WireOperation[],
  put: (name: string, cipher: Uint8Array) => Promise<void>,
): Promise<WireOperation[]>;
export function spillLogKeys(
  deps: KeyPieceDeps,
  scope: string,
  operations: readonly WireEntry[],
  put: (name: string, cipher: Uint8Array) => Promise<void>,
): Promise<WireEntry[]>;
export async function spillLogKeys(
  deps: KeyPieceDeps,
  scope: string,
  operations: readonly (WireOperation | WireEntry)[],
  put: (name: string, cipher: Uint8Array) => Promise<void>,
): Promise<(WireOperation | WireEntry)[]> {
  const transport = connectionKeyPieces(deps, scope);
  if (!transport) return [...operations];
  const spill = async (key: WireKey) =>
    !isKeyPieces(key) && transport.needsPieces(key)
      ? transport.write(key, put)
      : key;
  const result: (WireOperation | WireEntry)[] = [];
  for (const op of operations) {
    if (op.kind === "delete" || op.kind === "omitted")
      result.push({ ...op, key: await spill(op.key) });
    else if (op.kind === "complete") {
      const omitted: (typeof op.omitted)[number][] = [];
      for (const entry of op.omitted)
        omitted.push({ ...entry, key: await spill(entry.key) });
      result.push({ ...op, omitted });
    } else result.push(op);
  }
  return result;
}
