/**
 * The room downloaded files have on a server that holds them in memory. Sizes
 * count the bytes storage holds, as the limits of the hosted stream reader do,
 * and for files of an earlier server the bytes of the local copy.
 */
import { CompressedDataPacket, decrypt, readMessage } from "openpgp";
import type { DataStoragePort } from "../../ports/index.js";
import type { StorageAdapter } from "../../storage/adapters/interface.js";
import type { IndexEntry } from "../../storage/index/types.js";
import { downloadBudget } from "../../stream-sync/blobs.js";
import { BlobOverLimitError } from "../../stream-sync/ports.js";

export interface FileLimits {
  /** The most one file may take. */
  readonly maxFileBytes: number;
  /** The most all files may take together, with those still arriving. */
  readonly maxTotalBytes: number;
}

/** Why a file was not loaded, beside what can go wrong without limits. */
export class FileRefusedError extends Error {
  constructor(
    /**
     * `too_large`: the file never fits. `invalid_data`: it is compressed, so
     * its size does not say what it takes. `over_budget`: it does not fit
     * beside the other files of its call. `loading`: not while other calls
     * load theirs.
     */
    readonly reason: "too_large" | "invalid_data" | "over_budget" | "loading",
  ) {
    super(`the file was refused (${reason})`);
    this.name = "FileRefusedError";
  }
}

type VersionRefusal = "too_large" | "invalid_data";

interface FileVersion {
  readonly id: string;
  readonly expectedVersion: string;
}

/** A call that reads its files after it loaded them. */
interface Hold {
  readonly done: AbortSignal;
  readonly until: number;
}

/** More than any call takes, for one that never says that it is done. */
const HOLD_LIMIT_MS = 180_000;
const isHeld = ({ done, until }: Hold) => !done.aborted && Date.now() < until;

interface RoomFile {
  bytes: number;
  /** A load works on it, so it cannot make room. */
  isLoading: boolean;
  /** By the calls that may still read it, so it cannot make room either. */
  holds: Hold[];
  /** The local copy, once there is one. */
  local?: IndexEntry;
  /** The local copy is from before this room, so it passed no limit. */
  isLeftover?: boolean;
  /** Set while it is being removed. Never rejects. */
  removal?: Promise<void>;
}

/** One file, while one load works on it. */
export interface FileInRoom {
  download(storage: StorageAdapter, url: string): Promise<Uint8Array>;
  /** The local copy stays, until no call holds it and its room is needed. */
  keep(local: IndexEntry): void;
  end(): void;
}

/** The files of one call, which do not make room for one another. */
export interface CallFiles {
  /**
   * Waits while another call removes the same file, and removes a copy that
   * passed no limit. Rejects if that one cannot be removed.
   */
  begin(file: FileVersion): Promise<FileInRoom>;
  /** Why this version can never be loaded, if that is known. */
  refusalOf(file: FileVersion): VersionRefusal | undefined;
  /** Keeps the newest refused version of each file, and no other. */
  refuse(file: FileVersion, reason: VersionRefusal): void;
  /** For a file that was deleted. */
  forget(id: string): void;
}

export interface FileRoom {
  /**
   * Once `signal` aborts, the call removes and downloads nothing more. Its
   * files are held until `done` aborts. Absent: only while they load.
   */
  forCall(signal: AbortSignal, done?: AbortSignal): CallFiles;
  /** For an account that reads no files any more. */
  forgetRefusals(): void;
}

type LocalFiles = Pick<
  DataStoragePort,
  "listScopes" | "listVersions" | "findEntry" | "deleteVersion"
>;

const keyOf = (id: string, version: string | number) => `${id}@${version}`;

export function createFileRoom(
  limits: FileLimits,
  storage: LocalFiles,
): FileRoom {
  const { maxTotalBytes } = limits;
  const maxFileBytes = Math.min(limits.maxFileBytes, maxTotalBytes);
  /** By id and version, the one used longest ago first. */
  const files = new Map<string, RoomFile>();
  /** By id. */
  const refusals = new Map<
    string,
    { readonly version: string; readonly reason: VersionRefusal }
  >();
  for (const { scope } of storage.listScopes({}).scopes)
    for (const local of storage.listVersions(scope, {}))
      if (local.dataPointId !== null)
        files.set(keyOf(local.dataPointId, local.version), {
          bytes: local.sizeBytes,
          isLoading: false,
          holds: [],
          local,
          isLeftover: true,
        });

  const isStored = ({ scope, collectedAt, id, version }: IndexEntry) => {
    const now = storage.findEntry({ scope, at: collectedAt });
    return now?.id === id && now.version === version;
  };

  /** Local copies also go without the room, as with a deletion. */
  function dropGone(): void {
    for (const [key, { local, isLoading, removal }] of files)
      if (local && !isLoading && !removal && !isStored(local))
        files.delete(key);
  }

  const besides = (file: RoomFile): number => {
    let bytes = 0;
    for (const other of files.values())
      if (other !== file) bytes += other.bytes;
    return bytes;
  };

  /** Remove the local copy. A file that stays keeps its place and its bytes. */
  function evict(key: string, file: RoomFile): Promise<void> {
    const { local } = file;
    const removing = (async () => {
      if (local && isStored(local))
        await storage.deleteVersion(local.scope, local.collectedAt, local);
      files.delete(key);
    })().finally(() => (file.removal = undefined));
    file.removal = removing.catch(() => {});
    return removing;
  }

  function forCall(signal: AbortSignal, done?: AbortSignal): CallFiles {
    const own = new Set<RoomFile>();
    const hold = done && { done, until: Date.now() + HOLD_LIMIT_MS };

    /** Remove files of earlier calls until `need` bytes of `file` fit. */
    async function makeRoom(file: RoomFile, need: number): Promise<void> {
      if (need > maxFileBytes) throw new FileRefusedError("too_large");
      /** Those that could not be removed, and why. */
      const stuck = new Map<RoomFile, unknown>();
      for (;;) {
        signal.throwIfAborted();
        dropGone();
        if (besides(file) + need <= maxTotalBytes) return;
        const oldest = [...files].find(
          ([, other]) =>
            !other.isLoading &&
            !other.removal &&
            !other.holds.some(isHeld) &&
            !own.has(other) &&
            !stuck.has(other),
        );
        if (!oldest) {
          let together = need;
          for (const other of files.values())
            if (other !== file && own.has(other)) together += other.bytes;
          if (together > maxTotalBytes)
            throw new FileRefusedError("over_budget");
          for (const error of stuck.values()) throw error;
          throw new FileRefusedError("loading");
        }
        await evict(...oldest).catch((error: unknown) =>
          stuck.set(oldest[1], error),
        );
      }
    }

    return {
      refusalOf({ id, expectedVersion }) {
        const refusal = refusals.get(id);
        return refusal?.version === expectedVersion
          ? refusal.reason
          : undefined;
      },
      refuse: ({ id, expectedVersion }, reason) =>
        void refusals.set(id, { version: expectedVersion, reason }),
      forget: (id) => void refusals.delete(id),
      async begin({ id, expectedVersion }) {
        const key = keyOf(id, expectedVersion);
        let held = files.get(key);
        while (held?.removal || held?.isLeftover) {
          signal.throwIfAborted();
          await (held.removal ?? evict(key, held));
          held = files.get(key);
        }
        const file: RoomFile = held ?? {
          bytes: 0,
          isLoading: true,
          holds: [],
        };
        file.isLoading = true;
        file.holds = file.holds.filter(isHeld);
        if (hold) file.holds.push(hold);
        files.delete(key);
        files.set(key, file);
        own.add(file);
        return {
          async download(adapter, url) {
            if (!adapter.downloadBounded)
              throw new Error("a size limit needs a bounded storage adapter");
            const budget = {
              limit: () =>
                Math.min(maxFileBytes, maxTotalBytes - besides(file)),
              took: (bytes: number) => void (file.bytes = bytes),
            };
            for (;;) {
              signal.throwIfAborted();
              try {
                return await adapter.downloadBounded(
                  url,
                  downloadBudget(budget, signal),
                );
              } catch (error) {
                file.bytes = 0;
                if (!(error instanceof BlobOverLimitError)) throw error;
                // With room made, it is downloaded again.
                await makeRoom(file, error.bytes);
              }
            }
          },
          keep: (local) => void (file.local = local),
          end() {
            file.isLoading = false;
            if (!file.local) files.delete(key);
          },
        };
      },
    };
  }
  return { forCall, forgetRefusals: () => refusals.clear() };
}

/**
 * Decrypt a file, and refuse a compressed one before any of it is expanded: a
 * few hundred bytes can hold any amount. The writers of old files compress
 * nothing, so this refuses none of theirs.
 */
export async function decryptUncompressed(
  encrypted: Uint8Array,
  password: string,
): Promise<Uint8Array> {
  let isCompressed = false;
  // OpenPGP.js reads a compressed packet with this class instead of its own.
  class RefusedPacket extends CompressedDataPacket {
    override async read(): Promise<void> {
      isCompressed = true;
      throw new Error("compressed OpenPGP packet");
    }
  }
  const config = { additionalAllowedPackets: [RefusedPacket] };
  try {
    const message = await readMessage({ binaryMessage: encrypted, config });
    const { data } = await decrypt({
      message,
      passwords: [password],
      format: "binary",
      config,
    });
    return data as Uint8Array;
  } catch (error) {
    throw isCompressed ? new FileRefusedError("invalid_data") : error;
  }
}
