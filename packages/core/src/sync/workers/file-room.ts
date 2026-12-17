/**
 * The room downloaded files have on a server that holds them in memory. Sizes
 * count the bytes storage holds, as the limits of the hosted stream reader do.
 */
import { CompressedDataPacket, decrypt, readMessage } from "openpgp";
import type { StorageAdapter } from "../../storage/adapters/interface.js";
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

interface RoomFile {
  bytes: number;
  /** A load works on it, so it cannot make room. */
  isLoading: boolean;
  /** Set while it is being removed. Never rejects. */
  removal?: Promise<void>;
  /** Removes the local copy. Absent until there is one. */
  remove?: () => Promise<unknown>;
}

/** One file, while one load works on it. */
export interface FileInRoom {
  download(
    storage: StorageAdapter,
    url: string,
    signal: AbortSignal,
  ): Promise<Uint8Array>;
  /** The local copy stays, until another file needs its room. */
  keep(remove: () => Promise<unknown>): void;
  end(): void;
}

/** The files of one call, which do not make room for one another. */
export interface CallFiles {
  /** Waits while another call removes the same file. */
  begin(file: FileVersion): Promise<FileInRoom>;
  /** Why this version can never be loaded, if that is known. */
  refusalOf(file: FileVersion): VersionRefusal | undefined;
  /** Keeps the newest refused version of each file, and no other. */
  refuse(file: FileVersion, reason: VersionRefusal): void;
  /** For a file that was deleted. */
  forget(id: string): void;
}

export interface FileRoom {
  forCall(): CallFiles;
  /** For an account that reads no files any more. */
  forgetRefusals(): void;
}

export function createFileRoom(limits: FileLimits): FileRoom {
  const { maxTotalBytes } = limits;
  const maxFileBytes = Math.min(limits.maxFileBytes, maxTotalBytes);
  /** By id and version, the one used longest ago first. */
  const files = new Map<string, RoomFile>();
  /** By id. */
  const refusals = new Map<
    string,
    { readonly version: string; readonly reason: VersionRefusal }
  >();

  const besides = (file: RoomFile): number => {
    let bytes = 0;
    for (const other of files.values())
      if (other !== file) bytes += other.bytes;
    return bytes;
  };

  /** Remove the local copy. A file that stays keeps its place and its bytes. */
  function evict(key: string, file: RoomFile): Promise<void> {
    const removing = (async () => {
      await file.remove?.();
      files.delete(key);
    })().finally(() => (file.removal = undefined));
    file.removal = removing.catch(() => {});
    return removing;
  }

  function forCall(): CallFiles {
    const own = new Set<RoomFile>();

    /** Remove files of earlier calls until `need` bytes of `file` fit. */
    async function makeRoom(file: RoomFile, need: number): Promise<void> {
      if (need > maxFileBytes) throw new FileRefusedError("too_large");
      /** Those that could not be removed, and why. */
      const stuck = new Map<RoomFile, unknown>();
      while (besides(file) + need > maxTotalBytes) {
        const oldest = [...files].find(
          ([, other]) =>
            !other.isLoading &&
            !other.removal &&
            !own.has(other) &&
            !stuck.has(other),
        );
        if (!oldest) {
          let together = need;
          for (const other of own) if (other !== file) together += other.bytes;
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
        const key = `${id}@${expectedVersion}`;
        for (let removal; (removal = files.get(key)?.removal);) await removal;
        const file: RoomFile = files.get(key) ?? { bytes: 0, isLoading: true };
        file.isLoading = true;
        files.delete(key);
        files.set(key, file);
        own.add(file);
        return {
          async download(storage, url, signal) {
            if (!storage.downloadBounded)
              throw new Error("a size limit needs a bounded storage adapter");
            for (;;)
              try {
                return await storage.downloadBounded(
                  url,
                  downloadBudget(
                    {
                      limit: () =>
                        Math.min(maxFileBytes, maxTotalBytes - besides(file)),
                      took: (bytes) => void (file.bytes = bytes),
                    },
                    signal,
                  ),
                );
              } catch (error) {
                file.bytes = 0;
                if (!(error instanceof BlobOverLimitError)) throw error;
                signal.throwIfAborted();
                // With room made, it is downloaded again.
                await makeRoom(file, error.bytes);
              }
          },
          keep: (remove) => void (file.remove = remove),
          end() {
            file.isLoading = false;
            if (file.remove) return;
            files.delete(key);
            own.delete(file);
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
