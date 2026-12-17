/**
 * The room downloaded files have on a server that holds them in memory. Sizes
 * count the bytes storage holds, as the limits of the hosted stream reader do.
 */
import type { StorageAdapter } from "../../storage/adapters/interface.js";
import { downloadBudget } from "../../stream-sync/blobs.js";
import { BlobOverLimitError } from "../../stream-sync/ports.js";

export interface FileLimits {
  /** The most one file may take. */
  readonly maxFileBytes: number;
  /** The most all files may take together, with those still arriving. */
  readonly maxTotalBytes: number;
}

/** Why a file was not downloaded. Says nothing about what it holds. */
export class NoFileRoomError extends Error {
  constructor(
    /**
     * `too_large`: the file never fits. `over_budget`: not beside the other
     * files of its call. `loading`: not while other calls load theirs.
     */
    readonly reason: "too_large" | "over_budget" | "loading",
  ) {
    super(`no room for the file (${reason})`);
    this.name = "NoFileRoomError";
  }
}

interface RoomFile {
  bytes: number;
  /** A load works on it, or it is being removed: it cannot make room. */
  isBusy: boolean;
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
  begin(key: string): FileInRoom;
}

export function createFileRoom(limits: FileLimits): () => CallFiles {
  const { maxTotalBytes } = limits;
  const maxFileBytes = Math.min(limits.maxFileBytes, maxTotalBytes);
  /** By key, the one used longest ago first. */
  const files = new Map<string, RoomFile>();

  const besides = (file: RoomFile): number => {
    let bytes = 0;
    for (const other of files.values())
      if (other !== file) bytes += other.bytes;
    return bytes;
  };

  return () => {
    const own = new Set<RoomFile>();

    /** Remove files of earlier calls until `need` bytes of `file` fit. */
    async function makeRoom(file: RoomFile, need: number): Promise<void> {
      if (need > maxFileBytes) throw new NoFileRoomError("too_large");
      while (besides(file) + need > maxTotalBytes) {
        const oldest = [...files].find(
          ([, other]) => !other.isBusy && !own.has(other),
        );
        if (!oldest) {
          let together = need;
          for (const other of own) if (other !== file) together += other.bytes;
          throw new NoFileRoomError(
            together > maxTotalBytes ? "over_budget" : "loading",
          );
        }
        const [key, other] = oldest;
        other.isBusy = true;
        try {
          await other.remove?.();
          files.delete(key);
        } finally {
          other.isBusy = false;
        }
      }
    }

    return {
      begin(key) {
        const file: RoomFile = files.get(key) ?? { bytes: 0, isBusy: true };
        file.isBusy = true;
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
            file.isBusy = false;
            if (file.remove) return;
            files.delete(key);
            own.delete(file);
          },
        };
      },
    };
  };
}
