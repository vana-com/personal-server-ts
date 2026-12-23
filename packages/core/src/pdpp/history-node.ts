import {
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import { randomHex } from "./crypto.js";
import type { AnchorIo, PendingJournalIo } from "./history.js";

/** Keep each journal append in one O_APPEND write; a short write is not durable success. */
function writeComplete(fd: number, content: string): void {
  const bytes = Buffer.from(content, "utf8");
  if (writeSync(fd, bytes) !== bytes.byteLength)
    throw new Error("PDPP durability: incomplete journal or anchor write");
}

export const defaultAnchorIo: AnchorIo = {
  read(path) {
    if (!existsSync(path)) return null;
    return readFileSync(path, "utf8");
  },
  writeDurably(path, content) {
    const tmp = `${path}.tmp-${randomHex(6)}`;
    const fd = openSync(tmp, "wx", 0o600);
    let replaced = false;
    try {
      try {
        writeComplete(fd, content);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      renameSync(tmp, path);
      replaced = true;
    } finally {
      if (!replaced) {
        try {
          unlinkSync(tmp);
        } catch {
          // Preserve the original I/O error; the old anchor was not replaced.
        }
      }
    }
    // The rename is durable only once the directory entry is flushed.
    fsyncDirectory(path);
  },
};

/** Count of directory fsyncs the platform refused (durability statement). */
export let directoryFsyncFailures = 0;

/**
 * fsync the directory that holds `path`, so a created or renamed entry is
 * durable. Some platforms refuse fsync on a directory handle. That is not
 * swallowed silently: it is counted, a process warning is emitted once, and
 * the durability statement says that the entry's durability then rests on
 * the filesystem.
 */
export function fsyncDirectory(path: string): boolean {
  try {
    const dirFd = openSync(dirname(path), "r");
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
    return true;
  } catch (err) {
    directoryFsyncFailures += 1;
    if (directoryFsyncFailures === 1) {
      process.emitWarning(
        `PDPP durability: fsync of directory ${dirname(path)} failed (${
          err instanceof Error ? err.message : String(err)
        }); a new or renamed anchor or journal entry may not survive power loss`,
        "PdppDurabilityWarning",
      );
    }
    return false;
  }
}

export const defaultPendingJournalIo: PendingJournalIo = {
  read: (path) => (existsSync(path) ? readFileSync(path, "utf8") : null),
  appendDurably(path, line) {
    const created = !existsSync(path);
    const fd = openSync(path, "a", 0o600);
    try {
      // An invalid separator ends a torn tail without making an otherwise
      // valid but unterminated action replayable. Old readers skip it too.
      writeComplete(fd, `#\n${line}`);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    // F6: a new journal file's directory entry must be durable before the
    // first 202 that relies on it.
    if (created) fsyncDirectory(path);
  },
  writeDurably: (path, content) => defaultAnchorIo.writeDurably(path, content),
};
