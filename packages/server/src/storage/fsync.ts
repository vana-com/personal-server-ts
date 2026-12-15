import { closeSync, fsyncSync, openSync } from "node:fs";
import { open } from "node:fs/promises";
import { dirname } from "node:path";

/**
 * Flush a directory entry after creates, renames, or unlinks so POSIX
 * filesystems record metadata durably. On Windows, Node opens a directory
 * handle read-only and `FlushFileBuffers` fails with `EPERM`, so directory
 * fsync is skipped there (#553).
 */
export async function fsyncDirectory(
  dir: string,
  openFile: typeof open = open,
): Promise<void> {
  if (process.platform === "win32") return;
  const handle = await openFile(dir, "r");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/** Synchronous counterpart to `fsyncDirectory` for SQLite/journal critical sections. */
export function fsyncDirectorySync(dir: string): void {
  if (process.platform === "win32") return;
  const fd = openSync(dir, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Write `content` and flush it through a writable handle before syncing its
 * parent directory. Reopening `"r"` and calling `handle.sync()` fails with
 * `EPERM` on Windows.
 */
export async function writeFileDurably(
  filePath: string,
  content: string | Uint8Array,
): Promise<void> {
  const handle = await open(filePath, "w");
  try {
    await handle.writeFile(content);
    await handle.sync();
  } finally {
    await handle.close();
  }
  await fsyncDirectory(dirname(filePath));
}
