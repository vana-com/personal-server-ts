/**
 * The copy of the local database made before an upgrade changes its schema.
 *
 * An older build refuses a database a newer one has opened, and with cloud
 * sync off this file is the owner's only copy. So before the first migration
 * the whole database is written beside it, as `<file>.v<from>.bak`: a normal
 * database of the old version that the old build opens under the old name.
 *
 * Only for a database file on this computer. A browser has no second file to
 * write to, and a hosted reader's database is in memory and is rebuilt from
 * the account.
 *
 * - Whole and consistent: SQLite writes it (`VACUUM INTO`) from one snapshot,
 *   the WAL included. It is written under a temporary name, synced, then
 *   renamed, so a `.bak` file is always complete.
 * - One: a new copy removes the older ones, after it is complete.
 * - Private: readable and writable by the owner of the file only (0600).
 * - Gone when its data must be: whatever deletes an owner's data removes it
 *   (`LocalSyncDeps.dropUpgradeBackup`).
 * - Never in the way of a start: with too little disk space, or when writing
 *   fails, the upgrade goes on without a copy and the log says so. A refusal
 *   would lock the owner out of the data until they found the space, to guard
 *   against a rollback most never make; each migration is its own transaction
 *   and leaves the database as it was if it fails.
 */
import { open, readdir, rename, rm, statfs } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import type { SqlDriver } from "@opendatalabs/personal-server-ts-core/localdb";

/** Space left on the disk after the copy: the server itself has to go on writing. */
export const BACKUP_RESERVE_BYTES = 256 * 1024 * 1024;

interface Logger {
  info(obj: Record<string, unknown>, msg?: string): void;
  warn(obj: Record<string, unknown>, msg?: string): void;
}

async function freeSpace(directory: string): Promise<number> {
  const { bavail, bsize } = await statfs(directory);
  return bavail * bsize;
}

const temporary = (file: string) => `${file}.bak.tmp`;

async function backups(file: string): Promise<string[]> {
  const prefix = `${basename(file)}.v`;
  const names = await readdir(dirname(file));
  return names
    .filter(
      (name) =>
        name.startsWith(prefix) && /^\d+\.bak$/.test(name.slice(prefix.length)),
    )
    .map((name) => join(dirname(file), name));
}

/** Bytes a copy takes at most: the pages in use, those only in the WAL included. */
async function sizeOf(driver: SqlDriver): Promise<number> {
  const read = async (pragma: string) => {
    const [row] = await driver.query<Record<string, number>>(
      `PRAGMA ${pragma}`,
    );
    return Number(row![pragma]);
  };
  const pages = (await read("page_count")) - (await read("freelist_count"));
  return pages * (await read("page_size"));
}

async function sync(path: string): Promise<void> {
  // Windows syncs only a file that is open for writing.
  const handle = await open(path, "r+");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

export async function backUpBeforeUpgrade(
  file: string,
  driver: SqlDriver,
  from: number,
  logger: Logger,
  freeBytes: (directory: string) => Promise<number> = freeSpace,
): Promise<void> {
  const copy = temporary(file);
  try {
    await rm(copy, { force: true });
    const needed = (await sizeOf(driver)) + BACKUP_RESERVE_BYTES;
    const free = await freeBytes(dirname(file));
    if (free < needed) {
      logger.warn(
        { from, neededBytes: needed, freeBytes: free },
        "local database upgraded without a backup: not enough disk space",
      );
      return;
    }
    // SQLite writes into an empty file that exists, and keeps its mode.
    await (await open(copy, "wx", 0o600)).close();
    await driver.query("VACUUM INTO ?", [copy]);
    await sync(copy);
    const target = `${file}.v${from}.bak`;
    await rename(copy, target);
    for (const older of await backups(file))
      if (older !== target) await rm(older, { force: true });
    logger.info({ from }, "local database backed up before its upgrade");
  } catch (error) {
    await rm(copy, { force: true }).catch(() => undefined);
    logger.warn(
      { from, error: String(error) },
      "local database upgraded without a backup: it could not be written",
    );
  }
}

/** Removes the copies of `file`. A failure is logged and stops no delete. */
export async function dropUpgradeBackup(
  file: string,
  logger: Logger,
): Promise<void> {
  try {
    for (const path of [temporary(file), ...(await backups(file))])
      await rm(path, { force: true });
  } catch (error) {
    logger.warn(
      { error: String(error) },
      "the local database backup could not be removed after a delete",
    );
  }
}
