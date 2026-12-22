import {
  mkdtemp,
  readdir,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  openLocalDb,
  type SqlDriver,
} from "@opendatalabs/personal-server-ts-core/localdb";
import { MIGRATIONS } from "../../../core/src/localdb/schema.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
import {
  BACKUP_RESERVE_BYTES,
  backUpBeforeUpgrade,
  dropUpgradeBackup,
} from "./upgrade-backup.js";

const LATEST = MIGRATIONS.length;
const OLD = LATEST - 1;
const ID = { owner: "0xowner", network: "test", deviceId: "device" };
let directory: string;
let file: string;
const logger = { info: vi.fn(), warn: vi.fn() };
const open: SqlDriver[] = [];

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), "upgrade-backup-"));
  file = join(directory, "owner.sqlite");
});
afterEach(async () => {
  for (const driver of open.splice(0))
    await driver.close().catch(() => undefined);
  await rm(directory, { recursive: true, force: true });
  vi.clearAllMocks();
});

/** A database of `version` with one row that is still only in the WAL. */
async function oldDatabase(version = OLD) {
  const driver = openBetterSqlite3(file);
  open.push(driver);
  await driver.query("PRAGMA journal_mode = WAL");
  for (let n = 0; n < version; n += 1)
    await driver.batch(MIGRATIONS[n]!.map((sql) => ({ sql })));
  await driver.batch([
    { sql: `PRAGMA user_version = ${version}` },
    {
      sql: "INSERT INTO db_meta (id, owner, network, device_id, created_at) VALUES (1, ?, ?, ?, 1)",
      params: [ID.owner, ID.network, ID.deviceId],
    },
  ]);
  return driver;
}
const upgrade = (
  driver: SqlDriver,
  free?: (directory: string) => Promise<number>,
) =>
  openLocalDb(driver, ID, {
    backUpBeforeUpgrade: (current, from) =>
      backUpBeforeUpgrade(file, current, from, logger, free),
  });
const versionOf = async (driver: SqlDriver) =>
  (await driver.query("PRAGMA user_version"))[0]!.user_version;
const copies = async () =>
  (await readdir(directory)).filter((name) => name.includes(".bak"));

it("writes a whole, private copy of the old version before the upgrade", async () => {
  const db = await upgrade(await oldDatabase());
  expect(await versionOf(db)).toBe(LATEST);
  expect(await copies()).toEqual([`owner.sqlite.v${OLD}.bak`]);

  const path = `${file}.v${OLD}.bak`;
  if (process.platform !== "win32")
    expect((await stat(path)).mode & 0o777).toBe(0o600);
  const copy = new Database(path, { readonly: true });
  expect(copy.pragma("user_version", { simple: true })).toBe(OLD);
  expect(copy.pragma("integrity_check", { simple: true })).toBe("ok");
  expect(copy.prepare("SELECT owner FROM db_meta").get()).toEqual({
    owner: ID.owner,
  });
  copy.close();
  expect(logger.warn).not.toHaveBeenCalled();
});

it("copies nothing for a new database or one that is current", async () => {
  const driver = openBetterSqlite3(file);
  open.push(driver);
  await upgrade(driver);
  await driver.close();
  const again = openBetterSqlite3(file);
  open.push(again);
  await upgrade(again);
  expect(await copies()).toEqual([]);
});

it("keeps one copy, and replaces the old one only by a complete one", async () => {
  await writeFile(`${file}.v3.bak`, "earlier upgrade");
  await writeFile(`${file}.bak.tmp`, "a copy a crash cut short");
  await writeFile(join(directory, "other.sqlite.v3.bak"), "another owner's");
  await upgrade(await oldDatabase());
  expect((await copies()).sort()).toEqual([
    "other.sqlite.v3.bak",
    `owner.sqlite.v${OLD}.bak`,
  ]);
});

it("upgrades without a copy when the disk is short, says so, and keeps the earlier copy", async () => {
  await writeFile(`${file}.v3.bak`, "earlier upgrade");
  const db = await upgrade(
    await oldDatabase(),
    async () => BACKUP_RESERVE_BYTES,
  );
  expect(await versionOf(db)).toBe(LATEST);
  expect(await copies()).toEqual(["owner.sqlite.v3.bak"]);
  expect(await readFile(`${file}.v3.bak`, "utf8")).toBe("earlier upgrade");
  expect(logger.warn).toHaveBeenCalledWith(
    {
      from: OLD,
      neededBytes: expect.any(Number),
      freeBytes: BACKUP_RESERVE_BYTES,
    },
    "local database upgraded without a backup: not enough disk space",
  );
});

it("upgrades without a copy when writing it fails, and leaves no half copy", async () => {
  const driver = await oldDatabase();
  const failing: SqlDriver = {
    ...driver,
    query: (sql, params) =>
      sql.startsWith("VACUUM")
        ? Promise.reject(new Error("disk I/O error"))
        : driver.query(sql, params),
  };
  const db = await upgrade(failing);
  expect(await versionOf(db)).toBe(LATEST);
  expect(await copies()).toEqual([]);
  expect(logger.warn).toHaveBeenCalledWith(
    { from: OLD, error: "Error: disk I/O error" },
    "local database upgraded without a backup: it could not be written",
  );
});

it("removes every copy when the owner's data is deleted", async () => {
  await upgrade(await oldDatabase());
  await writeFile(`${file}.bak.tmp`, "cut short");
  await dropUpgradeBackup(file, logger);
  expect(await copies()).toEqual([]);
  expect(logger.warn).not.toHaveBeenCalled();
});
