import { afterEach, expect, it, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import Database from "better-sqlite3";
import { initializeDatabase } from "./index-schema.js";

afterEach(() => {
  vi.restoreAllMocks();
});

// Two processes can start on one v5 database. If the version is read before
// the write lock is taken, the slower process picks its migrations from a
// stale read and stamps over the other's upgrade.
it("holds the write lock when it reads the version that picks its migrations", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ps-index-upgrade-lock-"));
  try {
    const path = join(dir, "index.db");
    const old = new Database(path);
    old.exec(`
      CREATE TABLE data_files (
        id INTEGER PRIMARY KEY AUTOINCREMENT, file_id TEXT, schema_id TEXT,
        path TEXT NOT NULL UNIQUE, scope TEXT NOT NULL, collected_at TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        size_bytes INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 1,
        data_point_id TEXT, after_tombstone_version INTEGER
      );
    `);
    old.pragma("user_version = 5");
    old.close();

    const original = Database.prototype.pragma;
    const readsLockedByThisProcess: boolean[] = [];
    vi.spyOn(Database.prototype, "pragma").mockImplementation(function (
      this: Database.Database,
      ...args: Parameters<typeof original>
    ) {
      const result = original.apply(this, args);
      if (args[0] === "user_version") {
        // Another process asks for the write lock at the moment of the read.
        const other = new Database(path, { timeout: 0 });
        try {
          other.exec("BEGIN IMMEDIATE");
          other.exec("ROLLBACK");
          readsLockedByThisProcess.push(false);
        } catch (error) {
          if ((error as { code?: string }).code !== "SQLITE_BUSY") throw error;
          readsLockedByThisProcess.push(true);
        } finally {
          other.close();
        }
      }
      return result;
    });

    initializeDatabase(path).close();
    expect(readsLockedByThisProcess.at(-1)).toBe(true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
