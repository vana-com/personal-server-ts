import { describe, it, expect } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import Database from "better-sqlite3";
import { initializeDatabase } from "./index-schema.js";

// A crash after `ALTER TABLE data_files ADD COLUMN cas_revision ...`
// but before the backfill `UPDATE data_files SET cas_revision = version`
// used to leave every old row with cas_revision 1, and the hasColumn guard
// then skipped the backfill forever on restart.
function createV5DataFiles(db: Database.Database) {
  db.exec(`
    CREATE TABLE data_files (
      id INTEGER PRIMARY KEY AUTOINCREMENT, file_id TEXT, schema_id TEXT,
      path TEXT NOT NULL UNIQUE, scope TEXT NOT NULL, collected_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
      size_bytes INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 1,
      data_point_id TEXT, after_tombstone_version INTEGER
    );
    INSERT INTO data_files (path, scope, collected_at, size_bytes, version)
      VALUES
        ('instagram/profile/a.json', 'instagram.profile', '2026-01-01T00:00:00Z', 7, 3),
        ('instagram/profile/b.json', 'instagram.profile', '2026-01-01T00:00:00Z', 8, 5),
        ('oura/activity/c.json', 'oura.activity', '2026-01-01T00:00:00Z', 9, 2);
  `);
}

function crashAfterColumnAdd(db: Database.Database) {
  // The durable state of the interrupted migration: the column exists with
  // its DEFAULT 1 on every row, the backfill never ran, and user_version
  // still says 5.
  db.exec(
    "ALTER TABLE data_files ADD COLUMN cas_revision INTEGER NOT NULL DEFAULT 1",
  );
  db.pragma("user_version = 5");
}

describe("initializeDatabase cas_revision migration", () => {
  it("repairs a partial v6 migration instead of serving cas_revision 1", async () => {
    const dir = await mkdtemp(join(tmpdir(), "ps-index-cas-partial-"));
    try {
      const path = join(dir, "index.db");
      const crashed = new Database(path);
      createV5DataFiles(crashed);
      crashAfterColumnAdd(crashed);
      // A previous runtime seeded scope_revisions from the un-backfilled
      // rows before crashing ahead of the user_version stamp.
      crashed.exec(`
        CREATE TABLE scope_revisions (
          scope TEXT PRIMARY KEY,
          cas_revision INTEGER NOT NULL,
          closed_for_writes INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO scope_revisions (scope, cas_revision)
          VALUES ('instagram.profile', 1), ('oura.activity', 1);
      `);
      crashed.close();

      const db = initializeDatabase(path);
      try {
        expect(db.pragma("user_version", { simple: true })).toBe(17);
        expect(
          db
            .prepare(
              "SELECT path, version, cas_revision FROM data_files ORDER BY path",
            )
            .all(),
        ).toEqual([
          { path: "instagram/profile/a.json", version: 3, cas_revision: 3 },
          { path: "instagram/profile/b.json", version: 5, cas_revision: 5 },
          { path: "oura/activity/c.json", version: 2, cas_revision: 2 },
        ]);
        expect(
          db
            .prepare(
              "SELECT scope, cas_revision FROM scope_revisions ORDER BY scope",
            )
            .all(),
        ).toEqual([
          { scope: "instagram.profile", cas_revision: 5 },
          { scope: "oura.activity", cas_revision: 2 },
        ]);
      } finally {
        db.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("does not overwrite a deliberately set cas_revision while repairing", async () => {
    const dir = await mkdtemp(join(tmpdir(), "ps-index-cas-repair-guard-"));
    try {
      const path = join(dir, "index.db");
      const crashed = new Database(path);
      createV5DataFiles(crashed);
      crashAfterColumnAdd(crashed);
      // A revision assigned after the interrupted migration: it differs
      // from the column default, so the repair must leave it alone.
      crashed
        .prepare(
          "UPDATE data_files SET cas_revision = 9 WHERE path = 'oura/activity/c.json'",
        )
        .run();
      crashed.close();

      const db = initializeDatabase(path);
      try {
        expect(
          db
            .prepare(
              "SELECT path, version, cas_revision FROM data_files ORDER BY path",
            )
            .all(),
        ).toEqual([
          { path: "instagram/profile/a.json", version: 3, cas_revision: 3 },
          { path: "instagram/profile/b.json", version: 5, cas_revision: 5 },
          { path: "oura/activity/c.json", version: 2, cas_revision: 9 },
        ]);
        expect(
          db
            .prepare(
              "SELECT scope, cas_revision FROM scope_revisions ORDER BY scope",
            )
            .all(),
        ).toEqual([
          { scope: "instagram.profile", cas_revision: 5 },
          { scope: "oura.activity", cas_revision: 9 },
        ]);
      } finally {
        db.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("migrates a v5 database without cas_revision in a single step", async () => {
    const dir = await mkdtemp(join(tmpdir(), "ps-index-cas-clean-v5-"));
    try {
      const path = join(dir, "index.db");
      const legacy = new Database(path);
      createV5DataFiles(legacy);
      legacy.pragma("user_version = 5");
      legacy.close();

      const db = initializeDatabase(path);
      try {
        expect(db.pragma("user_version", { simple: true })).toBe(17);
        expect(
          db
            .prepare(
              "SELECT path, version, cas_revision FROM data_files ORDER BY path",
            )
            .all(),
        ).toEqual([
          { path: "instagram/profile/a.json", version: 3, cas_revision: 3 },
          { path: "instagram/profile/b.json", version: 5, cas_revision: 5 },
          { path: "oura/activity/c.json", version: 2, cas_revision: 2 },
        ]);
        expect(
          db
            .prepare(
              "SELECT scope, cas_revision FROM scope_revisions ORDER BY scope",
            )
            .all(),
        ).toEqual([
          { scope: "instagram.profile", cas_revision: 5 },
          { scope: "oura.activity", cas_revision: 2 },
        ]);
      } finally {
        db.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("never lowers a scope revision that is above the file maximum", async () => {
    const dir = await mkdtemp(join(tmpdir(), "ps-index-cas-no-lower-"));
    try {
      const path = join(dir, "index.db");
      const crashed = new Database(path);
      createV5DataFiles(crashed);
      crashAfterColumnAdd(crashed);
      // The scope revision is ahead of every remaining file (for example
      // after newer files were deleted); the recompute must keep it.
      crashed.exec(`
        CREATE TABLE scope_revisions (
          scope TEXT PRIMARY KEY,
          cas_revision INTEGER NOT NULL,
          closed_for_writes INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO scope_revisions (scope, cas_revision)
          VALUES ('instagram.profile', 8), ('oura.activity', 1);
      `);
      crashed.close();

      const db = initializeDatabase(path);
      try {
        expect(
          db
            .prepare(
              "SELECT scope, cas_revision FROM scope_revisions ORDER BY scope",
            )
            .all(),
        ).toEqual([
          { scope: "instagram.profile", cas_revision: 8 },
          { scope: "oura.activity", cas_revision: 2 },
        ]);
      } finally {
        db.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rolls the backfill and version stamp back together when the scope update fails, then succeeds on retry", async () => {
    const dir = await mkdtemp(join(tmpdir(), "ps-index-cas-atomic-"));
    try {
      const path = join(dir, "index.db");
      const crashed = new Database(path);
      // A clean v5 database: the column add, the backfill and the stamp all
      // run inside the failure window and must roll back together.
      createV5DataFiles(crashed);
      crashed.pragma("user_version = 5");
      crashed.exec(`
        CREATE TABLE scope_revisions (
          scope TEXT PRIMARY KEY,
          cas_revision INTEGER NOT NULL,
          closed_for_writes INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO scope_revisions (scope, cas_revision)
          VALUES ('instagram.profile', 1), ('oura.activity', 1);
        CREATE TRIGGER fail_scope_update BEFORE UPDATE ON scope_revisions
        BEGIN SELECT RAISE(ABORT, 'injected scope update failure'); END;
      `);
      crashed.close();

      // The failure lands after the backfill statement has run.
      expect(() => initializeDatabase(path)).toThrow(
        /injected scope update failure/,
      );

      const inspected = new Database(path);
      try {
        expect(inspected.pragma("user_version", { simple: true })).toBe(5);
        const columns = inspected.pragma("table_info(data_files)") as Array<{
          name: string;
        }>;
        expect(columns.map((column) => column.name)).not.toContain(
          "cas_revision",
        );
        inspected.exec("DROP TRIGGER fail_scope_update");
      } finally {
        inspected.close();
      }

      const db = initializeDatabase(path);
      try {
        expect(db.pragma("user_version", { simple: true })).toBe(17);
        expect(
          db
            .prepare("SELECT path, cas_revision FROM data_files ORDER BY path")
            .all(),
        ).toEqual([
          { path: "instagram/profile/a.json", cas_revision: 3 },
          { path: "instagram/profile/b.json", cas_revision: 5 },
          { path: "oura/activity/c.json", cas_revision: 2 },
        ]);
        expect(
          db
            .prepare(
              "SELECT scope, cas_revision FROM scope_revisions ORDER BY scope",
            )
            .all(),
        ).toEqual([
          { scope: "instagram.profile", cas_revision: 5 },
          { scope: "oura.activity", cas_revision: 2 },
        ]);
      } finally {
        db.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
