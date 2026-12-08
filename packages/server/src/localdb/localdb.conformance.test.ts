import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  connectionQueue,
  MIGRATIONS,
  type SqlDriver,
} from "@opendatalabs/personal-server-ts-core/localdb";
import { runDriverConformance } from "@opendatalabs/personal-server-ts-core/localdb/conformance";
import { openLocalDb } from "../../../core/src/localdb/open.js";
import {
  LEGACY_READER_VERSION,
  readSchemaExtension,
} from "../../../core/src/localdb/reader-floor.js";
import { submitBatch } from "../../../core/src/localdb/driver.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
import { openSqlite3Cli } from "./sqlite3-cli-driver.test-utils.js";

// One suite, run per driver. The 3.22.0 row (Android 9's SQLite) runs only when
// LOCALDB_SQLITE3_CLI names a 3.22.0 `sqlite3` shell; CI builds one.
const CLI = process.env.LOCALDB_SQLITE3_CLI;
const rows: [string, (file: string) => SqlDriver][] = [
  ["node", (file) => openBetterSqlite3(file)],
  ...(CLI
    ? [
        ["node-sqlite-3.22.0", (file: string) => openSqlite3Cli(CLI, file)] as [
          string,
          (file: string) => SqlDriver,
        ],
      ]
    : []),
];

describe.each(rows)("local database on %s", (row, factory) => {
  const dirs: string[] = [];
  const open = new Set<SqlDriver>();
  let file: string;
  const makeDriver = async () => {
    const driver = factory(file);
    const close = driver.close.bind(driver);
    driver.close = async () => {
      open.delete(driver);
      await close();
    };
    open.add(driver);
    if (row.endsWith("3.22.0"))
      expect(driver.info.sqliteVersion).toBe("3.22.0");
    return driver;
  };
  const fresh = async () => {
    const dir = mkdtempSync(join(process.cwd(), ".localdb-conformance-"));
    dirs.push(dir);
    file = join(dir, "db.sqlite");
    return makeDriver();
  };
  afterEach(async () => {
    for (const d of open) await d.close().catch(() => undefined);
    open.clear();
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });

  runDriverConformance(makeDriver, { fresh });

  it.each([59, 60])(
    "matches the fresh schema when upgrading local version %i",
    async (version) => {
      const identity = {
        owner: "0x1234",
        network: "test",
        deviceId: "migration",
      };
      // #948 shipped through migration 59, and #949 added recovery at 60.
      const older = await fresh();
      for (const migration of MIGRATIONS.slice(0, version))
        await older.batch(migration.map((sql) => ({ sql })));
      await older.batch([
        { sql: `PRAGMA user_version = ${version}` },
        {
          sql: "INSERT INTO db_meta(id, owner, network, device_id, created_at) VALUES (1, ?, ?, ?, 0)",
          params: [identity.owner, identity.network, identity.deviceId],
        },
        {
          sql: `INSERT INTO record_changes(connection_id,stream,pk_hash,record_key,op,stamp_o,stamp_r,origin)
        VALUES ('fixture','items','hash','saved','upsert',1,'run','local')`,
        },
      ]);
      const upgraded = await openLocalDb(older, identity);
      const current = await openLocalDb(await fresh(), identity);
      const schema =
        "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name <> 'localdb_schema_extension' ORDER BY type,name";
      expect(await upgraded.query(schema)).toEqual(await current.query(schema));
      expect(await readSchemaExtension(upgraded)).toBeUndefined();
      expect(await current.query("PRAGMA user_version")).toEqual([
        { user_version: LEGACY_READER_VERSION },
      ]);
      expect(await readSchemaExtension(current)).toBe(MIGRATIONS.length);
      expect(await upgraded.query("PRAGMA user_version")).toEqual([
        { user_version: MIGRATIONS.length },
      ]);
      expect(
        await upgraded.query(
          "SELECT record_key,cursor_mark FROM record_changes",
        ),
      ).toEqual([
        {
          record_key: "saved",
          cursor_mark: expect.stringMatching(/^[a-f0-9]{32}$/),
        },
      ]);
    },
  );

  it("rolls back the cursor and prior records from an overtaken durable apply", async () => {
    const db = await openLocalDb(await fresh(), {
      owner: "0xabc",
      network: "test",
      deviceId: "apply-recovery",
    });
    await db.batch([
      {
        sql: "INSERT INTO records(connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,body,body_sha256) VALUES ('c','s','hash','k',1,'r','original','body')",
      },
      { sql: "INSERT INTO log_state VALUES ('c',2,0,'[]',NULL)" },
    ]);

    await expect(
      submitBatch(
        db,
        [
          { sql: "DELETE FROM records WHERE connection_id='c'" },
          { sql: "UPDATE log_state SET position=3 WHERE connection_id='c'" },
        ],
        Object.assign(() => {}, {
          afterCommit() {
            throw new Error("overtaken apply");
          },
        }),
      ),
    ).rejects.toThrow("overtaken apply");

    expect(await db.query("SELECT record_key,body FROM records")).toEqual([
      { record_key: "k", body: "original" },
    ]);
    expect(await db.query("SELECT position FROM log_state")).toEqual([
      { position: 2 },
    ]);
  });
});

describe("connection queue", () => {
  const gate = () => {
    let release!: () => void;
    const open = new Promise<void>((r) => (release = r));
    return { open, release };
  };

  it("runs operations on one connection one after another, even after a failure", async () => {
    const q = connectionQueue();
    const order: string[] = [];
    const g = gate();
    const first = q.run("c1", "end", async () => {
      order.push("end:start");
      await g.open;
      order.push("end:done");
      throw new Error("boom");
    });
    const second = q.run("c1", "publish", async () => {
      order.push("publish");
    });
    await Promise.resolve();
    expect(order).toEqual(["end:start"]);
    g.release();
    await expect(first).rejects.toThrow("boom");
    await second;
    expect(order).toEqual(["end:start", "end:done", "publish"]);
  });

  it("lets different connections run together", async () => {
    const q = connectionQueue();
    const g = gate();
    const started: string[] = [];
    const a = q.run("c1", "end", async () => (started.push("c1"), g.open));
    const b = q.run("c2", "end", async () => (started.push("c2"), g.open));
    await Promise.resolve();
    expect(started).toEqual(["c1", "c2"]);
    g.release();
    await Promise.all([a, b]);
  });

  it.each(["queued", "running"])(
    "joins an apply that is %s instead of starting a second",
    async (phase) => {
      const q = connectionQueue();
      const held = gate();
      const entered = gate();
      let runs = 0;
      const apply = () =>
        q.run("c1", "apply", async () => {
          runs += 1;
          entered.release();
          await held.open;
          return runs;
        });
      const first = apply();
      let joined = first;
      try {
        if (phase === "running") {
          // Observe callback entry, not just a microtask or elapsed time.
          // It remains suspended on held.open when the second request arrives.
          await entered.open;
          expect(runs).toBe(1);
        } else {
          expect(runs).toBe(0);
        }
        joined = apply();
        expect(joined).toBe(first);
        await entered.open;
        expect(runs).toBe(1);
      } finally {
        held.release();
        await Promise.all([first, joined]);
      }
      expect(await joined).toBe(1);
      expect(await apply()).toBe(2);
      expect(runs).toBe(2);
    },
  );

  it("queues an apply behind a running end, and a joiner still shares its promise", async () => {
    const q = connectionQueue();
    const g = gate();
    const order: string[] = [];
    const end = q.run(
      "c1",
      "end",
      async () => (await g.open, order.push("end")),
    );
    const a1 = q.run("c1", "apply", async () => order.push("apply"));
    const a2 = q.run("c1", "apply", async () => order.push("apply-2"));
    expect(a2).toBe(a1);
    g.release();
    await Promise.all([end, a1]);
    expect(order).toEqual(["end", "apply"]);
  });
});
