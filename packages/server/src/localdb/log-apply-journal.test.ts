import { statSync } from "node:fs";
import { afterEach, expect, it } from "vitest";
import { applyConnection } from "../../../core/src/localdb/device-apply.js";
import {
  readerOf,
  submitBatch,
  type SqlDriver,
} from "../../../core/src/localdb/driver.js";
import { openLocalDb } from "../../../core/src/localdb/open.js";
import { createGrantHistory } from "../../../core/src/localdb/query.js";
import {
  LOG_APPLY_JOURNAL_VERSION,
  MIGRATIONS,
} from "../../../core/src/localdb/schema.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
import {
  CONNECTION_ID,
  CONNECTOR,
  LOG,
  closeWorldDrivers,
  sName,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

it.each(["attachment", "reader", "feed", "epoch"] as const)(
  "keeps the %s consistent when a provisional update is rolled back",
  async (surface) => {
    const committed = Promise.withResolvers<void>();
    const reply = Promise.withResolvers<void>();
    let armed = false;
    let rawReads = 0;
    const w = await world({
      streams: 1,
      database(id) {
        const raw = openBetterSqlite3(
          id === "receiver" ? tempDbFile() : ":memory:",
        );
        if (id === "receiver") {
          const reader = raw.reads!;
          Object.assign(raw, {
            reads: {
              query: ((...args: Parameters<SqlDriver["query"]>) => {
                rawReads++;
                return reader.query(...args);
              }) as SqlDriver["query"],
            },
          });
        }
        return raw;
      },
    });
    const stream = sName(0);
    const source = await w.device("source");
    await source.run("original", [{ stream, id: "key", v: 1 }]);
    await source.cycle();
    const receiver = await w.device("receiver", {
      async batch(statements, commit) {
        const result = await commit(statements);
        if (
          armed &&
          statements.some(({ sql }) =>
            sql.startsWith("INSERT INTO log_apply_journal"),
          )
        ) {
          armed = false;
          committed.resolve();
          await reply.promise;
        }
        return result;
      },
    });
    await receiver.cycle();
    const [row] = await receiver.db.query<{ pk_hash: string }>(
      "SELECT pk_hash FROM records",
    );
    const attachment = ["blob", CONNECTION_ID, stream, row!.pk_hash] as const;
    await receiver.db.batch([
      { sql: "INSERT INTO blob_refs VALUES (?,?,?,?)", params: attachment },
      { sql: "UPDATE stream_change_marks SET dirty=0" },
    ]);
    const feed = createGrantHistory(readerOf(receiver.db), () => ({
      connector: CONNECTOR,
      namespace: "",
    }));
    const call = { instanceIds: ["i"], limit: 100 };
    const cursor = (await feed(stream, call)).nextChangesSince;
    const [{ epoch: baseline }] = await receiver.db.query<{ epoch: number }>(
      "SELECT epoch FROM stream_change_marks",
    );
    await source.run("update", [{ stream, id: "key", v: 2 }], { full: false });
    await source.cycle();

    armed = true;
    const applying = applyConnection(receiver.deps, CONNECTION_ID);
    const drained = Promise.allSettled([applying]);
    try {
      await Promise.race([
        committed.promise,
        applying.then(() => {
          throw new Error("No provisional batch");
        }),
      ]);
      const count = rawReads;
      const reading = readerOf(receiver.db).query<{ body: string }>(
        "SELECT body FROM records",
      );
      const startedEarly = rawReads !== count;
      w.gateway.versions.get(LOG)!.pop();
      await receiver.deps.registry.read(LOG);
      reply.resolve();
      await applying;
      const [record] = await reading;
      if (surface === "reader") {
        expect(startedEarly).toBe(false);
        expect(JSON.parse(record!.body)).toMatchObject({ v: 1 });
      } else if (surface === "attachment") {
        expect(await receiver.db.query("SELECT * FROM blob_refs")).toEqual([
          {
            blob_id: attachment[0],
            connection_id: attachment[1],
            stream: attachment[2],
            pk_hash: attachment[3],
          },
        ]);
      } else if (surface === "feed") {
        await expect(
          feed(stream, { ...call, changesSince: cursor }),
        ).resolves.toMatchObject({ data: [] });
      } else {
        const [{ epoch }] = await receiver.db.query<{ epoch: number }>(
          "SELECT epoch FROM stream_change_marks",
        );
        expect(epoch).toBeGreaterThan(baseline + 1);
      }
    } finally {
      reply.resolve();
      await drained;
    }
  },
);

it("undoes an unfinished apply before an upgrade changes the records schema", async () => {
  const file = tempDbFile();
  const identity = {
    owner: "0xabc",
    network: "test",
    deviceId: "journal-upgrade",
  };
  const raw = openBetterSqlite3(file);
  const physical = raw.batch.bind(raw);
  raw.batch = async (statements) => {
    const result = await physical(statements);
    if (
      statements.some(({ sql }) =>
        sql.startsWith("INSERT INTO log_apply_journal"),
      )
    )
      throw new Error("process exited after commit");
    return result;
  };

  const db = await openLocalDb(raw, identity);
  try {
    await db.batch([
      {
        sql: "INSERT INTO records(connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,body,body_sha256) VALUES ('c','s','hash','k',1,'r','original','body')",
      },
    ]);
    await expect(
      submitBatch(
        db,
        [{ sql: "UPDATE records SET body='provisional' WHERE record_key='k'" }],
        Object.assign(() => {}, { afterCommit() {} }),
      ),
    ).rejects.toThrow("process exited after commit");
  } finally {
    await db.close();
  }

  const migrations = MIGRATIONS as (readonly string[])[];
  migrations.push([
    "ALTER TABLE records ADD COLUMN after_upgrade TEXT",
    "ALTER TABLE log_apply_before_records ADD COLUMN after_upgrade TEXT",
    "UPDATE records SET after_upgrade=body",
  ]);
  const reopened = openBetterSqlite3(file);
  try {
    await openLocalDb(reopened, identity);
    expect(
      await reopened.query("SELECT body,after_upgrade FROM records"),
    ).toEqual([{ body: "original", after_upgrade: "original" }]);
  } finally {
    migrations.pop();
    await reopened.close();
  }
});

it("keeps independent stream cursors when undo restores a null checkpoint", async () => {
  const db = await openLocalDb(openBetterSqlite3(":memory:"), {
    owner: "0xabc",
    network: "test",
    deviceId: "journal-cursor",
  });
  try {
    await db.batch([
      {
        sql: "INSERT INTO connections(connection_id,connector,ns) VALUES ('c','test','')",
      },
      {
        sql: "INSERT INTO stream_state(connection_id,stream,primary_key,semantics,incremental,cursor_applied) VALUES ('c','s','[]','mutable_state',1,'local cursor')",
      },
    ]);
    await expect(
      submitBatch(
        db,
        [
          {
            sql: "UPDATE connections SET checkpoint='{}' WHERE connection_id='c'",
          },
        ],
        Object.assign(() => {}, {
          afterCommit() {
            throw new Error("overtaken apply");
          },
        }),
      ),
    ).rejects.toThrow("overtaken apply");
    expect(await db.query("SELECT checkpoint FROM connections")).toEqual([
      { checkpoint: null },
    ]);
    expect(await db.query("SELECT cursor_applied FROM stream_state")).toEqual([
      { cursor_applied: "local cursor" },
    ]);
  } finally {
    await db.close();
  }
});

it("keeps a writer query started ahead of a provisional batch on settled data", async () => {
  const raw = openBetterSqlite3(":memory:");
  const read = raw.query.bind(raw);
  const entered = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  let paused = false;
  let physicalReadDone = false;
  raw.query = (async (...args: Parameters<SqlDriver["query"]>) => {
    if (paused && args[0] === "SELECT position FROM log_state") {
      entered.resolve();
      await resume.promise;
      const rows = await read(...args);
      physicalReadDone = true;
      return rows;
    }
    return read(...args);
  }) as SqlDriver["query"];
  const db = await openLocalDb(raw, {
    owner: "0xabc",
    network: "test",
    deviceId: "query-then-batch",
  });
  try {
    await db.batch([
      { sql: "INSERT INTO log_state VALUES ('c',2,0,'[]',NULL)" },
    ]);
    paused = true;
    const reading = db.query("SELECT position FROM log_state");
    const applied = submitBatch(
      db,
      [{ sql: "UPDATE log_state SET position=3 WHERE connection_id='c'" }],
      Object.assign(() => {}, {
        afterCommit() {
          expect(physicalReadDone).toBe(true);
          throw new Error("undo");
        },
      }),
    );
    const checked = expect(applied).rejects.toThrow("undo");
    await entered.promise;
    resume.resolve();
    await expect(reading).resolves.toEqual([{ position: 2 }]);
    await checked;
    expect(await db.query("SELECT position FROM log_state")).toEqual([
      { position: 2 },
    ]);
  } finally {
    resume.resolve();
    await db.close();
  }
});

it("keeps before-image columns aligned with the captured tables", async () => {
  const db = await openLocalDb(openBetterSqlite3(":memory:"), {
    owner: "0xabc",
    network: "test",
    deviceId: "journal-columns",
  });
  try {
    const images = await db.query<{ name: string }>(
      "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'log_apply_before_%'",
    );
    expect(images.length).toBeGreaterThan(0);
    const columns = async (name: string) =>
      (
        await db.query<{ name: string }>(
          "SELECT name FROM pragma_table_info(?) ORDER BY cid",
          [name],
        )
      ).map(({ name }) => name);
    for (const { name } of images) {
      const source = name.slice("log_apply_before_".length);
      const expected = await columns(source);
      if (source === "bootstrap_deletions") expected.unshift("rowid");
      expect(await columns(name), source).toEqual(expected);
    }
  } finally {
    await db.close();
  }
});

it("recovers a pending apply from a layout without write_ctx recording or before-image indexes", async () => {
  const file = tempDbFile();
  const identity = {
    owner: "0xabc",
    network: "test",
    deviceId: "old-journal-layout",
  };
  const migrations = MIGRATIONS as (readonly string[])[];
  const index = LOG_APPLY_JOURNAL_VERSION - 1;
  const current = migrations[index]!;
  // An early development build had this same user_version.
  migrations[index] = [
    current[0]!,
    "CREATE TABLE log_apply_before_records AS SELECT * FROM records WHERE 0",
    "CREATE TABLE log_apply_touched_records(connection_id,stream,pk_hash,PRIMARY KEY(connection_id,stream,pk_hash)) WITHOUT ROWID",
  ];
  const raw = openBetterSqlite3(file);
  try {
    // Open just the early schema, then land one legacy journal entry.
    const { migrate } = await import("../../../core/src/localdb/migrate.js");
    await migrate(raw);
    await raw.batch([
      {
        sql: "INSERT INTO db_meta(id,owner,network,device_id,created_at) VALUES (1,?,?,?,0)",
        params: [identity.owner, identity.network, identity.deviceId],
      },
      {
        sql: "INSERT INTO records(connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,body,body_sha256) VALUES ('c','s','h','k',1,'r','original','hash')",
      },
      { sql: "INSERT INTO log_apply_before_records SELECT * FROM records" },
      { sql: "INSERT INTO log_apply_touched_records VALUES ('c','s','h')" },
      { sql: "INSERT INTO log_apply_journal VALUES (1,0,1,0,0,0)" },
      { sql: "UPDATE records SET body='unconfirmed' WHERE record_key='k'" },
    ]);
  } finally {
    migrations[index] = current;
    await raw.close();
  }
  const reopened = await openLocalDb(openBetterSqlite3(file), identity);
  try {
    expect(await reopened.query("SELECT body FROM records")).toEqual([
      { body: "original" },
    ]);
    expect(await reopened.query("SELECT 1 FROM log_apply_journal")).toEqual([]);
    expect(
      await reopened.query(
        "SELECT 1 FROM pragma_table_info('write_ctx') WHERE name='log_apply_recording'",
      ),
    ).toHaveLength(1);
  } finally {
    await reopened.close();
  }
});

it("keeps attachment payloads out of the WAL for a guarded remote purge", async () => {
  const file = tempDbFile();
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  await source.run("seed", [{ stream: sName(0), id: "key" }]);
  await source.cycle();
  let armed = false;
  let peakWalBytes = 0;
  const receiver = await w.device("receiver", {
    dbFile: file,
    async batch(statements, commit) {
      const result = await commit(statements);
      if (armed)
        peakWalBytes = Math.max(peakWalBytes, statSync(file + "-wal").size);
      return result;
    },
  });
  await receiver.cycle();
  await receiver.db.batch([
    {
      sql: "INSERT INTO blobs(blob_id,mime_type,size_bytes,bytes) VALUES ('attachment','image/png',16777216,zeroblob(16777216))",
    },
    {
      sql: "INSERT INTO blob_refs SELECT 'attachment',connection_id,stream,pk_hash FROM records WHERE connection_id=?",
      params: [CONNECTION_ID],
    },
  ]);
  await receiver.db.query("PRAGMA wal_checkpoint(TRUNCATE)");
  armed = true;
  await w.tombstone(CONNECTION_ID);
  await applyConnection(receiver.deps, CONNECTION_ID);
  expect(await receiver.db.query("SELECT blob_id FROM blobs")).toEqual([]);
  expect(peakWalBytes).toBeGreaterThan(0);
  expect(peakWalBytes).toBeLessThan(1024 * 1024);
});
