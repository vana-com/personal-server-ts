import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import {
  createGrantHistory,
  openLocalDb,
  type SqlDriver,
} from "@opendatalabs/personal-server-ts-core/localdb";
import {
  CursorExpiredError,
  decodeCursor,
  encodeCursor,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

const id = controlScope("fixture", "");
let dir: string;
let live: string;
let backup: string;
let db: SqlDriver;

async function open(): Promise<void> {
  db = openBetterSqlite3(live);
  await openLocalDb(db, { owner: "0xabc", network: "moksha", deviceId: "d" });
}

async function write(...keys: string[]): Promise<void> {
  for (const key of keys)
    await db.batch([
      {
        sql: `INSERT INTO records(connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,body,body_sha256)
              VALUES (?,'s',?,?,1,?,'{}','hash')`,
        params: [id, key, key, `run-${key}`],
      },
    ]);
}

async function takeBackup(): Promise<void> {
  await db.close();
  copyFileSync(live, backup);
  await open();
}

async function restore(): Promise<void> {
  await db.close();
  for (const suffix of ["-wal", "-shm"]) rmSync(live + suffix, { force: true });
  copyFileSync(backup, live);
  await open();
}

function read(
  removals: boolean,
  from: { changesSince?: string; cursor?: string } = {},
  limit = 100,
) {
  return createGrantHistory(db, () => ({
    connector: "fixture",
    namespace: "",
  }))("s", { instanceIds: ["a"], limit, removals, ...from });
}

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "restored-"));
  live = join(dir, "live.db");
  backup = join(dir, "backup.db");
  await open();
  await db.batch([
    {
      sql: `INSERT INTO connections(connection_id,connector,ns,generation,control_state,control_version)
            VALUES (?,'fixture','',1,'active',1)`,
      params: [id],
    },
  ]);
});

afterEach(async () => {
  await db.close();
  rmSync(dir, { recursive: true, force: true });
});

describe.each([
  ["app", false],
  ["owner", true],
])("a sync position of an %s after a restore from a backup", (_, removals) => {
  it("is refused once new writes have passed it", async () => {
    await write("k1");
    await takeBackup();
    await write("k2", "k3");
    const { nextChangesSince } = await read(removals);
    await restore();
    await write("n1", "n2", "n3");

    await expect(
      read(removals, { changesSince: nextChangesSince }),
    ).rejects.toThrow(CursorExpiredError);
    const again = await read(removals);
    expect(again.data.map((row) => row.recordKey).sort()).toEqual([
      "k1",
      "n1",
      "n2",
      "n3",
    ]);
  });

  it("is refused when new writes reach exactly the same number", async () => {
    await write("k1");
    await takeBackup();
    await write("k2", "k3");
    const { nextChangesSince } = await read(removals);
    await restore();
    await write("n1", "n2");

    await expect(
      read(removals, { changesSince: nextChangesSince }),
    ).rejects.toThrow(CursorExpiredError);
  });

  it("is refused for the next page of a sync", async () => {
    await write("k1");
    await takeBackup();
    await write("k2", "k3");
    const { nextCursor } = await read(removals, {}, 1);
    expect(nextCursor).toBeDefined();
    await restore();
    await write("n1", "n2", "n3");

    await expect(read(removals, { cursor: nextCursor })).rejects.toThrow(
      CursorExpiredError,
    );
  });

  it("goes on when it is from before the backup", async () => {
    await write("k1");
    const { nextChangesSince } = await read(removals);
    await takeBackup();
    await write("k2");
    await restore();
    await write("n1", "n2");

    const page = await read(removals, { changesSince: nextChangesSince });
    expect(page.data.map((row) => row.recordKey).sort()).toEqual(["n1", "n2"]);
  });

  it("goes on for a position that an earlier version gave", async () => {
    await write("k1");
    const { nextChangesSince } = await read(removals);
    const { horizonChange, ...earlier } = decodeCursor(
      nextChangesSince!,
    ) as Extract<ReturnType<typeof decodeCursor>, { kind: "changes_since" }>;
    expect(horizonChange).toBeTypeOf("string");
    await write("k2");

    const page = await read(removals, { changesSince: encodeCursor(earlier) });
    expect(page.data.map((row) => row.recordKey)).toEqual(["k2"]);
  });

  it("goes on when its own change was compacted and nothing followed", async () => {
    await write("k1", "k2");
    const { nextChangesSince } = await read(removals);
    await db.batch([{ sql: "DELETE FROM record_changes", params: [] }]);

    const page = await read(removals, { changesSince: nextChangesSince });
    expect(page.data).toEqual([]);
  });
});
