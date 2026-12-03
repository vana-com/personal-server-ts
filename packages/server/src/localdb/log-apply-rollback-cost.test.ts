import { expect, it } from "vitest";
import { submitBatch } from "../../../core/src/localdb/driver.js";
import { openLocalDb } from "../../../core/src/localdb/open.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import { openSqlite3Cli } from "./sqlite3-cli-driver.test-utils.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

const cli = process.env.LOCALDB_SQLITE3_CLI;
const drivers: [string, () => SqlDriver][] = [
  ["Node", () => openBetterSqlite3(":memory:")],
  ...(cli
    ? [
        ["SQLite 3.22", () => openSqlite3Cli(cli, ":memory:")] as [
          string,
          () => SqlDriver,
        ],
      ]
    : []),
];

it.each(drivers)(
  "looks up only affected keys when undoing 10,000 changes in a vault of 100,000 records on %s",
  async (label, open) => {
    const raw = open();
    const query = raw.query.bind(raw);
    const batch = raw.batch.bind(raw);
    let undoMs = 0;
    const scans: string[] = [];
    let explained = 0;
    raw.batch = async (statements) => {
      if (!statements.some(({ sql }) => sql.includes("log_apply_recording=-1")))
        return batch(statements);
      const began = performance.now();
      const result = await batch(statements);
      undoMs = performance.now() - began;
      for (const { sql, params } of statements) {
        if (
          !sql.includes("log_apply_before_") &&
          !sql.includes("log_apply_touched_")
        )
          continue;
        const plan = await query<{ detail: string }>(
          `EXPLAIN QUERY PLAN ${sql}`,
          params,
        );
        explained++;
        for (const { detail } of plan) {
          const scanned = /\bSCAN (?:TABLE )?(\w+)/.exec(detail)?.[1];
          if (
            scanned &&
            !scanned.startsWith("log_apply_") &&
            !["old", "dirty", "CONSTANT", "SUBQUERY"].includes(scanned)
          )
            scans.push(detail);
        }
      }
      return result;
    };
    const db = await openLocalDb(raw, {
      owner: "0xabc",
      network: "test",
      deviceId: "rollback-cost",
    });
    try {
      await db.batch([
        {
          sql: `INSERT INTO records(connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,body,body_sha256)
              WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<100000)
              SELECT 'c','s',printf('h%08d',i),printf('k%08d',i),1,'r','original','body' FROM n`,
        },
      ]);
      await expect(
        submitBatch(
          db,
          [
            {
              sql: "UPDATE records SET body='provisional', body_sha256='p', stamp_o=2 WHERE rowid % 10 = 0",
            },
          ],
          Object.assign(() => {}, {
            afterCommit() {
              throw new Error("overtaken");
            },
          }),
        ),
      ).rejects.toThrow("overtaken");
      expect(explained).toBeGreaterThan(0);
      expect(scans).toEqual([]);
      if (label === "Node") expect(undoMs).toBeLessThan(1_000);
      expect(
        await db.query("SELECT count(*) c FROM records WHERE body<>'original'"),
      ).toEqual([{ c: 0 }]);
    } finally {
      await db.close();
    }
  },
  180_000,
);
