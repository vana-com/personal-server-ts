import { expect, it } from "vitest";
import { createRecordQuery, type StoredRecord } from "./query.js";

it("treats a legacy record key that looks like a v2 cursor as a key", async () => {
  const cursor = `v2.${Buffer.from(JSON.stringify(["000001", "a"])).toString("base64url")}`;
  const rows = [
    { stream: "s", record_key: "000001", pk_hash: "a", body: "{}", stamp_o: 1 },
    {
      stream: "s",
      record_key: cursor,
      pk_hash: "token",
      body: "{}",
      stamp_o: 1,
    },
    { stream: "s", record_key: "z", pk_hash: "z", body: "{}", stamp_o: 1 },
  ];
  const db = {
    async query<T>(sql: string, params: readonly unknown[] = []) {
      if (sql.startsWith("SELECT 1 AS present")) {
        return rows.some((row) => row.record_key === params[2])
          ? [{ present: 1 } as T]
          : [];
      }
      let result = rows.filter((row) => row.stream === params[1]);
      if (sql.includes("AND (record_key, pk_hash) > (?, ?)")) {
        result = result.filter(
          (row) =>
            row.record_key > String(params[2]) ||
            (row.record_key === params[2] && row.pk_hash > String(params[3])),
        );
      } else if (sql.includes("AND record_key > ?")) {
        result = result.filter((row) => row.record_key > String(params[2]));
      }
      result.sort(
        (a, b) =>
          a.record_key.localeCompare(b.record_key) ||
          a.pk_hash.localeCompare(b.pk_hash),
      );
      const limit = Number(params.at(-1));
      return result.slice(0, limit) as T[];
    },
  };
  const query = createRecordQuery(db);
  const page = await query.listRecords({
    connectionId: "c",
    stream: "s",
    cursor,
    limit: 10,
  });
  expect(page.records.map((record: StoredRecord) => record.recordKey)).toEqual([
    "z",
  ]);
});

it("rejects a stream scan when records change between pages", async () => {
  let sequence = 1;
  let changed = false;
  const rows = Array.from({ length: 101 }, (_, index) => ({
    stream: "s",
    record_key: String(index).padStart(3, "0"),
    pk_hash: String(index).padStart(3, "0"),
    body: JSON.stringify({ version: 1 }),
    stamp_o: 1,
  }));
  const db = {
    async query<T>(sql: string, params: readonly unknown[] = []) {
      if (sql.includes("view_versions")) return [{ version: sequence }] as T[];
      if (sql.includes("AND pk_hash > ?") && !changed) {
        changed = true;
        rows[100]!.body = JSON.stringify({ version: 2 });
        sequence += 1;
      }
      const cursor = sql.includes("AND pk_hash > ?")
        ? String(params[2])
        : undefined;
      const page = rows
        .filter(
          (row) =>
            row.stream === params[1] &&
            (cursor === undefined || row.pk_hash > cursor),
        )
        .sort((a, b) => a.pk_hash.localeCompare(b.pk_hash))
        .slice(0, 100);
      return page as T[];
    },
  };
  const query = createRecordQuery(db);
  const observed: StoredRecord[] = [];
  await expect(
    (async () => {
      for await (const row of query.streamRecords("c", "s")) observed.push(row);
    })(),
  ).rejects.toThrow("record stream changed during scan");
  expect(observed).toHaveLength(100);
});
