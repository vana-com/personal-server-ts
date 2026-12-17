import { expect, it } from "vitest";
import { createMemoryStateTable } from "./memory-state-table.js";
import { describeStateTableContract } from "./state-table-contract.test-utils.js";

describeStateTableContract("memory", async () => createMemoryStateTable());

it("drops items and counters some time after their ttl", async () => {
  let now = 1_000_000;
  const table = createMemoryStateTable({ now: () => new Date(now) });
  const ttl = now / 1000 + 60;
  const item = { pk: "P", sk: "old", rev: 1, body: new Uint8Array(), ttl };
  const keep = { pk: "P", sk: "keep", rev: 1, body: new Uint8Array() };
  await table.write([
    { op: "put", item, if: "absent" },
    { op: "put", item: keep, if: "absent" },
  ]);
  await table.add({ pk: "P", sk: "count" }, 1, 5, ttl);
  now += 2 * 60_000;
  await table.write([{ op: "delete", key: { pk: "P", sk: "other" } }]);
  expect(await table.get(item)).toBeNull();
  expect(await table.get(keep)).toEqual(keep);
  expect(await table.add({ pk: "P", sk: "count" }, 1, 5, ttl + 999)).toBe(1);
});
