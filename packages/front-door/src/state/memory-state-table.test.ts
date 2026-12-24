import { describeSharedState } from "./shared-contract.test-utils.js";
import { describe, expect, it } from "vitest";
import {
  createMemoryStateTable,
  StateTableFullError,
} from "./memory-state-table.js";
import { ConditionFailed, type Item, type WriteOp } from "./state-table.js";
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

describe("when full", () => {
  const item = (sk: string, rev = 1, size = 10): Item => ({
    pk: "P",
    sk,
    rev,
    body: new Uint8Array(size),
  });
  const create = (sk: string, size?: number): WriteOp => ({
    op: "put",
    item: item(sk, 1, size),
    if: "absent",
  });
  const replace = (sk: string, rev: number, size?: number): WriteOp => ({
    op: "put",
    item: item(sk, rev + 1, size),
    if: { rev },
  });
  const isFull = (write: Promise<unknown>) =>
    expect(write).rejects.toBeInstanceOf(StateTableFullError);

  it("refuses writes that only add records, and nothing else", async () => {
    const table = createMemoryStateTable({ maxRecords: 3 });
    await table.write([create("a"), create("b")]);
    await isFull(table.write([create("c"), create("d")]));
    expect(await table.get(item("c"))).toBeNull();
    await table.write([create("c")]);
    await isFull(table.write([create("d")]));
    await isFull(table.write([{ op: "put", item: item("d"), if: "always" }]));
    await isFull(
      table.write([{ op: "check", key: item("a"), rev: 1 }, create("d")]),
    );

    // Changes go through, also one that adds a record, and one that grows.
    await table.write([replace("a", 1, 5000), create("link")]);
    await table.write([replace("a", 2), replace("link", 1)]);
    expect(await table.add({ pk: "P", sk: "count" }, 1, 5, 9e9)).toBe(1);
    await expect(table.write([replace("a", 1)])).rejects.toBeInstanceOf(
      ConditionFailed,
    );

    for (const sk of ["a", "b", "link"])
      await table.write([{ op: "delete", key: item(sk) }]);
    await table.write([create("d")]);
    await isFull(table.write([create("e")]));
  });

  it("counts bytes exactly through every kind of change", async () => {
    // Each item is 3 bytes of key and its body.
    const table = createMemoryStateTable({ maxBytes: 100 });
    await isFull(table.write([create("aa", 98)]));
    await table.write([create("aa", 97)]);
    await isFull(table.write([create("bb", 0)]));
    await table.write([replace("aa", 1, 40)]);
    await isFull(table.write([create("bb", 55)]));
    await table.write([create("bb", 54)]);
    await table.write([{ op: "put", item: item("bb", 9, 4), if: "always" }]);
    await isFull(table.write([create("cc", 48)]));
    await table.write([{ op: "delete", key: item("bb") }]);
    await table.write([create("cc", 54)]);
    await isFull(table.write([create("dd", 0)]));
  });

  it("has room again after abandoned records expire", async () => {
    let now = 1_000_000;
    const table = createMemoryStateTable({
      maxRecords: 1,
      now: () => new Date(now),
    });
    const ttl = now / 1000 + 60;
    await table.write([
      { op: "put", item: { ...item("old"), ttl }, if: "absent" },
    ]);
    await isFull(table.write([create("new")]));
    now += 2 * 60_000;
    await table.write([create("new")]);
  });
});
describeSharedState("memory", async () => createMemoryStateTable());
