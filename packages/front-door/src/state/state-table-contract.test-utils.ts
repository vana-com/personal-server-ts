import { describe, expect, it } from "vitest";
import {
  ConditionFailed,
  MAX_WRITE_OPS,
  type Item,
  type StateTable,
  type WriteOp,
} from "./state-table.js";

const inAnHour = () => Math.ceil(Date.now() / 1000) + 3600;

const item = (sk: string, rev = 1, body = `${sk}@${rev}`): Item => ({
  pk: "P",
  sk,
  rev,
  body: new TextEncoder().encode(body),
});
const create = (sk: string): WriteOp => ({
  op: "put",
  item: item(sk),
  if: "absent",
});
const replace = (sk: string, rev: number, body?: string): WriteOp => ({
  op: "put",
  item: item(sk, rev + 1, body),
  if: { rev },
});

/** What every `StateTable` must do. `open` gives an empty table each time. */
export function describeStateTableContract(
  name: string,
  open: () => Promise<StateTable>,
): void {
  describe(`StateTable contract: ${name}`, () => {
    const failedAt = async (write: Promise<void>) => {
      const error = await write.then(
        () => undefined,
        (err: unknown) => err,
      );
      expect(error).toBeInstanceOf(ConditionFailed);
      return (error as ConditionFailed).index;
    };

    it("returns exactly what was put, and null for anything else", async () => {
      const table = await open();
      const body = Uint8Array.from({ length: 256 }, (_, byte) => byte);
      const ttl = inAnHour();
      await table.write([
        {
          op: "put",
          item: { pk: "P", sk: "a", rev: 7, body, ttl },
          if: "absent",
        },
        {
          op: "put",
          item: { ...item("b"), body: new Uint8Array() },
          if: "always",
        },
      ]);
      const read = await table.get({ pk: "P", sk: "a" });
      expect(read).toEqual({ pk: "P", sk: "a", rev: 7, body, ttl });
      expect((await table.get({ pk: "P", sk: "b" }))?.body).toHaveLength(0);
      expect(await table.get({ pk: "P", sk: "A" })).toBeNull();
      expect(await table.get({ pk: "p", sk: "a" })).toBeNull();
    });

    it("is not changed through the bytes it was given or gave", async () => {
      const table = await open();
      const given = item("a");
      await table.write([{ op: "put", item: given, if: "absent" }]);
      given.body.fill(0);
      (await table.get(given))!.body.fill(0);
      (await table.query("P", "a"))[0]!.body.fill(0);
      expect((await table.get(given))?.body).toEqual(item("a").body);
    });

    it("queries one pk by the start of sk, in order", async () => {
      const table = await open();
      await table.write([create("C#2"), create("D#1"), create("C#10")]);
      await table.write([
        { op: "put", item: { ...item("C#3"), pk: "Q" }, if: "absent" },
      ]);
      const found = await table.query("P", "C#");
      expect(found).toEqual([item("C#10"), item("C#2")]);
      expect(await table.query("P", "E#")).toEqual([]);
    });

    it("finds more than one page of items", async () => {
      const table = await open();
      const names = Array.from({ length: 60 }, (_, i) => `C#${100 + i}`);
      const body = new Uint8Array(30_000);
      for (const sk of names)
        await table.write([
          { op: "put", item: { ...item(sk), body }, if: "absent" },
        ]);
      const found = await table.query("P", "C#");
      expect(found.map(({ sk }) => sk)).toEqual(names);
      const latest = await table.query("P", "C#", 32);
      const earlier = await table.query("P", "C#", 32, latest[0]!.sk);
      expect([...earlier, ...latest].map(({ sk }) => sk)).toEqual(names);
    });

    it("writes only when every condition holds, and names the first that did not", async () => {
      const table = await open();
      await table.write([create("a"), create("b")]);
      expect(await failedAt(table.write([create("c"), create("a")]))).toBe(1);
      expect(
        await failedAt(
          table.write([create("c"), replace("a", 2), replace("b", 9)]),
        ),
      ).toBe(1);
      expect(
        await failedAt(
          table.write([
            replace("a", 1),
            { op: "delete", key: { pk: "P", sk: "b" } },
            { op: "check", key: { pk: "P", sk: "missing" }, rev: 1 },
          ]),
        ),
      ).toBe(2);
      expect(await failedAt(table.write([replace("missing", 1)]))).toBe(0);
      expect(await table.query("P", "a")).toEqual([item("a")]);
      expect(await table.query("P", "b")).toEqual([item("b")]);
      expect(await table.query("P", "c")).toEqual([]);

      await table.write([
        { op: "check", key: { pk: "P", sk: "a" }, rev: 1 },
        replace("b", 1),
        create("c"),
      ]);
      expect((await table.query("P", "b"))[0]?.rev).toBe(2);
      await table.write([
        { op: "delete", key: { pk: "P", sk: "b" } },
        { op: "delete", key: { pk: "P", sk: "missing" } },
      ]);
      expect(await table.get({ pk: "P", sk: "b" })).toBeNull();
    });

    it(`takes 1 to ${MAX_WRITE_OPS} operations, each on another key`, async () => {
      const table = await open();
      const many = (count: number) =>
        Array.from({ length: count }, (_, i) => create(`m${i}`));
      await expect(table.write([])).rejects.toThrow();
      await expect(table.write(many(MAX_WRITE_OPS + 1))).rejects.toThrow();
      await expect(
        table.write([create("a"), { op: "delete", key: item("a") }]),
      ).rejects.toThrow();
      expect(await table.query("P", "m")).toEqual([]);
      await table.write(many(MAX_WRITE_OPS));
      expect(await table.query("P", "m")).toHaveLength(MAX_WRITE_OPS);
    });

    it("lets one of many simultaneous writers win, for all of its items", async () => {
      const table = await open();
      await table.write([create("a"), create("b")]);
      const outcomes = await Promise.allSettled(
        Array.from({ length: 10 }, (_, writer) =>
          // Half of them name the two items the other way round.
          table.write(
            (writer % 2 ? ["a", "b"] : ["b", "a"]).map((sk) =>
              replace(sk, 1, `writer ${writer}`),
            ),
          ),
        ),
      );
      const won = outcomes.flatMap(({ status }, writer) =>
        status === "fulfilled" ? [writer] : [],
      );
      expect(won).toHaveLength(1);
      for (const outcome of outcomes)
        if (outcome.status === "rejected")
          expect(outcome.reason).toBeInstanceOf(ConditionFailed);
      for (const sk of ["a", "b"])
        expect(await table.get({ pk: "P", sk })).toEqual(
          item(sk, 2, `writer ${won[0]}`),
        );
    });

    it("counts up to max and down to 0, one step at a time", async () => {
      const table = await open();
      const key = { pk: "P", sk: "D#1" };
      const ttl = inAnHour();
      expect(await table.add(key, -1, 3, ttl)).toBeNull();
      const added = await Promise.all(
        Array.from({ length: 10 }, () => table.add(key, 1, 3, ttl)),
      );
      expect(added.filter((value) => value !== null).sort()).toEqual([1, 2, 3]);
      expect(await table.add(key, -1, 3, ttl)).toBe(2);
      // The limit was lowered meanwhile: no more up, still down.
      expect(await table.add(key, 1, 1, ttl)).toBeNull();
      expect(await table.add(key, -1, 1, ttl)).toBe(1);
      expect(await table.add({ ...key, sk: "D#2" }, 1, 3, ttl)).toBe(1);
    });
  });
}
