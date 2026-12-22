import { describe, expect, it, vi } from "vitest";
import {
  expandedMember,
  memoizeChildRecords,
  type ResolvedExpansion,
} from "./pdpp-records-expand.js";

const parent = (recordKey: string, instance = "fixture") => ({
  instance,
  recordKey,
});

const relation: ResolvedExpansion = {
  name: "children",
  stream: "children",
  foreignKey: "parent",
  cardinality: "has_many",
  limit: 1,
  cursorField: "rank",
};

describe("request-local expansion scans", () => {
  it("scans once for two parents and preserves their separate answers", async () => {
    const row = (recordKey: string, parentKey: string, rank: number) => ({
      ...parent(recordKey),
      data: { parent: parentKey, rank },
      emittedAt: "2026-01-01T00:00:00Z",
    });
    const rows = [
      row("a-late", "a", 2),
      row("b-only", "b", 1),
      row("a-early", "a", 1),
    ];
    const load = vi.fn(async () => rows);
    const children = memoizeChildRecords(load);
    const expand = (reader: typeof children) =>
      Promise.all(
        ["a", "b"].map((key) =>
          expandedMember(reader, parent(key), [relation], undefined),
        ),
      );

    const result = await expand(children);
    expect(load).toHaveBeenCalledTimes(1);
    expect(result).toEqual(await expand(async () => rows));
    expect(result[0]).toMatchObject({
      children: { has_more: true, data: [{ data: { parent: "a", rank: 1 } }] },
    });
    expect(result[1]).toMatchObject({
      children: { has_more: false, data: [{ data: { parent: "b", rank: 1 } }] },
    });
  });

  it("propagates the same scan failure to all waiting parents", async () => {
    const failure = new Error("fixture read unavailable");
    const load = vi.fn(async () => {
      throw failure;
    });
    const children = memoizeChildRecords(load);
    await Promise.all(
      ["a", "b"].map((key) =>
        expect(
          expandedMember(children, parent(key), [relation], undefined),
        ).rejects.toBe(failure),
      ),
    );
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("separates child streams, instances, and new requests", async () => {
    const load = vi.fn(async (_instance: string, _stream: string) => []);
    const expansions = [
      relation,
      { ...relation, name: "notes", stream: "notes" },
    ];
    const children = memoizeChildRecords(load);
    await Promise.all(
      ["a", "b"].map((key) =>
        expandedMember(children, parent(key), expansions, undefined),
      ),
    );
    expect(load.mock.calls).toEqual([
      ["fixture", "children"],
      ["fixture", "notes"],
    ]);

    await expandedMember(
      children,
      parent("a", "another"),
      [relation],
      undefined,
    );
    await expandedMember(
      memoizeChildRecords(load),
      parent("a"),
      [relation],
      undefined,
    );
    expect(load.mock.calls.slice(2)).toEqual([
      ["another", "children"],
      ["fixture", "children"],
    ]);
  });
});
