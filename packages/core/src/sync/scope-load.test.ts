import { describe, expect, it, vi } from "vitest";
import {
  failedLoad,
  loadPlaces,
  takePlaces,
  type ScopeLoad,
} from "./scope-load.js";

const loaded = (scope: string): ScopeLoad => ({ scope, state: "loaded" });
const failed = (scope: string) => failedLoad(scope, "storage_unavailable");
const deleted = (scope: string): ScopeLoad => ({ scope, state: "deleted" });
const absent = (scope: string): ScopeLoad => ({ scope, state: "absent" });
const over = (scope: string) => failedLoad(scope, "over_limit");

describe("the places of a limited search", () => {
  it("go to what loaded, in the order asked and by name within a pattern", () => {
    expect(
      takePlaces(
        ["b.*", "a.x", "a.*", "b.y"],
        [loaded("a.x"), loaded("a.b"), loaded("b.y"), loaded("b.x")],
        3,
      ),
    ).toEqual([loaded("b.x"), loaded("b.y"), loaded("a.x"), over("a.b")]);
  });

  it("are not used by what has nothing to search, named or under a pattern", () => {
    const loads = [
      deleted("a.x"),
      failed("b.x"),
      absent("c.x"),
      absent("d.*"),
      deleted("e.a"),
      failed("e.b"),
      loaded("e.c"),
      loaded("e.d"),
    ];
    const asked = ["a.x", "b.x", "c.x", "d.*", "e.*"];
    expect(takePlaces(asked, loads, 1)).toEqual([
      ...loads.slice(0, 7),
      over("e.d"),
    ]);
  });

  it("count a scope once when a later pattern loads it again", async () => {
    const states: Record<string, ScopeLoad[]> = {
      "b.x": [deleted("b.x")],
      "a.*": [loaded("a.x"), loaded("a.y")],
    };
    const load = vi.fn(async (scopes: string[]) =>
      scopes.flatMap((scope) => states[scope] ?? [loaded(scope)]),
    );
    expect(await loadPlaces(["a.x", "b.x", "a.*"], 2, load)).toEqual([
      loaded("a.x"),
      deleted("b.x"),
      loaded("a.y"),
    ]);
  });

  it("keep the latest state of a scope that a later pattern loaded again", async () => {
    const batches: ScopeLoad[][] = [
      [deleted("a.x")],
      [loaded("a.x"), loaded("a.y")],
    ];
    const load = vi.fn(async () => batches.shift() ?? []);
    expect(await loadPlaces(["a.x", "a.*"], 1, load)).toEqual([
      loaded("a.x"),
      over("a.y"),
    ]);
  });

  it("are filled by loading no more than they need", async () => {
    const states: Record<string, ScopeLoad> = {
      "a.x": deleted("a.x"),
      "b.x": failed("b.x"),
    };
    const load = vi.fn(async (scopes: string[]) =>
      scopes.map((scope) => states[scope] ?? loaded(scope)),
    );
    const asked = ["a.x", "b.x", "c.x", "d.x", "e.x"];
    expect(await loadPlaces(asked, 2, load)).toEqual([
      deleted("a.x"),
      failed("b.x"),
      loaded("c.x"),
      loaded("d.x"),
      over("e.x"),
    ]);
    expect(load.mock.calls.flat(2)).toEqual(asked.slice(0, 4));
  });

  it("stop being looked for in an outage, and name all that was not tried", async () => {
    const asked = Array.from({ length: 500 }, (_, i) => `a.s${i}`);
    const load = vi.fn(async (scopes: string[]) => scopes.map(failed));
    const loads = await loadPlaces(asked, 1, load);
    expect(load.mock.calls.flat(2)).toHaveLength(21);
    expect(loads.map(({ scope }) => scope).sort()).toEqual([...asked].sort());
    expect(loads.at(-1)).toEqual(over("a.s499"));
  });
});
