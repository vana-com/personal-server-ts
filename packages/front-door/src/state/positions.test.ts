import { expect, it, vi } from "vitest";
import { ConditionFailed } from "./state-table.js";
import { createMemoryStateTable } from "./memory-state-table.js";
import { createStoredPositions, MAX_SOURCES } from "./positions.js";
import { CODEC, KEYS } from "./sign-in.test-utils.js";
import { PositionLimit } from "../front/positions.js";

it("refuses excess sources without losing or freezing any previous position", async () => {
  const table = createMemoryStateTable();
  const positions = createStoredPositions(table, CODEC, KEYS.lookup);
  const at = (i: number) => ({
    connector: "é".repeat(220) + i,
    namespace: "",
    controlVersion: 1,
    logPosition: 1,
  });
  await expect(
    positions.save("id:1", { ...at(0), connector: "a".repeat(257) }),
  ).rejects.toThrow("Invalid source position");
  for (let i = 0; i < MAX_SOURCES - 1; i++) await positions.save("id:1", at(i));
  const other = createStoredPositions(table, CODEC, KEYS.lookup);
  const results = await Promise.allSettled([
    positions.save("id:1", at(MAX_SOURCES - 1)),
    other.save("id:1", at(MAX_SOURCES)),
  ]);
  expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  expect(results).toContainEqual({
    status: "rejected",
    reason: expect.any(PositionLimit),
  });
  expect(await other.load("id:1", at(0))).toEqual(at(0));
  const next = { ...at(0), logPosition: 2 };
  await other.save("id:1", next);
  expect(await positions.load("id:1", at(0))).toEqual(next);
});

it("requires the checked ancestor when advancing a stored hash", async () => {
  const positions = createStoredPositions(
    createMemoryStateTable(),
    CODEC,
    KEYS.lookup,
  );
  const first = {
    connector: "chat",
    namespace: "",
    controlVersion: 1,
    logPosition: 1,
    logHash: "0x" + "a".repeat(64),
  };
  const next = { ...first, logPosition: 2, logHash: "0x" + "b".repeat(64) };
  await positions.save("id:1", first);
  await expect(
    positions.save("id:1", next, { previousLogHash: next.logHash }),
  ).rejects.toThrow("Conflicting source histories");
  expect(await positions.load("id:1", first)).toEqual(first);
  await positions.save("id:1", next, { previousLogHash: first.logHash });
  expect(await positions.load("id:1", first)).toEqual(next);
});

it("trusts a compacted range only through the reported snapshot base", async () => {
  const positions = createStoredPositions(
    createMemoryStateTable(),
    CODEC,
    KEYS.lookup,
  );
  const saved = {
    connector: "chat",
    namespace: "",
    controlVersion: 1,
    logPosition: 3,
    logHash: "0x" + "a".repeat(64),
  };
  const next = { ...saved, logPosition: 5, logHash: "0x" + "b".repeat(64) };
  await positions.save("id:1", saved);
  await expect(positions.save("id:1", next, { logBase: 2 })).rejects.toThrow(
    "Conflicting",
  );
  await positions.save("id:1", next, { logBase: 3 });
  expect(await positions.load("id:1", saved)).toEqual(next);
});

it("stops before reading again when a conditional write loses its request", async () => {
  const table = createMemoryStateTable();
  const ended = new AbortController();
  const reads = vi.spyOn(table, "get");
  vi.spyOn(table, "write").mockImplementationOnce(async () => {
    ended.abort();
    throw new ConditionFailed(0);
  });
  const positions = createStoredPositions(table, CODEC, KEYS.lookup);
  const first = {
    connector: "chat",
    namespace: "",
    controlVersion: 1,
    logPosition: 1,
  };
  await expect(
    positions.save("id:1", first, { signal: ended.signal }),
  ).rejects.toMatchObject({ name: "AbortError" });
  expect(reads).toHaveBeenCalledTimes(2);
});
