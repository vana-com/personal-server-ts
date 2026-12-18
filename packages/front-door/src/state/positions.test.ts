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

it.each([false, true])(
  "advances without a read and never rewrites a retry (legacy=%s)",
  async (legacy) => {
    const table = createMemoryStateTable();
    const store = createStoredPositions(table, CODEC, KEYS.lookup);
    const first = {
      connector: "chat",
      namespace: "",
      controlVersion: 1,
      logPosition: 9,
      logHash: "0x" + "a".repeat(64),
    };
    const next = { ...first, logPosition: 10, logHash: "0x" + "b".repeat(64) };
    const advance = vi.spyOn(table, "advance");
    await store.save("id:1", first);
    const { pk, sk, body, rev } = advance.mock.calls[0]![0];
    if (legacy)
      await table.write([
        { op: "put", item: { pk, sk, body, rev }, if: "always" },
      ]);
    const reads = vi.spyOn(table, "get");
    expect(await store.save("id:1", next)).toEqual({ status: "ok" });
    expect(reads).not.toHaveBeenCalled();
    const before = await table.get({ pk, sk });
    expect(await store.save("id:1", next)).toEqual({ status: "ok" });
    expect(await table.get({ pk, sk })).toEqual(before);
    expect(await store.load("id:1", first)).toEqual(next);
  },
);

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
  expect(reads).toHaveBeenCalledTimes(1);
});
