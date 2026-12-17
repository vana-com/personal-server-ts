import { expect, it } from "vitest";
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
