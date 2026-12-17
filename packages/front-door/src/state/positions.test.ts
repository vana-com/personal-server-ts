import { expect, it } from "vitest";
import { createMemoryStateTable } from "./memory-state-table.js";
import { createStoredPositions } from "./positions.js";
import { CODEC, KEYS } from "./sign-in.test-utils.js";

it("bounds persisted positions and the serialized handoff even for thousands of sources", async () => {
  const table = createMemoryStateTable();
  const positions = createStoredPositions(table, CODEC, KEYS.lookup);
  const at = (i: number) => ({
    connector: "é".repeat(220) + i,
    namespace: "",
    controlVersion: 1,
    logPosition: 1,
  });
  for (let i = 0; i < 3600; i++) await positions.save("id:1", at(i));
  const restored = await createStoredPositions(table, CODEC, KEYS.lookup).of(
    "id:1",
  );
  expect(Buffer.byteLength(JSON.stringify(restored))).toBeLessThanOrEqual(
    512 * 1024,
  );
  expect(restored).toContainEqual(at(3599));
  expect(restored).not.toContainEqual(at(0));
});
