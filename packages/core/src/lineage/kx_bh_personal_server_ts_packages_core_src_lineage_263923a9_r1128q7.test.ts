import { expect, it, vi } from "vitest";
import { prepareLineage } from "./lineage.js";

it("accepts an explicit root without consulting the local source index", async () => {
  const listScopes = vi.fn(() => {
    throw new Error("Source index temporarily unavailable");
  });
  const getDataPoint = vi.fn(async () => null);

  await expect(
    prepareLineage({
      scope: "fixtures.summary",
      field: [],
      serverOwner: "0x000000000000000000000000000000000000dead",
      storage: { listScopes },
      gateway: { getDataPoint },
      now: () => new Date("2026-01-01T00:00:00.000Z"),
    }),
  ).resolves.toEqual({ sources: [], writtenAt: "2026-01-01T00:00:00.000Z" });
  expect(listScopes).not.toHaveBeenCalled();
  expect(getDataPoint).not.toHaveBeenCalled();
});
