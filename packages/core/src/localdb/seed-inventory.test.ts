import { expect, it, vi } from "vitest";
import { createInventoryWriters } from "../sync/inventory-writers.js";
import { createSeedIntake, type LocalSeedCapability } from "./seed.js";
import { importLegacySource } from "./legacy-import.js";

it("tracks seed intake while a stream is staged and releases it on failure", async () => {
  const inventoryWriters = createInventoryWriters();
  let rejectStage!: (error: Error) => void;
  const stage = vi.fn(
    () =>
      new Promise<never>((_, reject) => {
        rejectStage = reject;
      }),
  );
  const seed = {
    inventoryWriters,
    writer: { seedStatus: async () => ({ targetKnown: true, receipts: {} }) },
    staging: { stage },
  } as unknown as LocalSeedCapability;
  const intake = createSeedIntake(seed);
  const before = inventoryWriters.snapshot();
  const writing = intake.put("connector", "items", (async function* () {})());
  await vi.waitFor(() => expect(stage).toHaveBeenCalled());
  expect(inventoryWriters.snapshot().active).toBe(1);
  rejectStage(new Error("failed"));
  await expect(writing).rejects.toThrow("failed");
  const after = inventoryWriters.snapshot();
  expect(after.active).toBe(0);
  expect(after.generation).not.toBe(before.generation);
});

it("tracks a legacy import and releases its lease on a database failure", async () => {
  const inventoryWriters = createInventoryWriters();
  let rejectQuery!: (error: Error) => void;
  const query = vi.fn(
    () =>
      new Promise<never>((_, reject) => {
        rejectQuery = reject;
      }),
  );
  const before = inventoryWriters.snapshot();
  const importing = importLegacySource(
    { inventoryWriters, db: { query } } as never,
    {} as never,
    { target: { connectionId: "x", connector: "x", stream: "x" } } as never,
  );
  expect(inventoryWriters.snapshot().active).toBe(1);
  rejectQuery(new Error("database failed"));
  await expect(importing).rejects.toThrow("database failed");
  const after = inventoryWriters.snapshot();
  expect(after.active).toBe(0);
  expect(after.generation).not.toBe(before.generation);
});
