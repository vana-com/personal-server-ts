import { expect, it } from "vitest";
import { createInventoryWriters } from "./inventory-writers.js";

it("counts overlapping inventory writes and releases each only once", () => {
  const tracker = createInventoryWriters();
  const initial = tracker.snapshot();
  const releaseA = tracker.beginInventoryWrite("a");
  const releaseB = tracker.beginInventoryWrite("b");
  expect(tracker.snapshot().active).toBe(2);
  releaseA();
  releaseA();
  expect(tracker.snapshot().active).toBe(1);
  releaseB();
  expect(tracker.snapshot().active).toBe(0);
  expect(tracker.snapshot().generation).not.toBe(initial.generation);
});

it("changes generation across a restart with matching idle counters", () => {
  const beforeRestart = createInventoryWriters().snapshot();
  const afterRestart = createInventoryWriters().snapshot();
  expect(beforeRestart.active).toBe(0);
  expect(afterRestart.active).toBe(0);
  expect(afterRestart.generation).not.toBe(beforeRestart.generation);
});
