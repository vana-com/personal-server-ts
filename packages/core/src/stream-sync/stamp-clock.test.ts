import { afterEach, expect, it, vi } from "vitest";
import { createRegistryStampClock } from "./stamp-clock.js";

afterEach(() => vi.useRealTimers());

it("uses registry time and monotonic elapsed, never a fast device wall clock", async () => {
  vi.spyOn(Date, "now").mockReturnValue(3_601_000);
  let monotonic = 10;
  const clock = createRegistryStampClock({ monotonicNow: () => monotonic });
  expect(clock.now()).toBeNull();
  expect(clock.lastSample()).toBeNull();
  clock.refresh(1000);
  expect(clock.now()).toBe(1000);
  monotonic = 12.9;
  expect(clock.now()).toBe(1002);
  expect(clock.lastSample()).toBe(1000);
  clock.refresh(999);
  expect(clock.now()).toBe(1002);
  monotonic = 14;
  expect(clock.now()).toBe(1004);
  expect(clock.lastSample()).toBe(1000);
  vi.restoreAllMocks();
});

it("waits for a fresh epoch after restart, preserving no wall-time fallback", async () => {
  vi.useFakeTimers();
  const clock = createRegistryStampClock({
    monotonicNow: () => 0,
    waitTimeoutMs: 20,
  });
  const pending = clock.waitUntil();
  clock.refresh(1000);
  await vi.advanceTimersByTimeAsync(5);
  expect(await pending).toBe(1000);
  const restarted = createRegistryStampClock({
    monotonicNow: () => 0,
    waitTimeoutMs: 20,
  });
  expect(restarted.now()).toBeNull();
  const blocked = expect(restarted.waitUntil()).rejects.toThrow(
    "registry clock unavailable",
  );
  await vi.advanceTimersByTimeAsync(20);
  await blocked;
});

it("does not synthesize a tick while waiting for a losing run-id tie", async () => {
  vi.useFakeTimers();
  let mono = 0;
  const clock = createRegistryStampClock({ monotonicNow: () => mono });
  clock.refresh(1000);
  let settled = false;
  const pending = clock.waitUntil(1000).then((n) => {
    settled = true;
    return n;
  });
  await vi.advanceTimersByTimeAsync(5);
  expect(settled).toBe(false);
  expect(clock.now()).toBe(1000);
  mono = 1;
  await vi.advanceTimersByTimeAsync(5);
  expect(await pending).toBe(1001);
});
