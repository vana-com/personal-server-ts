import { expect, it } from "vitest";
import { createReplicationDriver } from "./host-driver.js";
import type { ProgressReport } from "./coordinator.js";

it("does not let an old stop waiter turn off a restarted replication driver", async () => {
  const timers = new Map<number, () => void>();
  let nextTimer = 0;
  let complete!: (report: ProgressReport) => void;
  const pending = new Promise<ProgressReport>((resolve) => {
    complete = resolve;
  });
  const report = {
    receipts: [],
    waits: [],
    problems: [],
    quarantines: [],
    unsupported: [],
  } as unknown as ProgressReport;
  let steps = 0;
  const driver = createReplicationDriver({
    budget: { units: 20, bytes: 8 * 1024 * 1024 },
    stepper: {
      step: () => (steps++ === 0 ? pending : Promise.resolve(report)),
    },
    timers: {
      now: () => 0,
      setTimeout: (fn) => {
        const id = ++nextTimer;
        timers.set(id, fn);
        return id;
      },
      clearTimeout: (id) => {
        timers.delete(id as number);
      },
    },
  });
  driver.start();
  const firstStop = driver.stop(1);
  const secondStop = driver.stop(10);
  timers.get(1)!();
  expect(await firstStop).toBe(false);
  driver.start();
  complete(report);
  expect(await secondStop).toBe(true);
  expect(driver.status().state).toBe("running");
  for (let i = 0; i < 8; i++) await Promise.resolve();
  expect(steps).toBe(2);
  expect(await driver.stop(0)).toBe(true);
});
