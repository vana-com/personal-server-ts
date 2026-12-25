import { it, expect } from "vitest";
import { createMemoryStateTable } from "../state/memory-state-table.js";
import { CODEC, KEYS } from "../state/sign-in.test-utils.js";
import { createSharedLimiter } from "./shared-limits.js";

it("conditionally spends both address and total budgets across hosts", async () => {
  const buckets = createMemoryStateTable();
  let now = Date.now();
  const rate = { burst: 2, count: 1, perMs: 10000 };
  const limiter = () =>
    createSharedLimiter(
      "register",
      { source: rate, total: { ...rate, burst: 3 } },
      buckets,
      CODEC,
      KEYS.lookup,
      () => now,
    );
  const a = limiter(),
    b = limiter();
  const waits = await Promise.all([
    a.take("::ffff:192.0.2.1"),
    b.take("192.0.2.1"),
    a.take("192.0.2.1"),
  ]);
  expect(waits.sort()).toEqual([0, 0, 10]);
  expect(await b.take("192.0.2.2")).toBe(0);
  expect(await a.take("192.0.2.3")).toBe(10);
  now += 10000;
  expect(await a.take("192.0.2.1")).toBe(0);
});
