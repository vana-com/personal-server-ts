import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";

it("bounds callbacks and heap for five overlapping 4096-source releases", () => {
  const child = new URL("./position-pressure-child.mjs", import.meta.url);
  const output = execFileSync(
    process.execPath,
    ["--max-old-space-size=160", fileURLToPath(child)],
    { encoding: "utf8", timeout: 15000 },
  );
  const stats = JSON.parse(output);
  expect(stats.peak).toBe(4);
  expect(stats.queued).toBe(4096);
  expect(stats.remaining).toBe(0);
  expect(stats.duplicates).toBe(0);
  expect(stats.saved).toBe(4096);
  expect(stats.wrongHead).toBe(0);
  expect(stats.heap).toBeLessThan(80 * 1024 * 1024);
});
