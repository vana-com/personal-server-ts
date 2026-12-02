import { expect, it, vi } from "vitest";
import { measure } from "./bench/measure.js";

vi.mock("node:fs", () => ({
  readFileSync: () => "VmRSS:\t1024 kB\nVmHWM:\t2048 kB\n",
  writeFileSync: () => undefined,
}));

it("reports nonnegative elapsed time when the wall clock steps backward", async () => {
  vi.useFakeTimers({
    toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval"],
  });
  vi.stubGlobal("gc", () => undefined);
  const clock = vi.spyOn(Date, "now").mockReturnValue(1_000);
  try {
    const pending = measure("publish", async () => {
      clock.mockReturnValue(200);
      return "finished";
    });
    await vi.advanceTimersByTimeAsync(300);
    const { result, report } = await pending;
    expect(result).toBe("finished");
    expect(report.ms).toBeGreaterThanOrEqual(0);
  } finally {
    clock.mockRestore();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  }
});
