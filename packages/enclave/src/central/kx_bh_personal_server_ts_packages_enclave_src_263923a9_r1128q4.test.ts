import { expect, it, vi } from "vitest";
import { drainWithTimeout } from "../agent/lifecycle.js";

it("clears the deadline when draining rejects early", async () => {
  vi.useFakeTimers();
  try {
    const failure = new Error("synthetic drain failure");
    const warn = vi.fn();
    await expect(
      drainWithTimeout(
        async () => {
          throw failure;
        },
        60_000,
        { warn },
      ),
    ).rejects.toBe(failure);
    expect(vi.getTimerCount()).toBe(0);
    expect(warn).not.toHaveBeenCalled();
  } finally {
    vi.useRealTimers();
  }
});
