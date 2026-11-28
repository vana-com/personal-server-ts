import { describe, expect, it, vi } from "vitest";
import { McpActivityRecorder } from "./activity.js";

describe("MCP activity elapsed time", () => {
  it("uses a monotonic duration when the wall clock moves backward", () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    let ticks = 1000;
    const monotonic = vi
      .spyOn(globalThis.performance, "now")
      .mockImplementation(() => ticks);
    try {
      vi.setSystemTime(new Date("2026-11-28T18:00:00.000Z"));
      const recorder = new McpActivityRecorder();
      const id = recorder.start({ tool: "list_granted_scopes" });

      ticks += 120;
      vi.setSystemTime(new Date("2026-11-28T17:59:59.000Z"));
      recorder.finish(id, { status: "succeeded" });

      expect(recorder.snapshot().events[0]).toMatchObject({
        startedAt: "2026-11-28T18:00:00.000Z",
        finishedAt: "2026-11-28T17:59:59.000Z",
        durationMs: 120,
      });
    } finally {
      monotonic.mockRestore();
      vi.useRealTimers();
    }
  });
});
