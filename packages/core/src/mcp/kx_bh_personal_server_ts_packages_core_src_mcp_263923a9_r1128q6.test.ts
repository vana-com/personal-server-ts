import { expect, test, vi } from "vitest";
import { McpActivityRecorder } from "./activity.js";

test("MCP activity keeps elapsed time when the system clock moves backward", () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  const elapsed = vi.spyOn(performance, "now");
  try {
    vi.setSystemTime(new Date("2026-11-29T10:00:00.000Z"));
    elapsed.mockReturnValue(100);
    const recorder = new McpActivityRecorder();
    const id = recorder.start({ tool: "search" });

    vi.setSystemTime(new Date("2026-11-29T09:00:00.000Z"));
    elapsed.mockReturnValue(112.5);
    recorder.finish(id, { status: "succeeded" });

    expect(recorder.snapshot().events[0]).toMatchObject({
      startedAt: "2026-11-29T10:00:00.000Z",
      finishedAt: "2026-11-29T09:00:00.000Z",
      durationMs: 13,
    });
  } finally {
    elapsed.mockRestore();
    vi.useRealTimers();
  }
});
