import { describe, expect, it, vi } from "vitest";
import { listAccessLogsContract } from "./access-logs.js";

describe("access-log pagination", () => {
  it("uses the default bounds when a saved page value cannot be represented as an integer", async () => {
    const read = vi.fn().mockResolvedValue([]);
    await listAccessLogsContract({
      accessLogReader: { read } as Parameters<
        typeof listAccessLogsContract
      >[0]["accessLogReader"],
      limit: "9007199254740993",
      offset: "9007199254740993",
    });
    expect(read).toHaveBeenCalledWith({ limit: 50, offset: 0 });
  });
});
