import { expect, it, vi } from "vitest";
import { createReport, silenceConsole, type EventName } from "./report.js";

const ID = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";

it("writes fixed names, numbers and random IDs, and counts what has a metric", () => {
  const lines: string[] = [];
  const report = createReport(
    (line) => void lines.push(line),
    () => new Date(0),
  );
  report("http-request", { requestId: ID, status: 200, ms: 12.6 });
  report("handoff-refused", { slotId: ID, refusal: "nonce" });
  expect(lines.map((line) => JSON.parse(line))).toEqual([
    {
      time: "1970-01-01T00:00:00.000Z",
      event: "http-request",
      requestId: ID,
      status: 200,
      ms: 13,
    },
    {
      time: "1970-01-01T00:00:00.000Z",
      event: "handoff-refused",
      slotId: ID,
      refusal: "nonce",
    },
  ]);
  expect(report.takeCounts()).toEqual({ requests: 1, "refusals:nonce": 1 });
  expect(report.takeCounts()).toEqual({});
});

it("drops everything else, also when a type was cast away", () => {
  const lines: string[] = [];
  const report = createReport((line) => void lines.push(line));
  report("SECRET" as EventName);
  report("fatal", {
    requestId: "0x1111111111111111111111111111111111111111",
    slotId: "SECRET",
    refusal: "SECRET" as never,
    status: "SECRET" as never,
    ...{ owner: "SECRET" },
  });
  expect(lines).toHaveLength(1);
  expect(JSON.parse(lines[0]!)).toEqual({
    time: expect.any(String),
    event: "fatal",
  });
});

it("keeps what others give to the console out of the log", () => {
  const lines: string[] = [];
  const before = { ...console };
  const write = vi.spyOn(process.stdout, "write").mockReturnValue(true);
  try {
    silenceConsole(createReport((line) => void lines.push(line)));
    console.error("SECRET", new Error("SECRET"));
    console.info("SECRET");
    expect(write).not.toHaveBeenCalled();
  } finally {
    Object.assign(console, before);
    write.mockRestore();
  }
  expect(lines).toHaveLength(2);
  expect(lines.join("")).not.toContain("SECRET");
});
