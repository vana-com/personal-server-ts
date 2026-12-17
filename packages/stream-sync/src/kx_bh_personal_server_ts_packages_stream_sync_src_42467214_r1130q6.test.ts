import { expect, it } from "vitest";
import { frameOfBody, readFrames } from "./frames.js";

it("closes the byte source when a frame consumer stops early", async () => {
  const bytes = frameOfBody(
    { h: "0".repeat(64), k: "1".repeat(64), n: 0, o: 0, r: "fixture" },
    new Uint8Array(),
  );
  let closed = 0;
  async function* source() {
    try {
      yield bytes;
      yield bytes;
    } finally {
      closed += 1;
    }
  }
  for await (const frame of readFrames(source())) {
    expect(frame.envelope.r).toBe("fixture");
    break;
  }
  expect(closed).toBe(1);
});
