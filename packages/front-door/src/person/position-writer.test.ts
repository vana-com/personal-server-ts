import { expect, it, vi } from "vitest";
import { deferred, settle } from "../front/clock.test-utils.js";
import { createPositionWriter } from "./position-writer.js";

const at = (
  controlVersion: number,
  logPosition: number,
  connector = "chat",
) => ({ connector, namespace: "", controlVersion, logPosition });

it.each([at(2, 0), at(3, 1)])(
  "preserves a newer control checkpoint after a late behind ($controlVersion)",
  async (next) => {
    const blocked = deferred<"behind">();
    const save = vi
      .fn(async () => "ok" as "ok" | "behind")
      .mockImplementationOnce(() => blocked.promise);
    const invalidate = vi.fn();
    const writer = createPositionWriter(save, invalidate);
    writer.stage(at(1, 20), "permit")();
    writer.stage(at(2, 0), "permit")();
    writer.stage(next, "permit")();
    await settle();
    expect(save).toHaveBeenCalledTimes(1);
    blocked.resolve("behind");
    await settle();
    expect(invalidate).toHaveBeenCalledWith(at(1, 20), "behind");
    expect(save).toHaveBeenLastCalledWith(
      { position: next, permit: "permit" },
      expect.any(AbortSignal),
    );
    expect(writer.size).toBe(0);
  },
);

it("rotates failed saves behind ready work, backs off, and retries only the newest position", async () => {
  vi.useFakeTimers();
  try {
    const calls: string[] = [];
    const writer = createPositionWriter(async ({ position: p }) => {
      calls.push(p.connector + p.logPosition);
      if (p.logPosition === 1) throw new Error("busy");
      return "ok";
    }, vi.fn());
    const release = writer.stage(at(1, 1), "permit");
    expect(calls).toEqual([]);
    release();
    for (let i = 0; i < 8; i++)
      writer.stage(at(1, 2, "source" + i), "permit")();
    await vi.advanceTimersByTimeAsync(1);
    expect(calls).toHaveLength(9);
    writer.stage(at(1, 2), "permit")();
    writer.stage(at(1, 3), "permit")();
    await vi.advanceTimersByTimeAsync(98);
    expect(calls).toHaveLength(9);
    await vi.advanceTimersByTimeAsync(1);
    expect(calls.at(-1)).toBe("chat3");
    expect(writer.size).toBe(0);
    writer.close();
  } finally {
    vi.useRealTimers();
  }
});

it("retires staged work from a conflicting history and cancels in-flight saves on close", async () => {
  const held = deferred<"conflict">();
  const invalidate = vi.fn();
  const signals: AbortSignal[] = [];
  const writer = createPositionWriter(async (_, signal) => {
    signals.push(signal);
    return held.promise;
  }, invalidate);
  writer.stage(at(1, 1), "permit")();
  const later = writer.stage(at(1, 2), "permit");
  held.resolve("conflict");
  await settle();
  later();
  expect(signals).toHaveLength(1);
  expect(invalidate).toHaveBeenCalledWith(at(1, 1), "conflict");
  writer.stage(at(1, 3), "permit")();
  writer.close();
  expect(signals[1]?.aborted).toBe(true);
  expect(writer.size).toBe(0);
});

it("flushes the queue four at a time on drain and aborts only at the deadline", async () => {
  vi.useFakeTimers();
  try {
    const saves = Array.from({ length: 6 }, () => deferred<"ok">());
    const calls: string[] = [];
    const signals: AbortSignal[] = [];
    const writer = createPositionWriter(async ({ position }, signal) => {
      signals.push(signal);
      calls.push(position.connector);
      return saves[calls.length - 1]!.promise;
    }, vi.fn());
    for (let i = 0; i < saves.length; i++)
      writer.stage(at(1, 1, "s" + i), "permit")();
    const drained = writer.close(500);
    writer.stage(at(1, 1, "late"), "permit")();
    expect(writer.size).toBe(6);
    expect(calls).toHaveLength(4);
    saves[2]!.resolve("ok");
    saves[3]!.resolve("ok");
    await vi.advanceTimersByTimeAsync(499);
    expect(calls).toEqual(["s0", "s1", "s2", "s3", "s4", "s5"]);
    expect(signals.some((s) => s.aborted)).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    await drained;
    expect(signals.every((s) => s.aborted)).toBe(true);
    expect(writer.size).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});
