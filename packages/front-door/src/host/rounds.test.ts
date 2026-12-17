import { expect, it, vi } from "vitest";
import { findPcr0 } from "./proof.js";
import { lines } from "./rounds.js";
import { CommandFailed, linux } from "./system.js";

it("refuses a forged document even with a matching PCR field", async () => {
  const unsigned = Buffer.concat([
    Buffer.from("pcrs"),
    Buffer.from([0xb0, 0, 0x58, 48]),
    Buffer.alloc(48, 5),
  ]);
  await expect(findPcr0(unsigned, Buffer.alloc(32))).rejects.toThrow();
});

it("fails on inspection errors and allows only pgrep's no-match", async () => {
  const run = vi
    .spyOn(linux, "run")
    .mockRejectedValue(new CommandFailed("ip", "failed", 1));
  try {
    await expect(lines("ip", [])).rejects.toThrow();
    await expect(lines("conntrack", [])).rejects.toThrow();
    await expect(lines("pgrep", [])).rejects.toThrow();
    run.mockRejectedValue(new CommandFailed("pgrep", "", 1));
    await expect(lines("pgrep", [])).resolves.toEqual([]);
  } finally {
    run.mockRestore();
  }
});

it("requires exactly the requested rounds and the front lifecycle in order", async () => {
  const { completed } = await import("./rounds.js");
  const ready = { event: "ready", role: "front" },
    drain = { event: "drain" },
    drained = { event: "drained", acknowledged: true },
    closed = { event: "closed" };
  const all = [ready, drain, drained, closed];
  expect(completed(50, 50, [ready, drain, { event: "drained" }, closed])).toBe(
    false,
  );
  expect(completed(50, 50, all)).toBe(true);
  for (const event of all)
    expect(
      completed(
        50,
        50,
        all.filter((e) => e !== event),
      ),
    ).toBe(false);
  expect(completed(50, 49, all)).toBe(false);
  expect(completed(0, 0, all)).toBe(false);
  expect(completed(50, 50, [drain, ready, drained, closed])).toBe(false);
});

it("reports the failing check without raw input", async () => {
  const { spawnSync } = await import("node:child_process");
  const result = spawnSync(
    process.execPath,
    [
      "--import",
      "tsx",
      "packages/front-door/src/host/rounds-cli.ts",
      "unused",
      "invalidSecret",
    ],
    { encoding: "utf8", timeout: 5000 },
  );
  expect(result.status).toBe(1);
  expect(result.stderr).toContain("arguments: invalid arguments");
  expect(result.stderr).not.toContain("invalidSecret");
});

it("compares the warmed pool and first and last rounds within four MiB", async () => {
  const { poolStable } = await import("./rounds.js");
  const opened = { event: "opened" as const, poolFreeMib: 6780, capacity: 10 };
  expect(poolStable([opened], 6780, [5722, 5722])).toBe(true);
  expect(poolStable([opened], 6776, [5722, 5718])).toBe(true);
  for (const delta of [-5, 5]) {
    expect(poolStable([opened], 6780 + delta, [5722, 5722])).toBe(false);
    expect(poolStable([opened], 6780, [5722, 5722 + delta])).toBe(false);
  }
  expect(poolStable([], 6780, [5722])).toBe(false);
});
