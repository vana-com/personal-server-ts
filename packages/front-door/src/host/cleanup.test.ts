import { existsSync } from "node:fs";
import type * as Fs from "node:fs/promises";
import { setImmediate as tick } from "node:timers/promises";
import { afterEach, expect, it, vi } from "vitest";
import {
  createRecordingSystem,
  createTestHost,
  isRunning,
  type TestHost,
} from "./launcher.test-utils.js";
import { lockRuntime } from "./runtime.js";

// Drive the launcher's promise sleeps and plain watchdogs from the same clock.
vi.mock("node:timers/promises", async (original) => ({
  ...(await original<object>()),
  setTimeout: (ms: number, _: unknown, options?: { signal: AbortSignal }) =>
    new Promise<void>((resolve, reject) => {
      const signal = options?.signal;
      const timer = setTimeout(() => {
        signal?.removeEventListener("abort", cancel);
        resolve();
      }, ms);
      function cancel() {
        clearTimeout(timer);
        reject(signal?.reason);
      }
      if (signal?.aborted) cancel();
      else signal?.addEventListener("abort", cancel, { once: true });
    }),
}));

let host: TestHost;
const blocked = new Set<number>();
const attempts = new Map<number, number>();
const restart = vi.fn();
async function until(ok: () => boolean) {
  const end = performance.now() + 1500;
  while (!ok() && performance.now() < end) await tick();
  expect(ok()).toBe(true);
}
const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms);
async function open(capacity = 1) {
  const { system } = createRecordingSystem();
  const run = system.run;
  system.run = async (cmd, args, opts) => {
    if (cmd === "conntrack" && args[1] === "--orig-src") {
      const place = Number(args[2]!.split(".")[2]);
      attempts.set(place, (attempts.get(place) ?? 0) + 1);
      if (blocked.has(place)) throw new Error("cleanup");
    }
    return run(cmd, args, opts);
  };
  host = await createTestHost({ capacity }, { system, restart });
  await host.launcher.open(async () => {});
  await until(() => host.logs.some((e) => e.event === "ready"));
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
  return { launcher: host.launcher, system };
}
afterEach(async () => {
  blocked.clear();
  await advance(5001);
  restart.mockClear();
  vi.useRealTimers();
  await host.cleanup();
  attempts.clear(); // cleanup counts too
});
const stuck = (place: number) =>
  until(() =>
    host.logs.some((e) => e.event === "cleanup-failed" && e.place === place),
  );

it("replaces a crashed front after process death without exposing quarantined slots", async () => {
  const { launcher } = await open(2);
  const old = await launcher.start();
  await launcher.start();
  const pids = ["tap2", "tap3"].map(host.pid);
  blocked.add(2);
  process.kill(host.pid("tap1"), "SIGKILL");
  await stuck(2);
  await until(() => pids.every((pid) => !isRunning(pid)) && attempts.has(1));
  await until(() => vi.getTimerCount() >= 2);
  await advance(1000);
  await until(
    () =>
      host.logs.filter((e) => e.event === "ready" && e.role === "front")
        .length === 2,
  );
  expect((await launcher.list()).slots).toEqual([]);
  await expect(launcher.kill(old.slotId)).rejects.toMatchObject({
    code: "not-found",
  });
  expect((await launcher.start()).address).toBe("10.9.3.2");
  await expect(launcher.start()).rejects.toMatchObject({ code: "full" });
});

it("answers a failed start while its place is still stuck", async () => {
  const { launcher } = await open(2);
  await host.behave({ tap2: "refuse" });
  blocked.add(2);
  const start = expect(launcher.start()).rejects.toMatchObject({
    code: "launch-failed",
  });
  await stuck(2);
  await advance(1000);
  await start;
  expect((await launcher.start()).address).toBe("10.9.3.2");
  await expect(launcher.start()).rejects.toMatchObject({ code: "full" });
});

it.each([true, false])(
  "reports a drain only once an earlier front's places are clean: %s",
  async (recovers) => {
    const { launcher } = await open();
    await launcher.start();
    blocked.add(2);
    process.kill(host.pid("tap1"), "SIGKILL");
    await stuck(2);
    const fronts = () =>
      host.logs.filter((e) => e.event === "ready" && e.role === "front");
    // The retry, the restart watchdog and the wait before the next front.
    await until(() => vi.getTimerCount() === 3);
    await advance(1000);
    await until(() => fronts().length === 2);

    const drain = launcher.drain(10_000).catch(() => undefined);
    launcher.acknowledgeDrain();
    process.kill(host.pid("tap1"), "SIGTERM");
    const drained = () => host.logs.some((e) => e.event === "drained");
    await until(() => attempts.get(1) === 2 && !existsSync(host.runDir + "/1"));
    for (let i = 0; i < 20; i++) await tick();
    expect(drained()).toBe(false);
    if (recovers) {
      blocked.clear();
      await advance(5000);
      await until(drained);
    } else await advance(10_000);
    await drain;
    expect(drained()).toBe(recovers);
    if (!recovers) expectCloseError("cleanup");
  },
);

vi.mock("node:fs/promises", async (original) => {
  const fs = await original<typeof Fs>();
  return { ...fs, rm: vi.fn(fs.rm) };
});
it("retries directory removal after expulsion on spontaneous exit", async () => {
  const { rm } = await import("node:fs/promises");
  const { launcher, system } = await open();
  const slot = await launcher.start();
  const run = system.run;
  let unblock!: () => void;
  const expelling = new Promise<void>((resolve) => {
    unblock = resolve;
  });
  let held = false;
  system.run = async (cmd, args) => {
    if (cmd === "nft") {
      held = true;
      await expelling;
    }
    return run(cmd, args);
  };
  const remove = vi
    .mocked(rm)
    .mockClear()
    .mockRejectedValueOnce(new Error("folder"));
  process.kill(host.pid("tap2"), "SIGKILL");
  try {
    await until(() => held);
    expect(remove).not.toHaveBeenCalled();
  } finally {
    unblock();
  }
  await stuck(2);
  await expect(launcher.start()).rejects.toMatchObject({ code: "full" });
  await advance(100);
  await launcher.stop(slot.slotId);
  expect(remove).toHaveBeenCalledTimes(2);
  expect((await launcher.start()).address).toBe(slot.address);
});

it.each([1, 2])(
  "times overlapping quarantines independently with place %i first",
  async (first) => {
    const { launcher, system } = await open();
    await launcher.start();
    const second = 3 - first;
    const run = system.run;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    system.run = async (cmd, args) => {
      if (cmd === "conntrack" && args[2] === "10.9.2.2") await gate;
      return run(cmd, args);
    };
    blocked.add(first);
    if (first === 2) release();
    process.kill(host.pid("tap" + first), "SIGKILL");
    await stuck(first);
    await advance(50_000);
    expect(attempts.get(first)).toBeGreaterThan(10);
    blocked.add(second);
    if (second === 1) process.kill(host.pid("tap1"), "SIGKILL");
    else release();
    await stuck(second);
    const { rm } = await import("node:fs/promises");
    vi.mocked(rm).mockClear();
    blocked.delete(first);
    await advance(5000);
    await until(() => vi.mocked(rm).mock.calls.length > 0);
    await vi.mocked(rm).mock.results[0]!.value;
    await advance(54_999);
    expect(restart).not.toHaveBeenCalled();
    await advance(1);
    expect(restart).toHaveBeenCalledOnce();
  },
);

it("starts a fresh minute when all person places become stuck again", async () => {
  const { launcher } = await open();
  for (let i = 0; i < 2; i++) {
    const slot = await launcher.start();
    blocked.add(2);
    const previous = attempts.get(2) ?? 0;
    const done = launcher.stop(slot.slotId);
    await until(() => (attempts.get(2) ?? 0) > previous);
    await advance(i ? 59_999 : 50_000);
    expect(restart).not.toHaveBeenCalled();
    if (i) await advance(1);
    blocked.clear();
    await advance(5000);
    await done;
  }
  expect(restart).toHaveBeenCalledOnce();
});

function expectCloseError(message: string) {
  const cleanup = host.cleanup;
  host.cleanup = async () => {
    await expect(cleanup()).rejects.toThrow(message);
  };
}

it("holds the lock until everyone settles even when front cleanup fails", async () => {
  const { launcher, system } = await open();
  await launcher.start();
  const run = system.run;
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  system.run = async (cmd, args) => {
    if (cmd === "nft") await gate;
    return run(cmd, args);
  };
  blocked.add(1);
  expectCloseError("cleanup");
  const close = expect(launcher.close()).rejects.toThrow("cleanup");
  try {
    await until(() => attempts.has(1));
    await tick();
    expect(isRunning(host.pid("tap2"))).toBe(true);
    const competing = await lockRuntime(host.runDir).catch(() => undefined);
    await competing?.();
    expect(competing).toBeUndefined();
  } finally {
    release();
    await close;
  }
  expect(isRunning(host.pid("tap2"))).toBe(false);
  await (
    await lockRuntime(host.runDir)
  )();
});

it("wakes a sleeping retry during shutdown and cancels the drain timer on error", async () => {
  const { launcher } = await open();
  await launcher.start();
  blocked.add(2);
  process.kill(host.pid("tap2"), "SIGKILL");
  await stuck(2);
  await advance(10_000);
  const count = attempts.get(2);
  blocked.add(1);
  expectCloseError("cleanup");
  const drain = expect(launcher.drain(30000)).rejects.toThrow("cleanup");
  const close = expect(launcher.close()).rejects.toThrow("cleanup");
  await until(() => attempts.get(2)! > count!);
  await Promise.all([drain, close]);
  expect(vi.getTimerCount()).toBe(0);
});

it("retains the lock if a person cannot be confirmed dead", async () => {
  const runtime = await import("./runtime.js");
  const sandbox = await import("./sandbox.js");
  const unlock = vi.fn(async () => {});
  vi.spyOn(runtime, "lockRuntime").mockResolvedValueOnce(unlock);
  const { launcher } = await open();
  const launch = sandbox.launchSandbox;
  let kill!: () => Promise<void>;
  vi.spyOn(sandbox, "launchSandbox").mockImplementationOnce(async (opts) => {
    const child = await launch(opts);
    kill = child.kill;
    return {
      ...child,
      kill: async () => {
        throw new Error("unconfirmed");
      },
    };
  });
  await launcher.start();
  expectCloseError("unconfirmed");
  try {
    await expect(launcher.close()).rejects.toThrow("unconfirmed");
    expect(unlock).not.toHaveBeenCalled();
  } finally {
    await kill();
    vi.restoreAllMocks();
  }
});

it("starts the person timer only when the last place gets stuck", async () => {
  const { launcher } = await open(2);
  await launcher.start();
  await launcher.start();
  for (const place of [2, 3]) {
    blocked.add(place);
    process.kill(host.pid("tap" + place), "SIGKILL");
    await stuck(place);
    await advance(59_999);
    expect(restart).not.toHaveBeenCalled();
  }
  await advance(1);
  expect(restart).toHaveBeenCalledOnce();
});
