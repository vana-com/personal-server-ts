import { existsSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { HostEvent } from "../contracts/index.js";
import type { LauncherConfig, LauncherDeps } from "./launcher.js";
import {
  createRecordingSystem,
  createTestHost,
  isRunning,
  type TestHost,
} from "./launcher.test-utils.js";

let host: TestHost;
afterEach(() => host.cleanup());

const frontReady = () =>
  vi.waitFor(() =>
    expect(host.logs).toContainEqual(
      expect.objectContaining({ event: "ready", role: "front" }),
    ),
  );
async function open(
  config: Partial<LauncherConfig> = {},
  deps: Partial<LauncherDeps> = {},
) {
  host = await createTestHost(config, deps);
  await host.launcher.open(async () => undefined);
  await frontReady();
  return host.launcher;
}
function collect() {
  const events: HostEvent[] = [];
  const stop = new AbortController();
  const source = host.launcher.events(stop.signal);
  void (async () => {
    for await (const event of source) events.push(event);
  })();
  return { events, stop };
}
const addresses = async () =>
  (await host.launcher.list()).slots.map((slot) => slot.address);

describe("launch", () => {
  it("gives the front door and a person their role and address", async () => {
    const launcher = await open();
    const { events } = collect();
    const slot = await launcher.start();
    expect(slot).toMatchObject({ address: "10.9.2.2", state: "ready" });
    expect(await launcher.list()).toEqual({ capacity: 2, slots: [slot] });
    expect(host.journal().flatMap(({ line }) => line ?? [])).toEqual([
      "net 10.9.1.2/30 10.9.1.1 front",
      "net 10.9.2.2/30 10.9.2.1 user",
    ]);
    await vi.waitFor(() =>
      expect(events).toEqual([{ type: "ready", slotId: slot.slotId }]),
    );
  });

  it("takes memory back and forgets the old address before each start", async () => {
    const launcher = await open();
    host.commands.length = 0;
    await launcher.start();
    expect(host.commands).toEqual([
      "write /proc/sys/vm/drop_caches 3",
      "write /proc/sys/vm/compact_memory 1",
      "ip neigh flush dev tap2",
      "nft add element inet front_door live { 10.9.2.2 }",
    ]);
  });

  it("starts at most two sandboxes at once", async () => {
    let waiting = 0;
    let most = 0;
    const held: Array<() => void> = [];
    const launcher = await open(
      { capacity: 6 },
      {
        async waitForPort() {
          most = Math.max(most, ++waiting);
          await new Promise<void>((resolve) => held.push(resolve));
          waiting--;
        },
      },
    );
    const started = Promise.all(
      Array.from({ length: 6 }, () => launcher.start()),
    );
    // Release one boot at a time, only after two are waiting together.
    for (let released = 0; released < 6; released++) {
      await vi.waitFor(() => expect(waiting).toBe(Math.min(2, 6 - released)));
      held.shift()!();
    }
    await started;
    expect(most).toBe(2);
  });

  it.each([
    ["exit", "exited"],
    ["refuse", "refused"],
    ["silent", "timeout"],
  ] as const)(
    "gives the place back when the guest does %s",
    async (mode, why) => {
      const launcher = await open({ capacity: 1, startTimeoutMs: 1_000 });
      await host.behave({ tap2: mode });
      await expect(launcher.start()).rejects.toMatchObject({
        code: "launch-failed",
      });
      expect(host.logs).toContainEqual(
        expect.objectContaining({ event: "launch-failed", reason: why }),
      );
      expect(JSON.stringify(host.logs)).not.toContain(
        "Cannot allocate sandbox memory",
      );
      expect(isRunning(host.pid("tap2"))).toBe(false);
      expect(host.live).toEqual(new Set());
      expect(existsSync(`${host.runDir}/2`)).toBe(false);
      await host.behave({});
      await expect(launcher.start()).resolves.toMatchObject({ state: "ready" });
    },
  );

  it("fails when the sandbox never accepts a handoff", async () => {
    const launcher = await open(
      { startTimeoutMs: 1_000 },
      { waitForPort: () => new Promise(() => undefined) },
    );
    await expect(launcher.start()).rejects.toMatchObject({
      code: "launch-failed",
    });
    expect(isRunning(host.pid("tap2"))).toBe(false);
  });

  it("stops a sandbox whose caller has gone", async () => {
    const launcher = await open(
      {},
      { waitForPort: () => new Promise(() => undefined) },
    );
    const caller = new AbortController();
    const started = launcher.start(caller.signal);
    await vi.waitFor(() => expect(host.pid("tap2")).toBeGreaterThan(0));
    caller.abort();
    await expect(started).rejects.toMatchObject({ code: "launch-failed" });
    expect(await addresses()).toEqual([]);
    expect(isRunning(host.pid("tap2"))).toBe(false);
  });
});

describe("stop and crash", () => {
  it("resolves when the sandbox is gone, and may be repeated", async () => {
    const launcher = await open();
    const { events } = collect();
    const { slotId } = await launcher.start();
    const pid = host.pid("tap2");
    await Promise.all([launcher.stop(slotId), launcher.stop(slotId)]);
    expect(isRunning(pid)).toBe(false);
    expect(await addresses()).toEqual([]);
    expect(existsSync(`${host.runDir}/2`)).toBe(false);
    await launcher.stop(slotId);
    await launcher.stop("never-existed");
    await vi.waitFor(() =>
      expect(events.map((event) => event.type)).toEqual(["ready", "dead"]),
    );
  });

  it("refuses open connections to a sandbox that died by itself", async () => {
    const launcher = await open();
    const { events } = collect();
    const { slotId } = await launcher.start();
    expect(host.live).toEqual(new Set(["10.9.2.2"]));
    host.commands.length = 0;
    process.kill(host.pid("tap2"), "SIGKILL");
    await vi.waitFor(() =>
      expect(events).toContainEqual({ type: "dead", slotId }),
    );
    expect(host.live).toEqual(new Set());
    expect(host.commands.filter((c) => c.startsWith("conntrack"))).toEqual([
      "conntrack --delete --orig-src 10.9.2.2",
      "conntrack --delete --orig-dst 10.9.2.2",
      "conntrack --delete --reply-src 10.9.2.2",
    ]);
    expect(await addresses()).toEqual([]);
  });

  it("refuses when full, and refills after a crash", async () => {
    const launcher = await open();
    const { events } = collect();
    await launcher.start();
    const second = await launcher.start();
    await expect(launcher.start()).rejects.toMatchObject({ code: "full" });
    process.kill(host.pid("tap2"), "SIGKILL");
    await vi.waitFor(() =>
      expect(events.some((event) => event.type === "dead")).toBe(true),
    );
    const third = await launcher.start();
    expect(third.address).toBe("10.9.2.2");
    expect(await addresses()).toEqual([second.address, third.address]);
  });

  it("never uses a slot again, and rests an address as long as it can", async () => {
    const launcher = await open({ capacity: 3 });
    const slots = [];
    for (let i = 0; i < 6; i++) {
      const slot = await launcher.start();
      slots.push(slot);
      await launcher.stop(slot.slotId);
    }
    expect(new Set(slots.map((slot) => slot.slotId)).size).toBe(6);
    expect(slots.map((slot) => slot.address)).toEqual(
      [2, 3, 4, 2, 3, 4].map((place) => `10.9.${place}.2`),
    );
  });
});

describe("front door", () => {
  it("is replaced when it dies, and takes its people with it", async () => {
    const launcher = await open();
    const gone = vi.fn();
    launcher.onFrontGone(gone);
    await launcher.start();
    const person = host.pid("tap2");
    const front = host.pid("tap1");
    process.kill(front, "SIGKILL");
    await vi.waitFor(() => expect(host.pid("tap1")).not.toBe(front));
    expect(gone).toHaveBeenCalledOnce();
    expect(isRunning(person)).toBe(false);
    expect(await addresses()).toEqual([]);
    await expect(launcher.start()).resolves.toMatchObject({ state: "ready" });
  });

  it("is tried again when it does not start", async () => {
    host = await createTestHost();
    await host.behave({ tap1: "refuse" });
    await host.launcher.open(async () => undefined);
    await vi.waitFor(() =>
      expect(host.logs.some((l) => l.event === "launch-failed")).toBe(true),
    );
    await host.behave({});
    await frontReady();
  });
});

describe("leaving", () => {
  it("tells the front door, starts nothing, and waits for it to end", async () => {
    const launcher = await open();
    const { events } = collect();
    await launcher.start();
    const drained = launcher.drain(30_000);
    await expect(launcher.start()).rejects.toMatchObject({ code: "draining" });
    await vi.waitFor(() =>
      expect(events).toContainEqual({ type: "drain", deadlineMs: 30_000 }),
    );
    const late = collect();
    await vi.waitFor(() =>
      expect(late.events).toEqual([
        { type: "drain", deadlineMs: expect.any(Number) },
      ]),
    );
    expect(isRunning(host.pid("tap2"))).toBe(true);
    process.kill(host.pid("tap1"), "SIGKILL");
    await drained;
    expect(host.logs.some((e) => e.event === "drained")).toBe(false);
    expect(isRunning(host.pid("tap2"))).toBe(false);
  });

  it("does not wait beyond the deadline", async () => {
    const launcher = await open();
    await launcher.start();
    await launcher.drain(50);
    expect(isRunning(host.pid("tap1"))).toBe(false);
    expect(isRunning(host.pid("tap2"))).toBe(false);
  });

  it("leaves no process, device, rule or file behind", async () => {
    const launcher = await open();
    const started = Promise.allSettled([launcher.start(), launcher.start()]);
    await launcher.close();
    await started;
    const pids = new Set(host.journal().map(({ pid }) => pid));
    expect([...pids].filter(isRunning)).toEqual([]);
    expect(host.taps).toEqual(new Set());
    expect(host.live).toEqual(new Set());
    expect(existsSync(host.runDir)).toBe(false);
    expect(host.commands.filter((c) => c.startsWith("nft")).at(-1)).toBe(
      "nft add table inet front_door\ndelete table inet front_door",
    );
  });
});

it.each(["nft", "conntrack"])(
  "quarantines a place until %s cleanup succeeds",
  async (failure) => {
    const { system, live } = createRecordingSystem();
    const launcher = await open({ capacity: 1 }, { system });
    const slot = await launcher.start();
    const run = system.run;
    system.run = async (cmd, args) => {
      if (cmd === failure) throw new Error("failed");
      return run(cmd, args);
    };
    const { events } = collect();
    process.kill(host.pid("tap2"), "SIGKILL");
    await vi.waitFor(() =>
      expect(host.logs.some((e) => e.event === "cleanup-failed")).toBe(true),
    );
    expect(events).toEqual([{ type: "dead", slotId: slot.slotId }]);
    await expect(launcher.start()).rejects.toMatchObject({ code: "full" });
    system.run = run;
    await vi.waitFor(async () => expect(await addresses()).toEqual([]));
    expect(events).toHaveLength(1);
    expect(live.size).toBe(0);
    expect((await launcher.start()).address).toBe(slot.address);
  },
);

it("waits for open to settle before cleaning up once on stop", async () => {
  const { system, taps } = createRecordingSystem();
  let resume!: () => void;
  const blocked = new Promise<void>((resolve) => {
    resume = resolve;
  });
  const run = system.run;
  system.run = async (cmd, args) => {
    const result = await run(cmd, args);
    if (cmd === "python3" && args.includes("tap1")) await blocked;
    return result;
  };
  host = await createTestHost({}, { system });
  const listen = vi.fn(async () => undefined);
  const opened = host.launcher.open(listen).catch(() => undefined);
  await vi.waitFor(() => expect(taps.has("tap1")).toBe(true));
  const drained = host.launcher.drain(0);
  await new Promise((resolve) => setTimeout(resolve, 20));
  const early = host.logs.some((e) => e.event === "closed");
  resume();
  await Promise.all([opened, drained, host.launcher.close()]);
  expect(early).toBe(false);
  expect(listen).not.toHaveBeenCalled();
  expect(taps.size).toBe(0);
  expect(host.logs.filter((e) => e.event === "closed")).toHaveLength(1);
});

it("preserves a directory that the launcher does not own", async () => {
  const { mkdir, writeFile } = await import("node:fs/promises");
  host = await createTestHost();
  await mkdir(host.runDir, { mode: 0o700 });
  const file = host.runDir + "/other";
  await writeFile(file, "other");
  await expect(host.launcher.open(async () => undefined)).rejects.toThrow();
  await host.launcher.close();
  expect(existsSync(file)).toBe(true);
});

it("refuses a competing launcher without touching the first", async () => {
  await open();
  const other = await createTestHost({ runDir: host.runDir });
  try {
    await expect(other.launcher.open(async () => undefined)).rejects.toThrow();
    expect(other.commands).toEqual([]);
  } finally {
    await other.cleanup();
  }
  expect(existsSync(host.runDir + "/1/config.json")).toBe(true);
});

it("reaps stale guests before replacing their config", async () => {
  const { mkdir, writeFile } = await import("node:fs/promises");
  host = await createTestHost();
  await mkdir(host.runDir, { mode: 0o700 });
  await writeFile(host.runDir + "/.front-door-launcher", "/old/firecracker");
  await host.launcher.open(async () => undefined);
  expect(host.commands[0]).toContain("/old/firecracker");
});

it("keeps unrelated guests up through a second of failed cleanup", async () => {
  const { system } = createRecordingSystem();
  const restart = vi.fn(() => {
    throw new Error("restart");
  });
  const launcher = await open({}, { system, restart });
  const slot = await launcher.start();
  await launcher.start();
  const other = host.pid("tap3"),
    front = host.pid("tap1");
  const run = system.run,
    until = Date.now() + 1000;
  system.run = async (cmd, args) => {
    if (
      cmd === "conntrack" &&
      args.at(-1) === slot.address &&
      Date.now() < until
    )
      throw new Error();
    return run(cmd, args);
  };
  await launcher.stop(slot.slotId);
  expect(restart).not.toHaveBeenCalled();
  expect(isRunning(other) && isRunning(front)).toBe(true);
  expect((await launcher.start()).address).toBe(slot.address);
});

it("cancels host commands at the start deadline before admitting a place", async () => {
  const { system, commands } = createRecordingSystem();
  const launcher = await open({ startTimeoutMs: 250 }, { system });
  const run = system.run;
  let cancelled = false;
  system.run = async (cmd, args, opts) => {
    if (args[0] === "neigh")
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 500);
        opts?.signal?.addEventListener("abort", () => {
          clearTimeout(timer);
          cancelled = true;
          resolve();
        });
      });
    return run(cmd, args);
  };
  await expect(launcher.start()).rejects.toThrow();
  expect(cancelled).toBe(true);
  expect(commands).not.toContain(
    "nft add element inet front_door live { 10.9.2.2 }",
  );
});

it("recovers an interrupted runtime before marker publication", async () => {
  const { mkdir } = await import("node:fs/promises");
  host = await createTestHost();
  await mkdir(host.runDir + ".new", { mode: 0o700 });
  await host.launcher.open(async () => undefined);
  expect(existsSync(host.runDir + ".new")).toBe(false);
  expect(existsSync(host.runDir + "/.front-door-launcher")).toBe(true);
});

it("waits for concurrent kill and stop before reusing the place", async () => {
  const launcher = await open({ capacity: 1 });
  const slot = await launcher.start();
  const killed = launcher.kill(slot.slotId);
  await launcher.stop(slot.slotId);
  expect((await launcher.start()).address).toBe(slot.address);
  await killed;
});

it.each([
  "matching",
  "replaced",
  "missing",
  "exited-replaced",
  "exited-missing",
])(
  "checks a stale process during executable verification (%s)",
  async (state) => {
    const { mkdir, writeFile } = await import("node:fs/promises");
    const { linux } = await import("./system.js");
    const { system } = createRecordingSystem();
    const run = system.run;
    const binary = "/old/firecracker";
    let signals = "";
    system.run = async (cmd, args) => {
      if (cmd === "python3" && args.at(-1) === binary) {
        signals = await linux.run(
          "python3",
          [
            "-c",
            String.raw`
import io, os, re, sys, signal, select, types
os.listdir=lambda _: ["2"]
os.stat=lambda _:types.SimpleNamespace(st_uid=os.getuid())
os.pidfd_open=lambda pid:pid
os.close=lambda _:None
def verify(path,exe):
    if "${state}".endswith("missing"): raise FileNotFoundError()
    return "${state}"=="matching" and path=="/proc/2/exe" and exe==sys.argv[2]
os.path.samefile=verify
signal.pidfd_send_signal=lambda fd,*args:print(fd)
select.select=lambda *args:([2] if args[-1] or "${state}".startswith("exited") else [],[],[])
open=lambda *_:io.BytesIO(b"/old/firecracker\0--no-api\0--config-file\0/run/front-door/1/config.json\0")
` + args[1],
            "/run/front-door",
            binary,
          ],
          { timeout: 3000 },
        );
        return "";
      }
      return run(cmd, args);
    };
    host = await createTestHost({}, { system });
    await mkdir(host.runDir, { mode: 0o700 });
    await writeFile(host.runDir + "/.front-door-launcher", binary);
    const opening = host.launcher.open(async () => undefined);
    if (state.startsWith("exited")) {
      await opening;
      expect(signals).toBe("");
    } else if (state === "matching") {
      await opening;
      expect(signals.trim()).toBe("2");
    } else {
      await expect(opening).rejects.toThrow(
        "cannot verify prior Firecracker executable",
      );
      expect(existsSync(host.runDir + "/.front-door-launcher")).toBe(true);
      expect(signals).toBe("");
    }
  },
);

it("refuses an acknowledged drain followed by a front crash", async () => {
  const launcher = await open();
  const drain = launcher.drain(3000);
  launcher.acknowledgeDrain();
  process.kill(host.pid("tap1"), "SIGKILL");
  await drain;
  expect(host.logs.some((e) => e.event === "drained")).toBe(false);
});

it.each(["before rename", "during deletion", "after marker removal"])(
  "recovers retirement interrupted %s",
  async (phase) => {
    const { mkdir, writeFile } = await import("node:fs/promises");
    host = await createTestHost();
    const retired = host.runDir + ".retired";
    const dir = phase === "before rename" ? host.runDir : retired;
    await mkdir(dir, { mode: 0o700 });
    if (phase !== "after marker removal") {
      await writeFile(dir + "/.front-door-launcher", "/old/firecracker");
      await mkdir(dir + "/1");
    }
    await mkdir(host.runDir + ".new", { mode: 0o700 });
    await writeFile(
      host.runDir + ".new/.front-door-launcher",
      "/new/firecracker",
    );
    await host.launcher.open(async () => undefined);
    expect(existsSync(retired)).toBe(false);
    expect(existsSync(host.runDir + "/.front-door-launcher")).toBe(true);
  },
);

it("refuses an unrelated empty retirement directory before rename", async () => {
  const { mkdir } = await import("node:fs/promises");
  const { prepareRuntime, removeRuntime } = await import("./runtime.js");
  host = await createTestHost();
  await prepareRuntime(host.runDir, "/fake", createRecordingSystem().system);
  const other = host.runDir + ".retired";
  await mkdir(other, { mode: 0o700 });
  await expect(removeRuntime(host.runDir)).rejects.toThrow(
    "retirement path in use",
  );
  expect(existsSync(host.runDir + "/.front-door-launcher")).toBe(true);
  expect(existsSync(other)).toBe(true);
});

it("keeps bounded console lines from both pipes separate from launcher events", async () => {
  const lines: string[] = [];
  host = await createTestHost({}, { journal: (line) => lines.push(line) });
  await host.behave({ tap1: "console" });
  await host.launcher.open(async () => undefined);
  await frontReady();
  await host.launcher.close();
  expect(lines).toContain("guest front 1 stdout: guest console text");
  expect(lines).toContain("guest front 1 stderr: warning");
  expect(lines).toContain("guest front 1 stdout: " + "a".repeat(1024));
  expect(lines).toHaveLength(3);
  expect(JSON.stringify(host.logs)).not.toContain("guest console");
});

it("journals the confidential guest's event stream even with no serial console", async () => {
  const lines: string[] = [];
  host = await createTestHost({}, { journal: (line) => lines.push(line) });
  await host.behave({ tap1: "events", tap2: "events" });
  await host.launcher.open(async () => {});
  await frontReady();
  await host.launcher.start();
  await vi.waitFor(() =>
    expect(lines).toEqual(
      expect.arrayContaining([
        'guest front 1 events: {"event":"serving"}',
        'guest user 2 events: {"event":"ready"}',
        "guest front 1 events: " + "x".repeat(1024),
      ]),
    ),
  );
  expect(JSON.stringify(host.logs)).not.toContain("serving");
});

it("runs the initializer image just once and requires a creation acknowledgement", async () => {
  host = await createTestHost();
  const { launcher } = host;
  const result = launcher.initializeEra(async () => undefined);
  await frontReady();
  await launcher.metrics({ era_initialized: 1 });
  process.kill(host.pid("tap1"), "SIGTERM");
  await result;
  expect(host.journal().filter((entry) => entry.started)).toHaveLength(1);
  expect(host.logs.at(-1)).toEqual({ event: "closed" });
});

it("refuses an existing era without restarting the initializer", async () => {
  host = await createTestHost();
  const { launcher } = host;
  const result = launcher.initializeEra(async () => undefined);
  await frontReady();
  await launcher.metrics({ era_exists: 1 });
  process.kill(host.pid("tap1"), "SIGTERM");
  await expect(result).rejects.toThrow("Era creation unconfirmed");
  expect(host.journal().filter((entry) => entry.started)).toHaveLength(1);
  expect(host.logs.at(-1)).toEqual({ event: "closed" });
});
