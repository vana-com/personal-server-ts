/** A launcher on a fake Firecracker and a host that only records. */

import { readFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createLauncher,
  type Launcher,
  type LauncherConfig,
  type LauncherDeps,
} from "./launcher.js";
import type { LogEvent } from "./log.js";
import type { HostSystem } from "./system.js";

export type FakeMode =
  "boot" | "exit" | "refuse" | "silent" | "console" | "events" | "burst";

export interface JournalEntry {
  tap: string;
  pid: number;
  started?: true;
  line?: string;
}

/** Answers the few questions the launcher asks and writes down the rest. */
export function createRecordingSystem() {
  const commands: string[] = [];
  const taps = new Set<string>();
  const owned = new Set<string>();
  const live = new Set<string>();
  const system: HostSystem = {
    async run(command, args) {
      const text = [command, ...args].join(" ");
      commands.push(text);
      if (command === "python3" && args[3] === "front-door-launcher") {
        taps.add(args[2]!);
        owned.add(args[2]!);
        commands[commands.length - 1] = "create owned " + args[2];
      }
      if (text.startsWith("ip link delete")) taps.delete(args[2]!);
      for (const [, verb, address] of text.matchAll(
        /(add|delete) element inet front_door live \{ (\S+) \}/g,
      ))
        live[verb === "add" ? "add" : "delete"](address!);
      if (text === "ip -json link show")
        return JSON.stringify(
          ["lo", "ens5", ...taps].map((ifname) => ({ ifname })),
        );
      if (text === "ip -json route show default") return '[{"dev":"ens5"}]';
      return "";
    },
    async read(path) {
      if (path.endsWith("/ifalias"))
        return owned.has(path.split("/")[4]!) ? "front-door-launcher" : "";
      return path.endsWith("mem_pool/free") ? String(4096 * 2 ** 20) : "0";
    },
    async write(path, text) {
      commands.push(`write ${path} ${text}`);
    },
  };
  return { system, commands, taps, live, owned };
}

export interface TestHost {
  launcher: Launcher;
  logs: LogEvent[];
  commands: string[];
  taps: Set<string>;
  live: Set<string>;
  runDir: string;
  dir: string;
  /** What the sandboxes of these tap devices do from now on. */
  behave(modes: Record<string, FakeMode>): Promise<void>;
  journal(): JournalEntry[];
  /** The newest process of a tap device. */
  pid(tap: string): number;
  cleanup(): Promise<void>;
}

export async function createTestHost(
  config: Partial<LauncherConfig> = {},
  deps: Partial<LauncherDeps> = {},
): Promise<TestHost> {
  const dir = await mkdtemp(join(tmpdir(), "fd-"));
  const image = join(dir, "image");
  const runDir = join(dir, "run");
  const behave = (modes: Record<string, FakeMode>) =>
    writeFile(image, JSON.stringify(modes));
  await behave({});
  await writeFile(`${image}.journal`, "");
  const recorder = createRecordingSystem();
  const logs: LogEvent[] = [];
  const launcher = createLauncher(
    {
      image,
      firecracker: fileURLToPath(
        new URL("./fake-firecracker.mjs", import.meta.url),
      ),
      runDir,
      capacity: 2,
      front: { memoryMib: 1024, vcpus: 2 },
      person: { memoryMib: 512, vcpus: 1 },
      startTimeoutMs: 10_000,
      ...config,
    },
    {
      system: recorder.system,
      log: (event) => void logs.push(event),
      waitForPort: async () => undefined,
      journal: () => {},
      ...deps,
    },
  );
  const journal = () =>
    readFileSync(`${image}.journal`, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as JournalEntry);
  return {
    launcher,
    logs,
    ...recorder,
    runDir,
    dir,
    behave,
    journal,
    pid: (tap) =>
      journal()
        .filter((entry) => entry.tap === tap)
        .at(-1)!.pid,
    async cleanup() {
      await launcher
        .close()
        .finally(() => rm(dir, { recursive: true, force: true }));
    },
  };
}

export function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}
