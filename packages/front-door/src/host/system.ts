/** What the launcher asks of Linux. Tests replace it. */

import { spawn } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";

export interface HostSystem {
  /** Resolves with standard output. Rejects when the command fails. */
  run(command: string, args: string[], input?: string): Promise<string>;
  read(path: string): Promise<string>;
  write(path: string, text: string): Promise<void>;
}

export class CommandFailed extends Error {
  constructor(
    command: string,
    readonly stderr: string,
  ) {
    super(`${command} failed: ${stderr.trim().slice(0, 500)}`);
    this.name = "CommandFailed";
  }
}

export const linux: HostSystem = {
  run: (command, args, input = "") =>
    new Promise((resolve, reject) => {
      const child = spawn(command, args, { stdio: "pipe" });
      let stdout = "";
      let stderr = "";
      child.stdout.setEncoding("utf8").on("data", (d: string) => (stdout += d));
      child.stderr.setEncoding("utf8").on("data", (d: string) => (stderr += d));
      child.on("error", reject);
      child.on("close", (code) =>
        code === 0
          ? resolve(stdout)
          : reject(new CommandFailed(command, stderr)),
      );
      // A command that does not read its input may close it first.
      child.stdin.on("error", () => undefined);
      child.stdin.end(input);
    }),
  read: (path) => readFile(path, "utf8"),
  write: (path, text) => writeFile(path, text),
};

const NITRO = "/sys/class/misc/nitro_enclaves";

export interface SandboxMemory {
  /** The host's slot count is fixed up front and only a reboot lowers it. */
  reserveSlots(count: number): Promise<void>;
  /**
   * The kernel lends the sandbox pool to its file cache, so a launch can fail
   * while the pool still reports free memory. This takes the memory back.
   */
  reclaim(): Promise<void>;
  freeMib(): Promise<number>;
}

export function createSandboxMemory(system: HostSystem): SandboxMemory {
  return {
    async reserveSlots(count) {
      const path = `${NITRO}/pcie_slots`;
      if (Number(await system.read(path)) < count)
        await system.write(path, String(count));
    },
    async reclaim() {
      await system.write("/proc/sys/vm/drop_caches", "3");
      await system.write("/proc/sys/vm/compact_memory", "1");
    },
    freeMib: async () =>
      Math.floor(Number(await system.read(`${NITRO}/mem_pool/free`)) / 2 ** 20),
  };
}
