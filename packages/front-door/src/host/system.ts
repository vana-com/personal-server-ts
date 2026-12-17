/** What the launcher asks of Linux. Tests replace it. */

import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";

export interface HostSystem {
  /** Resolves with standard output. Rejects when the command fails. */
  run(
    command: string,
    args: string[],
    options?: { timeout?: number; signal?: AbortSignal },
  ): Promise<string>;
  read(path: string): Promise<string>;
  write(path: string, text: string): Promise<void>;
}

export class CommandFailed extends Error {
  constructor(
    command: string,
    readonly stderr: string,
    readonly status: number | null = null,
  ) {
    super(`${command} failed`);
    this.name = "CommandFailed";
  }
}

export const linux: HostSystem = {
  run: (command, args, options) =>
    new Promise((resolve, reject) => {
      const child = execFile(
        command,
        args,
        {
          timeout: options?.timeout ?? 8000,
          killSignal: "SIGKILL",
          maxBuffer: 256 * 1024,
          signal: options?.signal,
          encoding: "utf8",
          env: { ...process.env, LC_ALL: "C" },
        },
        (error, stdout, stderr) => {
          if (error)
            reject(
              new CommandFailed(
                command,
                stderr,
                typeof error.code === "number" ? error.code : null,
              ),
            );
          else resolve(stdout);
        },
      );
      child.stdin?.end();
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
