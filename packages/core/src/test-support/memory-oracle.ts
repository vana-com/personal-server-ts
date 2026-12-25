/**
 * Process-level peak memory of one workload, measured in a fresh child process.
 *
 * Why a child and the kernel's high-water mark: an in-process sampler cannot see
 * a peak that is allocated and freed between two sample points, and a forced GC
 * erases the evidence. VmHWM is the peak resident set size of the process since
 * it started. It counts every byte the process touched, so a synchronous
 * materialize-then-free still shows up.
 *
 * Contract:
 * - `run(workload)` spawns one child. It loads the module, settles the import's
 *   garbage with forced GCs, then resets the child's high-water mark to its
 *   current resident size (`/proc/self/clear_refs`). The workload runs, and the
 *   net peak is `peakBytes = max(0, hwmAfter - rssAtStart)`, all in one process.
 *   Earlier versions subtracted a separate empty child's HWM. That baseline sat
 *   near 230 MiB for the publish harness, and its own HWM moved by about 10 MiB
 *   between runs, which read a 96 MiB retain as 84 MiB. Measuring the growth
 *   inside one process removes that cross-process noise.
 * - The workload's resolved value must be JSON-serializable; it is returned as
 *   `result`. Anything the caller needs later must go to disk, not the heap.
 * - A workload that throws, or a child that dies (for example on a heap
 *   ceiling), rejects `run` with the child's stderr tail. A report line
 *   that is not JSON, or is not shaped like a report, rejects `run` too.
 * - Linux only: reads `VmHWM` and `VmRSS` from `/proc/self/status` and resets
 *   `VmHWM` through `/proc/self/clear_refs` (needs kernel 4.0+).
 * - Garbage lag: Buffer churn is reclaimed only after a GC, and V8 lets external
 *   memory grow to about 64 MiB before it forces one. `gc: "timer25ms"` (the
 *   default) runs `gc()` every 25 ms for the whole workload.
 *   It gives the floor the writer can reach. `gc: "none"` runs no forced GC and
 *   gives the peak a phone would see, where WebView garbage stays resident. A GC
 *   cannot lower HWM and cannot free live data, so a retained or synchronously
 *   materialized peak shows in full in both modes. Under host load the timer
 *   fires late, so timer-mode readings move by tens of MiB between runs.
 */

import { spawn } from "node:child_process";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";

const TEMP_ROOT_OWNER = ".memory-oracle-owner";
const LEGACY_TEMP_ROOT_AGE_MS = 24 * 60 * 60 * 1000;
const SIGNALS = ["SIGINT", "SIGTERM"] as const;
type CleanupSignal = (typeof SIGNALS)[number];
type RootIdentity = Readonly<{ dev: bigint; ino: bigint }>;

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

function removeTempRoot(root: string, owner: RootIdentity): void {
  try {
    const stat = lstatSync(root, { bigint: true });
    if (!stat.isDirectory() || stat.dev !== owner.dev || stat.ino !== owner.ino)
      return;
    rmSync(root, { recursive: true, force: true });
  } catch {
    // Cleanup must not mask a test error or prevent the process from exiting.
  }
}

function ownerIsGone(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid < 1 || pid > 0x7fffffff) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    // EPERM (and any other failure) is not evidence the process died.
    return errorCode(error) === "ESRCH";
  }
}

function staleTempRoot(root: string, mtimeMs: number): boolean {
  let marker: number;
  try {
    marker = openSync(
      join(root, TEMP_ROOT_OWNER),
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
  } catch (error) {
    return (
      errorCode(error) === "ENOENT" &&
      Date.now() - mtimeMs > LEGACY_TEMP_ROOT_AGE_MS
    );
  }
  try {
    const stat = fstatSync(marker);
    if (!stat.isFile() || stat.size > 32) return false;
    const bytes = Buffer.alloc(33);
    const length = readSync(marker, bytes, 0, bytes.length, 0);
    const value = bytes.toString("utf8", 0, length);
    return (
      length === stat.size &&
      /^[1-9]\d*\n?$/.test(value) &&
      ownerIsGone(Number(value))
    );
  } finally {
    closeSync(marker);
  }
}

function sweepTempRoots(parent: string, prefix: string): void {
  let names: string[];
  try {
    names = readdirSync(parent);
  } catch {
    return;
  }
  for (const name of names) {
    // mkdtemp appends exactly six characters; never touch prefix lookalikes.
    if (
      !name.startsWith(prefix) ||
      !/^[\da-z]{6}$/i.test(name.slice(prefix.length))
    )
      continue;
    const candidate = join(parent, name);
    try {
      const stat = lstatSync(candidate, { bigint: true });
      // Only private directories made by this user are eligible. Never follow
      // a sibling symlink or presume that another user's marker is ours.
      if (
        !stat.isDirectory() ||
        stat.uid !== BigInt(process.getuid?.() ?? -1) ||
        (stat.mode & 0o077n) !== 0n
      )
        continue;
      if (staleTempRoot(candidate, Number(stat.mtimeMs))) {
        removeTempRoot(candidate, stat);
      }
    } catch {
      // A disappearing, unreadable, or otherwise uncertain entry is kept.
    }
  }
}

const tempRoots = new Set<() => void>();

function disposeTempRoots(): void {
  for (const dispose of tempRoots) dispose();
}

const tempRootSignalHandlers: Record<CleanupSignal, () => void> = {
  SIGINT: () => cleanupOnSignal("SIGINT"),
  SIGTERM: () => cleanupOnSignal("SIGTERM"),
};

function cleanupOnSignal(signal: CleanupSignal): void {
  // Let pre-existing handlers preserve their behavior. If we intercepted the
  // default action, restore it and re-send the signal instead of exiting 0.
  const handledElsewhere = process.listenerCount(signal) > 1;
  disposeTempRoots();
  if (!handledElsewhere) process.kill(process.pid, signal);
}

/** Allocate a private test root and clear proven stale siblings of this kind. */
export function createTempRoot(
  prefix: string,
  parent = tmpdir(),
): { root: string; dispose: () => void } {
  if (!prefix || /[\\/\0]/.test(prefix))
    throw new Error("Invalid temp-root prefix");
  const directory = realpathSync(parent);
  sweepTempRoots(directory, prefix);
  const root = mkdtempSync(join(directory, prefix));
  const stat = lstatSync(root, { bigint: true });
  try {
    writeFileSync(join(root, TEMP_ROOT_OWNER), `${process.pid}\n`, {
      flag: "wx",
      mode: 0o600,
    });
  } catch (error) {
    removeTempRoot(root, stat);
    throw error;
  }
  const dispose = () => {
    if (!tempRoots.delete(dispose)) return;
    if (tempRoots.size === 0) {
      process.removeListener("exit", disposeTempRoots);
      for (const signal of SIGNALS)
        process.removeListener(signal, tempRootSignalHandlers[signal]);
    }
    removeTempRoot(root, stat);
  };
  if (tempRoots.size === 0) {
    process.on("exit", disposeTempRoots);
    for (const signal of SIGNALS)
      process.prependListener(signal, tempRootSignalHandlers[signal]);
  }
  tempRoots.add(dispose);
  return { root, dispose };
}

export interface Workload {
  /** Absolute path of a module (`.ts` or `.js`). */
  readonly module: string;
  /** Export to call with `args`. Empty string loads the module and calls nothing. */
  readonly exportName: string;
  readonly args?: unknown;
  /** Heap ceiling for the child, in MiB. Default 2048. */
  readonly heapLimitMiB?: number;
  /** Extra environment for the child, for example allocator tunables. */
  readonly env?: Readonly<Record<string, string>>;
  /**
   * Cap each V8 young-generation semi-space at this many MiB
   * (`--max-semi-space-size`). On Node 24 (64-bit) the default new space
   * reports 64 MiB of capacity at start and 128 MiB after it grows during a
   * long enough workload. Its pages stay resident after their garbage is
   * collected, so a comparison of two input sizes can read how many pages the
   * workload touched as growth with input. A fixed small cap gives both sizes
   * the same capacity and measurably removes that difference (one workload:
   * 18-30 MB of 4x-minus-1x growth became 2-4 MB; live bytes after a full GC
   * were the same at both sizes either way). It is a normalized setting, not
   * default-runtime memory: unset keeps V8's default, which is what a phone or
   * server runs.
   */
  readonly maxSemiSpaceMiB?: number;
}

/**
 * How the child collects garbage while the workload runs.
 * - "timer25ms" (default): `gc()` every 25 ms. Matches a server with an idle
 *   collector; readings are the lowest the writer can reach.
 * - "none": no forced GC. Garbage stays resident until V8 decides to collect.
 *   This is the phone-like peak: the P3 Pixel run showed WebView garbage
 *   staying resident, up to 5.4 GB.
 */
export type GcMode = "timer25ms" | "none";

export interface RunOptions {
  readonly gc?: GcMode;
}

export interface MemoryRun<R = unknown> {
  /** Child HWM after the workload minus its resident size at start, floored at 0. */
  readonly peakBytes: number;
  /** Resident size of the child after the module loaded, before the workload. */
  readonly baselineBytes: number;
  /** Child HWM after the workload, before subtracting the start size. */
  readonly rawPeakBytes: number;
  readonly result: R;
}

const LINE_PREFIX = "MEMORY_ORACLE ";
const CHILD = fileURLToPath(
  new URL("./memory-oracle-child.mjs", import.meta.url),
);

interface ChildReport {
  readonly hwmBytes: number;
  readonly startBytes: number;
  readonly result: unknown;
}

function spawnChild(workload: Workload, gc: GcMode): Promise<ChildReport> {
  const heap = workload.heapLimitMiB ?? 2048;
  const args = [
    // A compiled workload needs no loader realm or TypeScript compiler.
    // Keep the existing loader for source workloads, including on Node 20.
    ...(/\.(?:[cm]?ts|tsx)$/.test(workload.module) ? ["--import", "tsx"] : []),
    "--expose-gc",
    `--max-old-space-size=${heap}`,
    ...(workload.maxSemiSpaceMiB === undefined
      ? []
      : [`--max-semi-space-size=${workload.maxSemiSpaceMiB}`]),
    CHILD,
    workload.module,
    workload.exportName,
    JSON.stringify(workload.args ?? null),
    gc,
  ];
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, {
      stdio: ["ignore", "pipe", "pipe"],
      // Eager malloc trim. Free allocator memory left by the import stays
      // resident and is reused by the workload's first allocations, so RSS
      // grows by less than the workload retained (87 to 94 MiB for 96 MiB).
      // Trimming at once makes the start point hold no reusable slack.
      env: {
        ...process.env,
        NODE_NO_WARNINGS: "1",
        MALLOC_TRIM_THRESHOLD_: "0",
        MALLOC_TOP_PAD_: "0",
        ...workload.env,
      },
    });
    let stdout = "";
    let stderr = "";
    const stdoutDecoder = new StringDecoder("utf8");
    const stderrDecoder = new StringDecoder("utf8");
    child.stdout.on("data", (d: Buffer) => {
      stdout += stdoutDecoder.write(d);
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += stderrDecoder.write(d);
    });
    child.on("error", reject);
    child.on("close", (code, signal) => {
      stdout += stdoutDecoder.end();
      stderr += stderrDecoder.end();
      const line = stdout
        .split("\n")
        .filter((l) => l.startsWith(LINE_PREFIX))
        .at(-1);
      if (code !== 0 || !line) {
        const tail = stderr.slice(-800).trim();
        reject(
          new Error(
            `memory-oracle child for ${workload.exportName || "load-only"} ` +
              `exited ${code ?? signal}: ${tail}`,
          ),
        );
        return;
      }
      const payload = line.slice(LINE_PREFIX.length);
      let report: unknown;
      try {
        report = JSON.parse(payload);
      } catch (error) {
        reject(
          new Error(
            `memory-oracle child for ${workload.exportName || "load-only"} ` +
              `wrote an unreadable report: ${(error as Error).message}`,
          ),
        );
        return;
      }
      if (
        typeof report !== "object" ||
        report === null ||
        !Number.isFinite((report as ChildReport).hwmBytes) ||
        !Number.isFinite((report as ChildReport).startBytes)
      ) {
        reject(
          new Error(
            `memory-oracle child for ${workload.exportName || "load-only"} ` +
              `wrote a malformed report: ${payload.slice(0, 200)}`,
          ),
        );
        return;
      }
      resolve(report as ChildReport);
    });
  });
}

/** Run one workload in a fresh child and return its peak above the start size. */
export async function run<R = unknown>(
  workload: Workload,
  opts: RunOptions = {},
): Promise<MemoryRun<R>> {
  const measured = await spawnChild(workload, opts.gc ?? "timer25ms");
  return {
    peakBytes: Math.max(0, measured.hwmBytes - measured.startBytes),
    baselineBytes: measured.startBytes,
    rawPeakBytes: measured.hwmBytes,
    result: measured.result as R,
  };
}
