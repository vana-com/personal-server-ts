import { CommandFailed, type HostSystem } from "./system.js";
import { once } from "node:events";
import { createServer } from "node:net";
import * as fs from "node:fs/promises";
import { isAbsolute, join } from "node:path";

export class UnverifiedGuest extends Error {}

const marker = ".front-door-launcher";

async function privateDirectory(dir: string) {
  const stat = await fs.lstat(dir);
  if (
    !isAbsolute(dir) ||
    !stat.isDirectory() ||
    stat.uid !== process.getuid!() ||
    (stat.mode & 0o777) !== 0o700
  )
    throw new Error("unsafe runtime directory");
}

async function check(dir: string) {
  await privateDirectory(dir);
  const id = join(dir, marker);
  if (!(await fs.lstat(id)).isFile())
    throw new Error("missing ownership marker");
  const owner = await fs.readFile(id, "utf8");
  if (!isAbsolute(owner)) throw new Error("invalid ownership marker");
  return owner;
}

const exists = (dir: string) =>
  fs.lstat(dir).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
  });

// Remove the marker last. Only an empty retired directory may lack it.
async function discard(dir: string) {
  await privateDirectory(dir);
  const entries = await fs.readdir(dir);
  if (entries.length) {
    await check(dir);
    for (const name of entries)
      if (name !== marker) await fs.rm(join(dir, name), { recursive: true });
    await fs.rm(join(dir, marker));
  }
  await fs.rmdir(dir);
}

export async function removeRuntime(dir: string) {
  await check(dir);
  const retired = dir + ".retired";
  if (await exists(retired)) throw new Error("retirement path in use");
  await fs.rename(dir, retired);
  await discard(retired);
}

export async function prepareRuntime(
  dir: string,
  firecracker: string,
  system: HostSystem,
) {
  const stage = dir + ".new";
  const retired = dir + ".retired";
  if (await exists(retired)) await discard(retired);
  if (await exists(stage)) {
    await privateDirectory(stage);
    await fs.rm(join(stage, marker), { force: true });
    await fs.rmdir(stage);
  }
  await fs.mkdir(stage, { mode: 0o700 });
  await fs.writeFile(join(stage, marker), firecracker, {
    flag: "wx",
    mode: 0o600,
  });
  if (await exists(dir)) {
    const previous = await check(dir);
    try {
      await system.run("python3", ["-c", reap, dir, previous]);
    } catch (error) {
      if (error instanceof CommandFailed && error.status === 2)
        throw new UnverifiedGuest("cannot verify prior Firecracker executable");
      throw error;
    }
    await removeRuntime(dir);
  }
  await fs.rename(stage, dir);
}

// Linux abstract sockets disappear on process death, even after SIGKILL.
export async function lockRuntime(dir: string) {
  const server = createServer((socket) => socket.destroy());
  server.listen(process.platform === "linux" ? "\0" + dir : dir + ".lock");
  await once(server, "listening");
  return () => new Promise<void>((resolve) => server.close(() => resolve()));
}

// Pin the process before inspecting argv so a recycled PID cannot be signalled.
// Match the executable recorded by the previous launcher and its exact config
// path. Linux uses the interpreter as argv[0] for the integration-test script.
const reap = String.raw`
import os, re, select, signal, sys
directory, binary = sys.argv[1:]
for pid in os.listdir("/proc"):
    if not pid.isdecimal():
        continue
    fd = None
    try:
        fd = os.pidfd_open(int(pid))
        if os.stat("/proc/" + pid).st_uid != os.getuid():
            continue
        with open("/proc/" + pid + "/cmdline", "rb") as stream:
            args = os.fsdecode(stream.read(8192)).split("\0")
        executable = binary
        if len(args) == 6 and binary.endswith("/linux-check/fake_firecracker.py") and args[0].endswith("python3"):
            executable = sys.executable
            args = args[1:]
        if len(args) != 5 or args[:3] != [binary, "--no-api", "--config-file"] or args[4]:
            continue
        if not re.fullmatch(re.escape(directory) + r"/[1-9][0-9]{0,2}/config\.json", args[3]):
            continue
        try:
            matches = os.path.samefile("/proc/" + pid + "/exe", executable)
        except OSError:
            matches = False
        if not matches:
            if select.select([fd], [], [], 0)[0]:
                continue  # exited while we inspected it
            sys.exit(2)
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        if not select.select([fd], [], [], 3)[0]:
            sys.exit(1)
    except (FileNotFoundError, ProcessLookupError):
        pass
    finally:
        if fd is not None:
            os.close(fd)
`;
