/** One Firecracker process, from its start until it is gone. */

import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, writeFile } from "node:fs/promises";
import { createServer, type Server, type Socket } from "node:net";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { logGuest, type LaunchFailure, type Role } from "./log.js";
import { gatewayAddress, guestAddress, tapName } from "./network.js";

/** The guest dials this vsock port; Firecracker turns it into `<path>_5000`. */
const BOOT_PORT = 5000;
// Confidential Nitro sandboxes have no serial console. The keeper opens a
// separate, optional vsock for fixed guest events, independent of boot.
const EVENT_PORT = 5001;
const MAX_LINE = 1024;

export interface SandboxSize {
  memoryMib: number;
  vcpus: number;
}

export interface SandboxOptions extends SandboxSize {
  journal?: (line: string) => void;
  role: Role;
  place: number;
  /** The measured image. There is no disk, so nothing else goes in. */
  image: string;
  firecracker: string;
  /** Deleted when the sandbox is gone. */
  dir: string;
  /** Stops the launch. It does not end a sandbox that has booted. */
  signal: AbortSignal;
}

export interface Sandbox {
  /** Resolves when the process is gone, however it ended. */
  exited: Promise<number | null>;
  /** Safe to repeat. Resolves when the process is gone. */
  kill(): Promise<void>;
}

export class LaunchError extends Error {
  constructor(readonly reason: LaunchFailure) {
    super(`launch failed: ${reason}`);
    this.name = "LaunchError";
  }
}

export function firecrackerConfig(
  o: Pick<SandboxOptions, "place" | "image" | "memoryMib" | "vcpus">,
  vsockPath: string,
) {
  return {
    "boot-source": { kernel_image_path: o.image },
    "machine-config": { vcpu_count: o.vcpus, mem_size_mib: o.memoryMib },
    drives: [],
    "network-interfaces": [
      {
        iface_id: "eth0",
        host_dev_name: tapName(o.place),
        // The same for every sandbox of this place, so the host's address
        // table stays right when the place is used again.
        guest_mac: `06:00:0a:09:${hexByte(o.place)}:02`,
      },
    ],
    vsock: { guest_cid: 3, uds_path: vsockPath },
    enclave: { cpu_overcommit: true },
  };
}
const hexByte = (n: number) => n.toString(16).padStart(2, "0");

/** Resolves when the guest has its role and its address. Cleans up if not. */
export async function launchSandbox(o: SandboxOptions): Promise<Sandbox> {
  o.signal.throwIfAborted();
  await mkdir(o.dir, { recursive: true, mode: 0o700 });
  const vsockPath = join(o.dir, "v.sock");
  const configPath = join(o.dir, "config.json");
  await writeFile(configPath, JSON.stringify(firecrackerConfig(o, vsockPath)));

  const boot = createServer();
  const connections = new Set<Socket>();
  boot.on("connection", (socket) => {
    connections.add(socket);
    socket.on("error", () => undefined);
    socket.on("close", () => connections.delete(socket));
  });
  boot.listen(`${vsockPath}_${BOOT_PORT}`);
  await once(boot, "listening");

  const events = createServer((socket) => {
    connections.add(socket);
    socket.on("close", () => connections.delete(socket));
    capture(socket, "events", o);
  });
  events.maxConnections = 1;
  events.listen(`${vsockPath}_${EVENT_PORT}`);
  try {
    await once(events, "listening");
  } catch (error) {
    boot.close();
    throw error;
  }

  const child = spawn(
    o.firecracker,
    ["--no-api", "--config-file", configPath],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  capture(child.stdout, "stdout", o);
  capture(child.stderr, "stderr", o);
  const exited = new Promise<number | null>((resolve) => {
    child.on("error", () => {
      if (child.pid === undefined) resolve(null);
    });
    child.on("close", resolve);
  }).then((status) => {
    for (const socket of connections) socket.destroy();
    boot.close();
    events.close();
    return status;
  });
  const kill = async () => {
    child.kill("SIGKILL");
    await exited;
  };

  try {
    await Promise.race([
      bootGuest(boot, o),
      exited.then(() => {
        throw new LaunchError("exited");
      }),
      aborted(o.signal),
    ]);
  } catch (error) {
    await kill();
    const reason = error instanceof LaunchError ? error.reason : "refused";
    throw new LaunchError(reason);
  }
  return { exited, kill };
}

async function bootGuest(server: Server, o: SandboxOptions): Promise<void> {
  const [socket] = (await once(server, "connection")) as [Socket];

  const lines = readLines(socket);
  await expectLine(lines, "init");
  // The role is measured and locked by the guest. Nothing else is told to it:
  // a setting on the kernel command line would change PCR0 per sandbox.
  socket.write(
    `net ${guestAddress(o.place)}/30 ${gatewayAddress(o.place)} ${o.role}\n`,
  );
  await expectLine(lines, "ok");
  // Nothing more is said here. Keep reading so that the guest never blocks.
  await lines.return(undefined);
  socket.resume();
}

async function expectLine(lines: AsyncGenerator<string>, expected: string) {
  const { value } = (await lines.next()) as { value?: string };
  if (value !== expected) throw new LaunchError("refused");
}

async function* readLines(socket: Socket): AsyncGenerator<string> {
  let text = "";
  for await (const chunk of socket.iterator({ destroyOnReturn: false })) {
    text += String(chunk);
    for (let end; (end = text.indexOf("\n")) >= 0; text = text.slice(end + 1))
      yield text.slice(0, end);
    if (text.length > MAX_LINE) return;
  }
}

/** Rejects with the signal's own LaunchError. */
export function aborted(signal: AbortSignal): Promise<never> {
  return new Promise((_, reject) => {
    const fail = () => reject(signal.reason as Error);
    if (signal.aborted) fail();
    else signal.addEventListener("abort", fail, { once: true });
  });
}

// Keep draining even when the journal falls behind. Bound the unfinished line
// independently of how long the guest goes without writing a newline.
function capture(pipe: Readable, stream: string, o: SandboxOptions) {
  const journal = o.journal ?? logGuest;
  let line = "";
  const flush = () => {
    if (!line) return;
    journal(`guest ${o.role} ${o.place} ${stream}: ${line}`);
    line = "";
  };
  pipe.setEncoding("utf8");
  pipe.on("data", (chunk: string) => {
    const parts = chunk.split("\n");
    for (const [index, part] of parts.entries()) {
      if (index) flush();
      if (line.length < MAX_LINE)
        line += part.replace(/[^ -~]/g, "").slice(0, MAX_LINE - line.length);
    }
  });
  pipe.on("error", () => pipe.destroy());
  pipe.on("close", flush);
}
