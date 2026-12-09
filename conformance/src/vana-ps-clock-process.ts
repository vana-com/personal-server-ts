// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import { fork, type ChildProcess } from "node:child_process";
import { mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { startRecordingProxy, type RecordingProxy } from "./vana-ps-recording-proxy.ts";

interface Ready {
  readonly baseUrl: string;
  readonly ownerBootstrapToken: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly sourceId: string;
}

export interface VanaClockProcess extends Ready {
  /** The proxy in front of the server. `baseUrl` is its origin, which is also the origin the server publishes. */
  readonly proxy: RecordingProxy;
  now(): number;
  advanceTo(time: number): Promise<void>;
  close(): Promise<void>;
}

interface ClockProcessIo {
  readonly temp: typeof mkdtemp;
  readonly read: (path: string) => Promise<string>;
  readonly write: (path: string, value: string) => Promise<void>;
  readonly move: (from: string, to: string) => Promise<void>;
  readonly remove: (path: string) => Promise<void>;
  readonly launch: (bootPath: string, stateDir: string, origin: string) => ChildProcess;
  readonly startProxy: (upstream: () => string) => Promise<RecordingProxy>;
}

const io: ClockProcessIo = {
  temp: mkdtemp,
  read: (path) => readFile(path, "utf8"),
  write: (path, value) => writeFile(path, value, { mode: 0o600, flag: "wx" }),
  move: rename,
  remove: (path) => rm(path, { recursive: true, force: true }),
  startProxy: (upstream) => startRecordingProxy(upstream),
  launch: (bootPath, stateDir, origin) =>
    fork(bootPath, [stateDir, origin], {
      cwd: dirname(bootPath),
      // A fixture cannot inherit the main run's owner, operator, service or log configuration.
      env: { HOME: stateDir, PATH: process.env.PATH ?? "" },
      execArgv: ["--import", "tsx"],
      stdio: ["ignore", "ignore", "ignore", "ipc"],
    }),
};

function validInstant(time: number): number {
  if (!Number.isSafeInteger(time) || !Number.isFinite(new Date(time).getTime()))
    throw new Error("Expected a finite disposable clock instant in milliseconds");
  return time;
}

function readyMessage(value: unknown): Ready | undefined {
  if (typeof value !== "object" || value === null || !("ready" in value) || value.ready !== true) return;
  const ready = value as Partial<Ready>;
  const { baseUrl, ownerBootstrapToken, clientId, redirectUri, sourceId } = ready;
  if (
    typeof baseUrl !== "string" ||
    !/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/u.test(baseUrl) ||
    Number(baseUrl.slice(baseUrl.lastIndexOf(":") + 1)) > 65535 ||
    typeof ownerBootstrapToken !== "string" || ownerBootstrapToken.length === 0 ||
    typeof clientId !== "string" ||
    typeof redirectUri !== "string" ||
    typeof sourceId !== "string"
  ) return;
  return { baseUrl, ownerBootstrapToken, clientId, redirectUri, sourceId };
}

function within<T>(result: Promise<T>, ms: number): Promise<T | undefined> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => resolve(undefined), ms);
    void result.then(
      (value) => { clearTimeout(timer); resolve(value); },
      (error) => { clearTimeout(timer); reject(error); },
    );
  });
}

/** Own a fresh fixture process and its clock file. The boot path comes only from the launcher, never the target URL. */
export async function launchVanaClockProcess(
  bootPath: string,
  time: number,
  host: ClockProcessIo = io,
): Promise<VanaClockProcess> {
  let current = validInstant(time);
  const state = await host.temp(join(tmpdir(), "pdpp-vana-clock-"));
  const clock = join(state, "clock.ms");
  let stopped = false;
  let child: ChildProcess | undefined;
  let proxy: RecordingProxy | undefined;
  let serverUrl = "";
  let childClosed: Promise<boolean> | undefined;
  let updates: Promise<void> = Promise.resolve();
  let cleanup: Promise<void> | undefined;

  const close = (): Promise<void> => {
    stopped = true;
    cleanup ??= (async () => {
      await updates;
      if (child && childClosed) {
        child.kill("SIGTERM");
        if (!(await within(childClosed, 5000))) {
          child.kill("SIGKILL");
          if (!(await within(childClosed, 2000)))
            throw new Error("The disposable clock server could not be stopped; its state was retained");
        }
      }
      await proxy?.close();
      await host.remove(state);
    })();
    return cleanup;
  };

  try {
    await host.write(clock, `${current}\n`);
    // The proxy is up before the server boots, so the origin the server publishes is the proxy's.
    proxy = await host.startProxy(() => serverUrl);
    child = host.launch(bootPath, state, proxy.url);
    const proc = child;
    childClosed = new Promise((resolve) => proc.once("close", () => {
      stopped = true;
      resolve(true);
    }));
    const ready = await within(
      new Promise<Ready>((resolve, reject) => {
        proc.once("error", reject);
        proc.once("close", () => reject(new Error("The disposable clock server exited before it was ready")));
        proc.once("message", (message) => {
          const received = readyMessage(message);
          if (!received) reject(new Error("The disposable clock server did not provide a loopback readiness receipt"));
          else resolve(received);
        });
      }),
      30_000,
    );
    if (!ready) throw new Error("The disposable clock server did not become ready");
    serverUrl = ready.baseUrl;
    if (await host.read(clock) !== `${current}\n`) throw new Error("The disposable clock changed during launch");
    return {
      ...ready,
      baseUrl: proxy.url,
      proxy,
      now: () => current,
      advanceTo: (next) => {
        const step = updates.then(async () => {
          if (stopped) throw new Error("The disposable clock server is closed");
          validInstant(next);
          const pending = `${clock}.next`;
          await host.write(pending, `${next}\n`);
          await host.move(pending, clock);
          current = next;
        });
        updates = step.catch(() => undefined);
        return step;
      },
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}
