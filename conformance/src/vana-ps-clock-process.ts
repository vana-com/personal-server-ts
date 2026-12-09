// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import { fork, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cp, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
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
  /**
   * Stop the server, copy its stopped state directory, start the server again on the original and start a second,
   * stale process on the copy. Neither the original nor the copy is edited. The copy's clock follows `advanceTo`.
   */
  freezeReplica(): Promise<{ readonly endpoint: string; readonly instanceId: string; readonly takeOver: () => Promise<void> }>;
  /** Stop the serving process and start it again on the same state directory with the same owner key. */
  restart(): Promise<void>;
  /** Which process the proxy forwards to now: "pid:<n>" of the launcher's own child. */
  serving(): string;
}

/** The boot variants the launcher knows how to write a declaration set for. */
export type ClockVariant = "no-consent-time";

export interface ClockLaunchOptions {
  /** Boot with another declaration set. Needs the launcher's variant file. */
  readonly variant?: ClockVariant;
}

export interface BootExtra {
  readonly ownerKey: string;
  readonly variant?: ClockVariant;
}

interface ClockProcessIo {
  readonly temp: typeof mkdtemp;
  readonly read: (path: string) => Promise<string>;
  readonly write: (path: string, value: string) => Promise<void>;
  readonly move: (from: string, to: string) => Promise<void>;
  readonly remove: (path: string) => Promise<void>;
  readonly launch: (bootPath: string, stateDir: string, origin: string, extra?: BootExtra) => ChildProcess;
  readonly startProxy: (upstream: () => string) => Promise<RecordingProxy>;
}

const io: ClockProcessIo = {
  temp: mkdtemp,
  read: (path) => readFile(path, "utf8"),
  write: (path, value) => writeFile(path, value, { mode: 0o600, flag: "wx" }),
  move: rename,
  remove: (path) => rm(path, { recursive: true, force: true }),
  startProxy: (upstream) => startRecordingProxy(upstream),
  launch: (bootPath, stateDir, origin, extra) =>
    fork(bootPath, [stateDir, origin, ...(extra ? [extra.ownerKey, extra.variant ?? ""] : [])], {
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

interface Booted {
  readonly child: ChildProcess;
  readonly closed: Promise<boolean>;
  readonly ready: Ready;
  readonly dir: string;
}

/** Own a fresh fixture process and its clock file. The boot path comes only from the launcher, never the target URL. */
export async function launchVanaClockProcess(
  bootPath: string,
  time: number,
  host: ClockProcessIo = io,
  options: ClockLaunchOptions = {},
): Promise<VanaClockProcess> {
  let current = validInstant(time);
  const state = await host.temp(join(tmpdir(), "pdpp-vana-clock-"));
  // One owner key for every process of this fixture, so a reopened or copied state directory has the same owner.
  const extra: BootExtra = {
    ownerKey: `0x${randomBytes(32).toString("hex")}`,
    ...(options.variant && { variant: options.variant }),
  };
  let stopped = false;
  let proxy: RecordingProxy | undefined;
  let serverUrl = "";
  let updates: Promise<void> = Promise.resolve();
  let cleanup: Promise<void> | undefined;
  /** Every process this fixture started that has not been stopped, and every directory it made. */
  const live = new Set<Booted>();
  const made: string[] = [state];
  let serving: Booted | undefined;

  const stopProcess = async (booted: Booted): Promise<void> => {
    live.delete(booted);
    booted.child.kill("SIGTERM");
    if (!(await within(booted.closed, 5000))) {
      booted.child.kill("SIGKILL");
      if (!(await within(booted.closed, 2000)))
        throw new Error("The disposable clock server could not be stopped; its state was retained");
    }
  };

  const boot = async (dir: string, origin: string): Promise<Booted> => {
    const child = host.launch(bootPath, dir, origin, extra);
    const closed = new Promise<boolean>((resolve) => child.once("close", () => {
      resolve(true);
    }));
    const booted = { child, closed, dir } as { child: ChildProcess; closed: Promise<boolean>; dir: string; ready?: Ready };
    live.add(booted as Booted);
    const ready = await within(
      new Promise<Ready>((resolve, reject) => {
        child.once("error", reject);
        child.once("close", () => reject(new Error("The disposable clock server exited before it was ready")));
        child.once("message", (message) => {
          const received = readyMessage(message);
          if (!received) reject(new Error("The disposable clock server did not provide a loopback readiness receipt"));
          else resolve(received);
        });
      }),
      30_000,
    );
    if (!ready) throw new Error("The disposable clock server did not become ready");
    booted.ready = ready;
    return booted as Booted;
  };

  const close = (): Promise<void> => {
    stopped = true;
    cleanup ??= (async () => {
      await updates;
      for (const booted of [...live]) await stopProcess(booted);
      await proxy?.close();
      for (const dir of made) await host.remove(dir);
    })();
    return cleanup;
  };

  const writeClock = async (dir: string, instant: number): Promise<void> => {
    const pending = join(dir, "clock.ms.next");
    await host.write(pending, `${instant}\n`);
    await host.move(pending, join(dir, "clock.ms"));
  };

  try {
    await host.write(join(state, "clock.ms"), `${current}\n`);
    // The proxy is up before the server boots, so the origin the server publishes is the proxy's.
    proxy = await host.startProxy(() => serverUrl);
    serving = await boot(state, proxy.url);
    const ready = serving.ready;
    serverUrl = ready.baseUrl;
    if (await host.read(join(state, "clock.ms")) !== `${current}\n`) throw new Error("The disposable clock changed during launch");
    let replica: Booted | undefined;
    const pid = (booted: Booted) => `pid:${booted.child.pid ?? "unknown"}`;
    return {
      ...ready,
      baseUrl: proxy.url,
      proxy,
      now: () => current,
      advanceTo: (next) => {
        const step = updates.then(async () => {
          if (stopped) throw new Error("The disposable clock server is closed");
          validInstant(next);
          // Every live process reads its own state directory's clock, the replica's included.
          for (const booted of live) await writeClock(booted.dir, next);
          current = next;
        });
        updates = step.catch(() => undefined);
        return step;
      },
      close,
      serving: () => (serving ? pid(serving) : ""),
      restart: () => {
        const step = updates.then(async () => {
          if (stopped || !serving || !proxy) throw new Error("The disposable clock server is closed");
          const old = serving;
          await stopProcess(old);
          serving = await boot(old.dir, proxy.url);
          serverUrl = serving.ready.baseUrl;
          if (old === replica) replica = serving;
        });
        updates = step.catch(() => undefined);
        return step;
      },
      freezeReplica: () => {
        const result = updates.then(async () => {
          if (stopped || !serving || !proxy) throw new Error("The disposable clock server is closed");
          if (replica) throw new Error("A replica was already frozen for this fixture");
          // Stop the original so its files are quiet, copy them whole, then start it again on the original.
          await stopProcess(serving);
          const copy = await host.temp(join(tmpdir(), "pdpp-vana-clock-replica-"));
          made.push(copy);
          await cp(state, copy, { recursive: true, force: true });
          serving = await boot(state, proxy.url);
          serverUrl = serving.ready.baseUrl;
          // The replica publishes the same origin; it is reached on its own loopback address, not through the proxy.
          const stale = await boot(copy, proxy.url);
          replica = stale;
          return {
            endpoint: `${stale.ready.baseUrl}/pdpp/v1/grant-lifecycle`,
            instanceId: pid(stale),
            takeOver: async () => {
              serverUrl = stale.ready.baseUrl;
              serving = stale;
            },
          };
        });
        updates = result.then(() => undefined, () => undefined);
        return result;
      },
    };
  } catch (error) {
    await close();
    throw error;
  }
}
