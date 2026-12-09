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
  /** The proxy in front of the server. `baseUrl` is its origin, which is also the origin the original server publishes. The other Ready fields are read from the serving process each time. */
  readonly proxy: RecordingProxy;
  now(): number;
  advanceTo(time: number): Promise<void>;
  close(): Promise<void>;
  /**
   * Stop the server, copy its stopped state directory, start the server again on the original and start a second,
   * stale process on the copy. Neither the original nor the copy is edited. The copy's clock follows `advanceTo`.
   */
  freezeReplica(): Promise<{ readonly endpoint: string; readonly instanceId: string; readonly takeOver: () => Promise<void> }>;
  /**
   * Stop the serving process and start it again on the same state directory with the same owner key, so it opens the
   * store it wrote and keeps nothing in memory. The address callers use (the proxy's) and the owner stay the same; the
   * boot credential is new, and is read from `ownerBootstrapToken` afterwards.
   *
   * `whileStopped`, when given, runs once the process has ended and before the next one starts, with the state
   * directory of the process that was serving. The store controls use it to copy or put back whole files while nothing
   * has them open. If it throws, the server is still started again, the fixture is closed, and the error is raised.
   */
  restart(whileStopped?: (stateDir: string) => Promise<void>, config?: ClockBootConfig): Promise<void>;
  /**
   * The instance serving now, as "pid:<n>@<its own origin>", or "" when no answer from it can be attributed: the child
   * is not running, or a probe through the proxy was not forwarded to its origin and answered.
   */
  serving(): Promise<string>;
}

/**
 * The boot variants the launcher knows how to write a declaration set for. A variant is launcher configuration only:
 * naming it proves nothing about the assessed product, and no verdict (pass or not-applicable) may rest on the label.
 * A case that needs a product without a feature must read the product's own published answer from the booted server.
 */
export type ClockVariant = "no-consent-time";

export interface ClockLaunchOptions {
  /** Boot with another declaration set. Needs the launcher's variant file. Configuration only; it earns no verdict. */
  readonly variant?: ClockVariant;
}

/** Configuration an operator may change in a variant boot of the disposable server. */
export interface ClockBootConfig {
  /** The grant lifetime, in seconds, the server's own configuration gives its ordinary clients. */
  readonly grantLifetimeSeconds?: number;
}

export interface BootExtra extends ClockBootConfig {
  readonly ownerKey: string;
  readonly variant?: ClockVariant;
}

interface ClockProcessIo {
  readonly temp: typeof mkdtemp;
  readonly read: (path: string) => Promise<string>;
  readonly write: (path: string, value: string) => Promise<void>;
  readonly move: (from: string, to: string) => Promise<void>;
  readonly remove: (path: string) => Promise<void>;
  readonly copy: (from: string, to: string) => Promise<void>;
  readonly launch: (bootPath: string, stateDir: string, origin: string, extra?: BootExtra) => ChildProcess;
  readonly startProxy: (upstream: () => string) => Promise<RecordingProxy>;
}

const io: ClockProcessIo = {
  temp: mkdtemp,
  read: (path) => readFile(path, "utf8"),
  write: (path, value) => writeFile(path, value, { mode: 0o600, flag: "wx" }),
  move: rename,
  remove: (path) => rm(path, { recursive: true, force: true }),
  copy: (from, to) => cp(from, to, { recursive: true, force: true }),
  startProxy: (upstream) => startRecordingProxy(upstream),
  launch: (bootPath, stateDir, origin, extra) =>
    fork(bootPath, [stateDir, origin, ...(extra?.variant ? [extra.variant] : [])], {
      cwd: dirname(bootPath),
      // A fixture cannot inherit the main run's owner, operator, service or log configuration. The owner key goes in
      // the child's environment, not its argument list, which other local processes can read; the boot file removes it.
      env: {
        HOME: stateDir,
        PATH: process.env.PATH ?? "",
        ...(extra && { PDPP_CLOCK_OWNER_KEY: extra.ownerKey }),
        ...(extra?.grantLifetimeSeconds !== undefined && {
          PDPP_CLOCK_GRANT_LIFETIME_SECONDS: String(extra.grantLifetimeSeconds),
        }),
      },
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

interface Starting {
  readonly child: ChildProcess;
  readonly closed: Promise<boolean>;
  readonly dir: string;
  /** False once the child's exit is confirmed (by a stop or on its own). */
  alive: boolean;
}

interface Booted extends Starting {
  readonly ready: Ready;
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
  /** Every process this fixture started whose exit is not confirmed, and every directory it made. */
  const live = new Set<Starting>();
  const made: string[] = [state];
  let serving: Booted | undefined;
  let skewed = false;
  let bootConfig: ClockBootConfig = {};

  /** A process leaves `live` only when its exit is confirmed, so a failed stop stays tracked for a retry. */
  const stopProcess = async (booted: Starting): Promise<void> => {
    if (!booted.alive) return;
    booted.child.kill("SIGTERM");
    if (!(await within(booted.closed, 5000))) {
      booted.child.kill("SIGKILL");
      if (!(await within(booted.closed, 2000)))
        throw new Error("The disposable clock server could not be stopped; its state was retained");
    }
  };

  const boot = async (dir: string, origin: string): Promise<Booted> => {
    const child = host.launch(bootPath, dir, origin, { ...extra, ...bootConfig });
    const starting: Starting = { child, closed: Promise.resolve(false), dir, alive: true };
    const closed = new Promise<boolean>((resolve) => child.once("close", () => {
      starting.alive = false;
      live.delete(starting);
      resolve(true);
    }));
    (starting as { closed: Promise<boolean> }).closed = closed;
    live.add(starting);
    try {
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
      return Object.assign(starting, { ready });
    } catch (error) {
      // A boot that did not finish must not stay running beside a retry; if it cannot be stopped it stays in `live`.
      await stopProcess(starting).catch(() => undefined);
      throw error;
    }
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

  /** Stage every pending clock file, then move them all into place; a failure after the first move is a no-decision. */
  const writeClocks = async (dirs: readonly string[], instant: number): Promise<void> => {
    const staged: string[] = [];
    try {
      for (const dir of dirs) {
        await host.write(join(dir, "clock.ms.next"), `${instant}\n`);
        staged.push(dir);
      }
    } catch (error) {
      for (const dir of staged) await host.remove(join(dir, "clock.ms.next")).catch(() => undefined);
      throw error;
    }
    let moved = 0;
    try {
      for (const dir of dirs) {
        await host.move(join(dir, "clock.ms.next"), join(dir, "clock.ms"));
        moved += 1;
      }
    } catch (error) {
      if (moved > 0) skewed = true;
      throw error;
    }
  };

  /** The serving process names itself by pid and its own loopback origin, which no other process shares. */
  const identity = (booted: Booted) => `pid:${booted.child.pid ?? "unknown"}@${booted.ready.baseUrl}`;

  try {
    await host.write(join(state, "clock.ms"), `${current}\n`);
    // The proxy is up before the server boots, so the origin the server publishes is the proxy's.
    proxy = await host.startProxy(() => serverUrl);
    serving = await boot(state, proxy.url);
    serverUrl = serving.ready.baseUrl;
    if (await host.read(join(state, "clock.ms")) !== `${current}\n`) throw new Error("The disposable clock changed during launch");
    let replica: Booted | undefined;
    const proxied = proxy;
    const queued = <T>(work: () => Promise<T>): Promise<T> => {
      const step = updates.then(work);
      updates = step.then(() => undefined, () => undefined);
      return step;
    };
    const open = (): { readonly serving: Booted; readonly proxy: RecordingProxy } => {
      if (stopped || !serving) throw new Error("The disposable clock server is closed");
      return { serving, proxy: proxied };
    };
    // Ready fields are read from the process serving now: after a restart or takeover the boot credential is new.
    const fields = {
      get ownerBootstrapToken() { return serving?.ready.ownerBootstrapToken ?? ""; },
      get clientId() { return serving?.ready.clientId ?? ""; },
      get redirectUri() { return serving?.ready.redirectUri ?? ""; },
      get sourceId() { return serving?.ready.sourceId ?? ""; },
    };
    return Object.defineProperties({
      // The address callers use is the proxy's, which always forwards to the serving process.
      baseUrl: proxied.url,
      proxy: proxied,
      now: () => current,
      advanceTo: (next: number) => queued(async () => {
        if (stopped) throw new Error("The disposable clock server is closed");
        validInstant(next);
        if (skewed) throw new Error("The disposable clocks were left at different times; no decision can be made");
        if (!serving?.alive) throw new Error("The serving process is not running; its clock was not advanced");
        // Every live process reads its own state directory's clock, the replica's included.
        await writeClocks([...live].map((booted) => booted.dir), next);
        current = next;
      }),
      close,
      serving: async () => {
        // The launcher's record of which child the proxy forwards to is not an answer from it. Name the instance only
        // when a request through the proxy was forwarded to this process's own origin and that process answered.
        const now = serving;
        if (stopped || !now?.alive || serverUrl !== now.ready.baseUrl) return "";
        const path = `/?pdpp-serving-probe=${randomBytes(6).toString("hex")}`;
        try {
          const answer = await fetch(`${proxied.url}${path}`, { signal: AbortSignal.timeout(5000) });
          await answer.arrayBuffer();
        } catch {
          return "";
        }
        const seen = proxied.exchanges().find((exchange) => exchange.path === path);
        return now.alive && seen?.status !== undefined && seen.servedBy === new URL(now.ready.baseUrl).origin ? identity(now) : "";
      },
      restart: (whileStopped?: (stateDir: string) => Promise<void>, config?: ClockBootConfig) => queued(async () => {
        const { serving: old } = open();
        if (config) bootConfig = { ...bootConfig, ...config };
        // A clean stop (SIGTERM; the boot runs the product's cleanup): nothing the process held in memory survives.
        // This is clean-reopen continuity, not evidence of write-before-acknowledgement.
        await stopProcess(old);
        let failure: { readonly error: unknown } | undefined;
        if (whileStopped) {
          try {
            await whileStopped(old.dir);
          } catch (error) {
            failure = { error };
          }
        }
        const before = old.ready;
        try {
          serving = await boot(old.dir, proxied.url);
        } catch (error) {
          stopped = true;
          throw error;
        }
        serverUrl = serving.ready.baseUrl;
        if (old === replica) replica = serving;
        const after = serving.ready;
        if (after.clientId !== before.clientId || after.sourceId !== before.sourceId || after.redirectUri !== before.redirectUri) {
          stopped = true;
          throw new Error("The restarted disposable clock server did not keep its identity");
        }
        if (failure) {
          // The server came back on a store the hook may have left half copied: no verdict may rest on it.
          stopped = true;
          throw failure.error;
        }
      }),
      freezeReplica: () => queued(async () => {
        const { serving: original } = open();
        if (replica) throw new Error("A replica was already frozen for this fixture");
        // Stop the original so its files are quiet, copy them whole, then start it again on the original.
        await stopProcess(original);
        const copy = await host.temp(join(tmpdir(), "pdpp-vana-clock-replica-"));
        made.push(copy);
        await host.copy(state, copy);
        serving = await boot(state, proxied.url);
        serverUrl = serving.ready.baseUrl;
        // The replica publishes its own loopback origin, not the proxy's, so a link in one of its answers leads back
        // to the replica and never to the original.
        const stale = await boot(copy, "");
        replica = stale;
        return {
          endpoint: `${stale.ready.baseUrl}/pdpp/v1/grant-lifecycle`,
          instanceId: identity(stale),
          takeOver: () => queued(async () => {
            if (stopped) throw new Error("The disposable clock server is closed");
            if (replica !== stale || !stale.alive) throw new Error("The replica is no longer the live replica of this fixture");
            serverUrl = stale.ready.baseUrl;
            serving = stale;
          }),
        };
      }),
    }, Object.getOwnPropertyDescriptors(fields)) as unknown as VanaClockProcess;
  } catch (error) {
    await close();
    throw error;
  }
}
