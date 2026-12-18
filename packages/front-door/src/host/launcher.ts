/**
 * Runs one front door and the person sandboxes it asks for. The launcher is
 * untrusted: it needs no secret and learns no name. It knows slots and places.
 */

import { randomUUID } from "node:crypto";
import { on, once, EventEmitter } from "node:events";
import { readFile, rm } from "node:fs/promises";
import { renameSync } from "node:fs";
import { connect } from "node:net";
import { isAbsolute, join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { createDynamoForward } from "./dynamo-forward.js";
import { DYNAMO_GATEWAY } from "../contracts/dynamo.js";
import type {
  HostControl,
  HostEvent,
  Slot,
  TlsCsr,
} from "../contracts/host.js";
import { HostError } from "./errors.js";
import {
  createKmsRelay,
  KmsRefused,
  type KmsRelay,
  type SeedBlob,
} from "./kms.js";
import type { Log, Role } from "./log.js";
import { prepareRuntime, removeRuntime, lockRuntime } from "./runtime.js";
import { isMetrics } from "./metrics.js";
import {
  createNetwork,
  FRONT_PLACE,
  guestAddress,
  HANDOFF_PORT,
} from "./network.js";
import {
  aborted,
  LaunchError,
  launchSandbox,
  type Sandbox,
  type SandboxSize,
} from "./sandbox.js";
import { createSandboxMemory, type HostSystem } from "./system.js";

/** Five at once took 4 s at p95, two did not slow each other down. */
const STARTS_AT_ONCE = 2;
const MAX_KMS_REQUESTS = 2;
const FRONT_RESTART_MS = { first: 250, most: 15_000 };
/** A front door that lived this long did not fail to start. */
const FRONT_SETTLED_MS = 60_000;

export interface LauncherConfig {
  image: string;
  firecracker: string;
  /** In memory, for the launcher alone. Emptied at start and at the end. */
  runDir: string;
  /** Person sandboxes at once. */
  capacity: number;
  front: SandboxSize;
  person: SandboxSize;
  startTimeoutMs: number;
  seed?: SeedBlob;
  dynamoRegion?: string;
  /** Public chain, PEM. Read for each request, so a renewal needs no restart. */
  tlsChainFile?: string;
}

export interface LauncherDeps {
  system: HostSystem;
  log: Log;
  journal?: (line: string) => void;
  kms?: KmsRelay;
  restart?: () => void;
  /** Resolves when the address accepts on the port. */
  waitForPort?: typeof waitForPort;
}

export interface Launcher extends Omit<HostControl, "drained"> {
  /** The caller may give up on a start; the sandbox is then stopped. */
  start(signal?: AbortSignal): Promise<Slot>;
  tlsCsr(): TlsCsr;
  /** Only the local operator can commit a staged chain. */
  commitTlsChain(csr: string, id: string): void;
  /** Local crash check. No HTTP endpoint. */
  kill(slotId: string): Promise<void>;
  /** Network, then `listen`, then the front door. */
  open(listen: () => Promise<void>): Promise<void>;
  /** Supervise a measured initializer once, without restarting the guest. */
  initializeEra(listen: () => Promise<void>): Promise<void>;
  /** Called each time the front door is gone, to drop its connections. */
  onFrontGone(callback: () => void): void;
  /** Ask the front to finish, then close on exit or at the deadline. */
  drain(deadlineMs: number): Promise<void>;
  acknowledgeDrain(): void;
  /** Kills everything and leaves nothing behind. */
  close(): Promise<void>;
}

interface Guest {
  role: Role;
  slot: Slot;
  place: number;
  launch: AbortController;
  /** Settles when the launch has ended, well or not. */
  launched: Promise<void>;
  sandbox?: Sandbox;
  startedAt: number;
  removal?: { dead: Promise<void>; clean: Promise<void> };
}

/** The operator can select only a random sibling of the configured file. */
export function pendingChainFile(file: string, id: string): string {
  if (!isAbsolute(file) || !/^[0-9a-f]{32}$/.test(id))
    throw new HostError("bad-request");
  return `${file}.pending-${id}`;
}

export function createLauncher(
  config: LauncherConfig,
  deps: LauncherDeps,
): Launcher {
  const { system, log, restart = () => process.exit(1) } = deps;
  const { capacity, image, firecracker } = config;
  const places = capacity + FRONT_PLACE;
  const network = createNetwork(system, places);
  const memory = createSandboxMemory(system);
  const kms =
    deps.kms ??
    (config.seed && createKmsRelay(system, config.seed, config.runDir));
  const portOpen = deps.waitForPort ?? waitForPort;

  let stuckPeople = 0;
  const timers: Partial<Record<Role, NodeJS.Timeout>> = {};
  let activeKms = 0;
  // Retain quarantined guests across front restarts. Only people are visible.
  const guests = new Set<Guest>();
  const people = new Map<string, Guest>();
  // Used in turn, so an address rests as long as possible before its next use.
  const freePlaces = Array.from(
    { length: capacity },
    (_, i) => FRONT_PLACE + i + 1,
  );
  const turn = createTurns(STARTS_AT_ONCE);
  const bus = new EventEmitter().setMaxListeners(0);
  const forward =
    config.dynamoRegion && createDynamoForward(config.dynamoRegion);
  if (forward) bus.on("frontGone", forward.dropConnections);
  const closing = new AbortController();
  let acknowledged = false;
  let initialization: { created: boolean } | undefined;
  let drainEnds: number | undefined;
  let unlock: (() => Promise<void>) | undefined;
  let owned = false;
  let opening: Promise<void> | undefined;
  let closed: Promise<void> | undefined;
  let currentFront: { csr?: TlsCsr } | undefined;
  let front: Promise<void> = Promise.resolve();

  const emit = (event: HostEvent) => bus.emit("event", event);
  function tell({ role, slot, place }: Guest) {
    return { role, slotId: slot.slotId, place };
  }

  function newGuest(role: Role, place: number): Guest {
    const address = guestAddress(place);
    const guest: Guest = {
      role,
      slot: { slotId: randomUUID(), address, state: "starting" },
      place,
      launch: new AbortController(),
      launched: Promise.resolve(),
      startedAt: performance.now(),
    };
    guests.add(guest);
    return guest;
  }
  const directory = (g: Guest) => join(config.runDir, String(g.place));
  const age = (g: Guest) => Math.round(performance.now() - g.startedAt);

  async function launch(g: Guest): Promise<void> {
    const { signal } = g.launch;
    await turn(signal, async () => {
      g.startedAt = performance.now();
      const timer = setTimeout(
        () => g.launch.abort(new LaunchError("timeout")),
        config.startTimeoutMs,
      );
      try {
        await memory.reclaim();
        await network.admit(g.place, signal);
        signal.throwIfAborted();
        g.sandbox = await launchSandbox({
          ...(g.role === "front" ? config.front : config.person),
          role: g.role,
          place: g.place,
          image,
          firecracker,
          dir: directory(g),
          journal: deps.journal,
          signal,
        });
        if (g.role === "user") {
          await Promise.race([
            portOpen(g.slot.address, HANDOFF_PORT, signal),
            aborted(signal),
            g.sandbox.exited.then(() => {
              throw new LaunchError("exited");
            }),
          ]);
        }
        signal.throwIfAborted();
        g.slot.state = "ready";
        log({ event: "ready", ...tell(g), ms: age(g) });
      } finally {
        clearTimeout(timer);
      }
    });
  }

  async function logFailure(g: Guest, error: unknown) {
    log({
      event: "launch-failed",
      ...tell(g),
      reason: error instanceof LaunchError ? error.reason : "host",
      poolFreeMib: await memory.freeMib().catch(() => -1),
    });
  }

  function quarantine(role: Role, stuck: boolean) {
    if (role === "user") stuckPeople += stuck ? 1 : -1;
    if (!stuck) clearTimeout(timers[role]);
    else if (role === "front" || stuckPeople === capacity)
      timers[role] = setTimeout(restart, 60_000);
  }

  /** Every way a sandbox ends comes through here, once. */
  function remove(g: Guest) {
    if (!g.removal) {
      const dead = end(g);
      const clean = dead.then(() => cleanPlace(g));
      void clean.catch(() => undefined); // close also observes background failures
      g.removal = { dead, clean };
    }
    return g.removal;
  }

  async function end(g: Guest) {
    const ran = g.slot.state === "ready";
    g.slot.state = "dead";
    g.launch.abort(new LaunchError("stopped"));
    // First, so that open connections are refused while the process ends.
    await network.expel(g.place).catch(() => undefined);
    await g.launched.catch(() => undefined);
    await g.sandbox?.kill();
    if (ran) log({ event: "dead", ...tell(g), ms: age(g) });
    if (g.role === "user") emit({ type: "dead", slotId: g.slot.slotId });
  }

  const pause = (ms: number, signal = closing.signal) =>
    sleep(ms, undefined, { signal }).catch(() => undefined);

  async function cleanPlace(g: Guest) {
    // clear repeats expel after any in-flight admission and must succeed
    // before either a replacement front or a person can use this address.
    for (let delay = 100; ; delay = Math.min(delay * 2, 5000)) {
      try {
        await network.clear(g.place);
        await rm(directory(g), { recursive: true, force: true });
        if (delay !== 100) quarantine(g.role, false);
        break;
      } catch (error) {
        if (closing.signal.aborted) throw error;
        if (delay === 100) {
          log({ event: "cleanup-failed", ...tell(g) });
          quarantine(g.role, true);
        }
        await pause(delay);
      }
    }
    guests.delete(g);
    if (g.role === "front") return;
    people.delete(g.slot.slotId);
    freePlaces.push(g.place);
  }

  async function start(signal?: AbortSignal): Promise<Slot> {
    if (closing.signal.aborted || drainEnds !== undefined)
      throw new HostError("draining");
    const place = freePlaces.shift();
    if (place === undefined) throw new HostError("full");
    const g = newGuest("user", place);
    people.set(g.slot.slotId, g);
    const giveUp = () => void remove(g);
    signal?.addEventListener("abort", giveUp, { once: true });
    if (signal?.aborted) giveUp();
    g.launched = launch(g);
    try {
      await g.launched;
    } catch (error) {
      await logFailure(g, g.launch.signal.reason ?? error);
      // A place that stays stuck must not hold up the answer.
      const { dead, clean } = remove(g);
      await dead;
      await Promise.race([clean, pause(1000)]);
      throw new HostError("launch-failed");
    } finally {
      // From here on the caller's connection closing means nothing.
      signal?.removeEventListener("abort", giveUp);
    }
    void g.sandbox!.exited.then(giveUp);
    emit({ type: "ready", slotId: g.slot.slotId });
    return { ...g.slot };
  }

  /** Its people's sessions end with the front door, so they go too. */
  async function runFront() {
    let wait = FRONT_RESTART_MS.first;
    while (!closing.signal.aborted && drainEnds === undefined) {
      const g = newGuest("front", FRONT_PLACE);
      currentFront = {};
      g.launched = launch(g);
      let drained = false;
      try {
        await g.launched;
        drained = (await g.sandbox!.exited) === 0 && acknowledged;
      } catch (error) {
        await logFailure(g, g.launch.signal.reason ?? error);
      }
      currentFront = undefined;
      bus.emit("frontGone");
      const deaths = Array.from(people.values(), (p) => remove(p).dead);
      people.clear();
      await Promise.all([remove(g).clean, ...deaths]);
      if (initialization) return;
      if (drainEnds !== undefined) {
        // Places left over from an earlier front may still need cleaning.
        const cleanup = Array.from(guests, (p) => remove(p).clean);
        await Promise.race([Promise.allSettled(cleanup), pause(remaining())]);
        if (drained && !closing.signal.aborted && remaining() > 0)
          log({ event: "drained", acknowledged: true });
        return;
      }
      if (age(g) > FRONT_SETTLED_MS) wait = FRONT_RESTART_MS.first;
      await pause(wait);
      wait = Math.min(wait * 2, FRONT_RESTART_MS.most);
    }
  }

  const remaining = () => Math.max(0, (drainEnds ?? 0) - Date.now());

  const launcher: Launcher = {
    open(listen) {
      if (opening || closed)
        return Promise.reject(new Error("already opened or closed"));
      return (opening = (async () => {
        unlock = await lockRuntime(config.runDir);
        await prepareRuntime(config.runDir, firecracker, system);
        owned = true;
        await memory.reserveSlots(places);
        closing.signal.throwIfAborted();
        await network.open(closing.signal);
        closing.signal.throwIfAborted();
        if (forward)
          await once(forward.server.listen(443, DYNAMO_GATEWAY), "listening");
        await listen();
        closing.signal.throwIfAborted();
        const poolFreeMib = await memory.freeMib();
        log({ event: "opened", capacity, poolFreeMib });
        closing.signal.throwIfAborted();
        front = runFront();
      })());
    },
    async initializeEra(listen) {
      if (opening || closed) throw new Error("already opened or closed");
      initialization = { created: false };
      try {
        await launcher.open(listen);
        // A serving image or a stalled relay must not leave this command running.
        const exited = await Promise.race([
          front.then(() => true),
          pause(config.startTimeoutMs + 90_000),
        ]);
        if (!exited || !initialization.created)
          throw new Error("Era creation unconfirmed");
      } finally {
        await launcher.close();
      }
    },
    onFrontGone: (callback) => void bus.on("frontGone", callback),
    start,
    async kill(slotId) {
      const guest = people.get(slotId);
      if (!guest?.sandbox) throw new HostError("not-found");
      await guest.sandbox.kill();
      await remove(guest).clean;
    },
    async stop(slotId) {
      const g = people.get(slotId);
      if (g) await remove(g).clean;
    },
    list: async () => ({
      capacity,
      slots: [...people.values()].map((g) => ({ ...g.slot })),
    }),
    events(signal) {
      // Subscribed here, not at the first read, so no event is missed.
      const source = on(bus, "event", { signal });
      const late = drainEnds !== undefined;
      return (async function* (): AsyncGenerator<HostEvent> {
        try {
          if (late) yield { type: "drain", deadlineMs: remaining() };
          for await (const [event] of source) yield event as HostEvent;
        } catch (error) {
          if (!signal.aborted) throw error;
        }
      })();
    },
    async kmsDecrypt({ attestationDocument }) {
      if (!kms) throw new HostError("not-configured");
      if (activeKms >= MAX_KMS_REQUESTS) throw new HostError("kms-unavailable");
      activeKms++;
      const startedAt = performance.now();
      let outcome: "ok" | "failed" | KmsRefused["outcome"] = "ok";
      try {
        return { ciphertextForRecipient: await kms(attestationDocument) };
      } catch (error) {
        outcome = error instanceof KmsRefused ? error.outcome : "failed";
        throw error;
      } finally {
        activeKms--;
        const ms = Math.round(performance.now() - startedAt);
        log({ event: "kms", outcome, ms });
      }
    },
    async publishCsr(bundle) {
      if (!currentFront) throw new HostError("not-found");
      currentFront.csr = bundle;
    },
    tlsCsr() {
      if (!currentFront?.csr) throw new HostError("not-found");
      return currentFront.csr;
    },
    commitTlsChain(csr, id) {
      const file = config.tlsChainFile;
      if (!file) throw new HostError("not-configured");
      const pending = pendingChainFile(file, id);
      // No yield between comparison and rename. Both publishCsr and front
      // replacement run on this same event loop. Proof refresh keeps the CSR.
      if (currentFront?.csr?.csr !== csr) throw new HostError("csr-changed");
      renameSync(pending, file);
    },
    async tlsChain() {
      if (!config.tlsChainFile) throw new HostError("not-configured");
      return readFile(config.tlsChainFile, "utf8").catch(() => {
        throw new HostError("not-configured");
      });
    },
    async metrics(values) {
      if (!isMetrics(values)) throw new HostError("bad-request");
      if (initialization && values.era_initialized === 1)
        initialization.created = true;
      log({ event: "metrics", values });
    },
    acknowledgeDrain() {
      if (people.size || !remaining() || closing.signal.aborted)
        throw new HostError("bad-request");
      acknowledged = true;
    },
    async drain(deadlineMs) {
      if (drainEnds !== undefined) return launcher.close();
      drainEnds = Date.now() + deadlineMs;
      log({ event: "drain", deadlineMs, people: people.size });
      emit({ type: "drain", deadlineMs });
      const late = new AbortController();
      try {
        await Promise.race([pause(deadlineMs, late.signal), front]);
      } finally {
        late.abort();
        await launcher.close();
      }
    },
    close: () =>
      (closed ??= (async () => {
        clearTimeout(timers.front);
        clearTimeout(timers.user);
        void front.catch(() => undefined); // observed after all process exits
        closing.abort(new LaunchError("stopped"));
        await opening?.catch(() => undefined);
        if (forward) await forward.close();
        const tasks = Array.from(guests, remove);
        const cleanup = tasks.map((t) => t.clean);
        await Promise.allSettled(cleanup);
        // A failed kill must retain the lock even when the other guests ended.
        await Promise.all(tasks.map((t) => t.dead));
        try {
          if (!owned) return;
          await Promise.all([front, ...cleanup]);
          await network.close();
          await removeRuntime(config.runDir);
          log({ event: "closed" });
        } finally {
          await unlock?.();
        }
      })()),
  };
  return launcher;
}

/** Runs at most `count` tasks at once, first come first served. */
function createTurns(count: number) {
  let free = count;
  const waiting: (() => void)[] = [];
  const leave = () => {
    const next = waiting.shift();
    if (next) next();
    else free++;
  };
  return async (signal: AbortSignal, task: () => Promise<void>) => {
    signal.throwIfAborted();
    if (free > 0) free--;
    else {
      const entered = new Promise<void>((resolve) => waiting.push(resolve));
      try {
        await Promise.race([entered, aborted(signal)]);
      } catch (error) {
        // It still gets a turn; hand that on.
        void entered.then(leave);
        throw error;
      }
    }
    try {
      signal.throwIfAborted();
      await task();
    } finally {
      leave();
    }
  };
}

/** Dials until something accepts. The guest may still be loading its code. */
export async function waitForPort(
  host: string,
  port: number,
  signal: AbortSignal,
): Promise<void> {
  while (!signal.aborted) {
    const accepted = await new Promise<boolean>((resolve) => {
      const socket = connect({ host, port, timeout: 500 });
      const done = (ok: boolean) => {
        socket.destroy();
        resolve(ok);
      };
      socket.on("connect", () => done(true));
      socket.on("timeout", () => done(false));
      socket.on("error", () => done(false));
    });
    if (accepted) return;
    await sleep(10);
  }
}
