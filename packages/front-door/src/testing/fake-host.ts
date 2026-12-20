/**
 * Launcher and keepers without sandboxes, attestation or encryption. Each
 * started "sandbox" is a callback that gets its own PersonKeeper; the two
 * connections of a session are Unix sockets, as with the real keeper.
 */

import { randomUUID } from "node:crypto";
import { EventEmitter, on } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { hexToBytes, toHex, type Hex } from "viem";
import {
  KeeperRefused,
  type HostControl,
  type HostEvent,
  type FrontKeeper,
  type KeeperStatus,
  type MetricName,
  type PersonKeeper,
  type SessionEnd,
  type Slot,
} from "../contracts/index.js";
import { encodeParts, sha256 } from "./encoding.js";
import { createFakeKeyDeriver, type FakeKeyDeriver } from "./fake-keys.js";

const FAKE_PCR0: Hex = `0x${"11".repeat(48)}`;

const REPORT_DATA_BYTES = 32;
const HANDOFF_TIMEOUT_MS = 10_000;

export interface FakeHostOptions {
  capacity?: number;
  /** Measures a drain. Default: real time. */
  now?(): number;
  /** A dead slot occupies its place until cleanup finishes. */
  cleanup?(slot: Slot): Promise<void>;
  /** From `assign` to the person's answer. */
  handoffTimeoutMs?: number;
  /**
   * Runs one person sandbox: it waits for its assignment and answers `ready` or
   * `refuse`. Left out, it answers `ready` and opens no socket. If it throws,
   * the sandbox dies.
   */
  person?: (keeper: PersonKeeper, slot: Slot) => void | Promise<void>;
  tlsChain?: string;
  kmsDecrypt?: HostControl["kmsDecrypt"];
}

export interface FakeHost extends HostControl {
  /** Added to every start. */
  startDelayMs: number;
  /** Number of sandboxes left at each drain acknowledgement. */
  readonly drainAcknowledgements: number[];
  /** Every metrics() call, in order. */
  readonly reported: Partial<Record<MetricName, number>>[];
  /** The sandbox dies by itself. */
  kill(slotId: string): Promise<void>;
  /** Its connections stay open and nothing moves any more. */
  freeze(slotId: string): void;
  drain(deadlineMs: number): void;
  /** The front keeper's two session calls, which `createFakeFrontKeeper` uses. */
  assign: FrontKeeper["assign"];
  release: FrontKeeper["release"];
}

type Assignment = Awaited<ReturnType<PersonKeeper["assignment"]>>;

interface Sandbox {
  gone?: Promise<void>;
  slot: Slot;
  /** Set once the secret was delivered. */
  sessionId?: string;
  assigned: boolean;
  assignment: Deferred<Assignment>;
  /** The person's `ready`, or its refusal. */
  ready: Deferred<void>;
  links: Link[];
  end(reason: SessionEnd): Promise<void>;
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve(value: T): void;
  reject(error: Error): void;
}
function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  promise.catch(() => undefined);
  return { promise, resolve, reject };
}

async function readyAtOnce(keeper: PersonKeeper) {
  const { session } = await keeper.assignment();
  await keeper.ready(session.sessionId);
}

export function createFakeHost(options: FakeHostOptions = {}): FakeHost {
  const capacity = options.capacity ?? 10;
  const person = options.person ?? readyAtOnce;
  const timeoutMs = options.handoffTimeoutMs ?? HANDOFF_TIMEOUT_MS;
  const sandboxes = new Map<string, Sandbox>();
  const sessions = new Map<string, Sandbox>();
  const events = new EventEmitter().setMaxListeners(0);
  let drainEnds: number | undefined;
  const now = options.now ?? (() => performance.now());
  const free = Array.from({ length: capacity }, (_, i) => `10.9.${i + 2}.2`);
  const emit = (event: HostEvent) => events.emit("event", event);

  async function remove(slotId: string) {
    const sandbox = sandboxes.get(slotId);
    if (!sandbox) return;
    if (sandbox.gone) return sandbox.gone;
    sandbox.slot.state = "dead";
    return (sandbox.gone = (async () => {
      await sandbox.end("peer-closed");
      emit({ type: "dead", slotId });
      if (options.cleanup) await options.cleanup({ ...sandbox.slot });
      sandboxes.delete(slotId);
      free.push(sandbox.slot.address);
    })());
  }
  function running(slotId: string): Sandbox {
    const sandbox = sandboxes.get(slotId);
    if (sandbox?.slot.state !== "ready") throw new KeeperRefused("failed");
    return sandbox;
  }
  /** The person's answer counts only for the session it was given. */
  async function answered(sandbox: Sandbox, sessionId: string) {
    if (sandbox.sessionId === undefined) throw new KeeperRefused("not-waiting");
    if (sandbox.sessionId === sessionId && sessions.has(sessionId)) return;
    await sandbox.end("peer-closed");
    throw new KeeperRefused("failed");
  }
  async function run(sandbox: Sandbox) {
    try {
      await person(
        {
          status: async () => fakeStatus("user"),
          assignment: () => sandbox.assignment.promise,
          async ready(sessionId) {
            await answered(sandbox, sessionId);
            sandbox.ready.resolve();
          },
          async refuse(sessionId, reason) {
            await answered(sandbox, sessionId);
            sandbox.ready.reject(new KeeperRefused(reason));
            await sandbox.end("peer-closed");
          },
        },
        { ...sandbox.slot },
      );
    } catch {
      await remove(sandbox.slot.slotId);
    }
  }

  const host: FakeHost = {
    startDelayMs: 0,
    reported: [],
    drainAcknowledgements: [],
    async drained() {
      if (drainEnds === undefined || now() >= drainEnds || sandboxes.size)
        throw Object.assign(new Error("cannot acknowledge"), {
          code: "bad-request",
        });
      host.drainAcknowledgements.push(0);
    },
    async start(signal) {
      signal?.throwIfAborted();
      if (drainEnds !== undefined)
        throw Object.assign(new Error("draining"), { code: "draining" });
      const address = free.shift();
      if (address === undefined)
        throw Object.assign(new Error("no free place"), { code: "full" });
      const slot: Slot = {
        slotId: randomUUID(),
        address,
        state: "starting",
      };
      const sandbox: Sandbox = {
        slot,
        assigned: false,
        assignment: deferred(),
        ready: deferred(),
        links: [],
        end: async () => undefined,
      };
      sandboxes.set(slot.slotId, sandbox);
      if (host.startDelayMs > 0) {
        try {
          await sleep(host.startDelayMs, undefined, { signal });
        } catch (error) {
          await remove(slot.slotId);
          throw error;
        }
      }
      if (sandbox.gone)
        throw Object.assign(new Error("sandbox is gone"), {
          code: "launch-failed",
        });
      slot.state = "ready";
      void run(sandbox);
      emit({ type: "ready", slotId: slot.slotId });
      return { ...slot };
    },
    stop: remove,
    kill: remove,
    async list() {
      return {
        capacity,
        slots: [...sandboxes.values()].map(({ slot }) => ({ ...slot })),
      };
    },
    events(signal) {
      // Subscribed here, not at the first read, so no event is missed.
      const late = drainEnds;
      const source = on(events, "event", { signal });
      return (async function* () {
        try {
          if (late !== undefined)
            yield {
              type: "drain" as const,
              deadlineMs: Math.max(0, late - now()),
            };
          for await (const [event] of source) yield event as HostEvent;
        } catch (error) {
          if (!signal.aborted) throw error;
        }
      })();
    },
    kmsDecrypt:
      options.kmsDecrypt ??
      (() => Promise.reject(new Error("fake host has no KMS"))),
    publishCsr: async () => {},
    tlsChain: async () => options.tlsChain ?? "",
    async metrics(values) {
      host.reported.push({ ...values });
    },
    freeze(slotId) {
      for (const link of running(slotId).links) link.freeze();
    },
    drain(deadlineMs) {
      if (drainEnds !== undefined) return;
      drainEnds = now() + deadlineMs;
      emit({ type: "drain", deadlineMs });
      setTimeout(() => {
        for (const id of sandboxes.keys()) void remove(id);
      }, deadlineMs).unref();
    },
    async assign({ slot, secret }) {
      const sandbox = running(slot.slotId);
      if (sandbox.assigned) throw new KeeperRefused("already-assigned");
      sandbox.assigned = true;
      const sessionId = randomUUID();
      const closed = deferred<{ reason: SessionEnd }>();
      let dir: string | undefined;
      const dispose = async () => {
        for (const link of sandbox.links) link.destroy();
        if (dir) await rm(dir, { recursive: true, force: true });
      };
      // Set before the first await, so a kill while the sockets open counts.
      let ended: Promise<void> | undefined;
      sandbox.end = (reason) => {
        sessions.delete(sessionId);
        sandbox.assignment.reject(new KeeperRefused("failed"));
        sandbox.ready.reject(new KeeperRefused("failed"));
        closed.resolve({ reason });
        return (ended ??= dispose());
      };
      sessions.set(sessionId, sandbox);
      const end = (reason: SessionEnd) => void sandbox.end(reason);
      const timer = setTimeout(end, timeoutMs, "peer-closed");
      try {
        dir = await mkdtemp(join(tmpdir(), "fd-"));
        const requests = await openLink(join(dir, "requests"), end);
        sandbox.links.push(requests);
        const callbacks = await openLink(join(dir, "callbacks"), end);
        sandbox.links.push(callbacks);
        // Died or timed out meanwhile: the secret goes nowhere.
        if (!sessions.has(sessionId)) throw new KeeperRefused("failed");
        const session = { sessionId, closed: closed.promise };
        sandbox.sessionId = sessionId;
        sandbox.assignment.resolve({
          session: {
            ...session,
            requestsSocket: requests.person,
            callbacksSocket: callbacks.person,
          },
          secret: structuredClone(secret),
        });
        await sandbox.ready.promise;
        return {
          ...session,
          requestsSocket: requests.front,
          callbacksSocket: callbacks.front,
        };
      } catch (error) {
        await sandbox.end("peer-closed");
        // `end` may have run before the sockets were open.
        await dispose();
        throw error;
      } finally {
        clearTimeout(timer);
      }
    },
    async release(sessionId) {
      await sessions.get(sessionId)?.end("released");
    },
  };
  return host;
}

export interface FakeFrontKeeperOptions {
  host: FakeHost;
  keys?: FakeKeyDeriver;
}

/** A front door's keeper whose `assign` reaches the sandboxes of `host`. */
export function createFakeFrontKeeper(
  options: FakeFrontKeeperOptions,
): FrontKeeper {
  const keys = options.keys ?? createFakeKeyDeriver();
  return {
    status: async () => fakeStatus("front"),
    async openDynamo({ blob }) {
      if (blob !== "test") throw new KeeperRefused("bad-secret");
      return { accessKeyId: "test", secretAccessKey: "test" };
    },
    deriveKey: (path) => keys.deriveKey(path),
    async attestCsr(reportData) {
      if (reportData.length !== REPORT_DATA_BYTES)
        throw new KeeperRefused("not-allowed");
      return Buffer.from(
        encodeParts("vana-fd/tls-csr/v1", reportData),
      ).toString("hex");
    },
    async info(reportData) {
      if (reportData.length !== REPORT_DATA_BYTES)
        throw new KeeperRefused("not-allowed");
      return {
        appId: keys.appId,
        composeHash: toHex(sha256(hexToBytes(FAKE_PCR0))),
        // Not a document: only the `user_data` a real one would carry.
        attestationDocument: toHex(
          encodeParts("vana-fd/identity/v1", reportData),
        ),
      };
    },
    assign: (i) => options.host.assign(i),
    release: (sessionId) => options.host.release(sessionId),
  };
}

function fakeStatus(role: KeeperStatus["role"]): KeeperStatus {
  return {
    role,
    pcr0: FAKE_PCR0,
    seed: role === "front" ? "ready" : "waiting",
    clockDriftMs: 0,
  };
}

interface Link {
  /** Socket paths for the two ends. */
  front: string;
  person: string;
  freeze(): void;
  destroy(): void;
}

/** Joins the first connection to `<path>-f` with the first to `<path>-p`. */
async function openLink(
  path: string,
  end: (reason: SessionEnd) => void,
): Promise<Link> {
  const front = await openEnd(`${path}-f`, () => end("released"));
  const person = await openEnd(`${path}-p`, () => end("peer-closed"));
  let frozen = false;
  void Promise.all([front.socket, person.socket]).then(([f, p]) => {
    if (frozen) return;
    f.pipe(p);
    p.pipe(f);
  });
  return {
    front: front.path,
    person: person.path,
    freeze() {
      frozen = true;
      for (const { current } of [front, person]) current()?.unpipe().pause();
    },
    destroy() {
      front.close();
      person.close();
    },
  };
}

async function openEnd(path: string, onClose: () => void) {
  let socket: Socket | undefined;
  let connected!: (socket: Socket) => void;
  const first = new Promise<Socket>((resolve) => {
    connected = resolve;
  });
  const server = createServer((incoming) => {
    incoming.on("error", () => undefined);
    // Each end is dialled once, as with the real channel.
    if (socket) return void incoming.destroy();
    socket = incoming;
    incoming.on("close", onClose);
    connected(incoming);
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject).listen(path, resolve);
  });
  return {
    path,
    socket: first,
    current: () => socket,
    close() {
      server.close();
      socket?.destroy();
    },
  };
}
