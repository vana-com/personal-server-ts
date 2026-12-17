/**
 * The person sandboxes of one host. Some wait, loaded and empty; one is given
 * to a person when their first request comes, and stays theirs until it is
 * idle, dead or needed. A sandbox serves one person once: it is killed
 * afterwards, never cleaned.
 *
 * People are told apart by identity and epoch together. Nothing here knows what
 * a person's secret is or how a request travels: `prepare` and `assign` do.
 */

import type { HostControl, HostEvent, Slot } from "../contracts/index.js";
import { bounded, untilAborted, type Clock } from "./clock.js";
import type { Report } from "./report.js";

const SECOND = 1_000;
const MINUTE = 60 * SECOND;

export const POOL_LIMITS = {
  idleReleaseMs: 10 * MINUTE,
  /** A person idle for less than this keeps their place. */
  evictableAfterMs: 30 * SECOND,
  queueMs: 20 * SECOND,
  /** Five starts at once took 4 s, two did not slow each other down. */
  startsAtOnce: 2,
  deathsBeforeHold: 2,
  deathWindowMs: 10 * MINUTE,
  holdMs: MINUTE,
  openPerPerson: 8,
  openInAll: 200,
  drainMs: MINUTE,
} as const;
const START_RETRY_MS = { first: SECOND, most: 15 * SECOND };
const RECONNECT_MS = SECOND;
/** Also finds what the event stream missed. */
const LIST_EVERY_MS = 30 * SECOND;
const MAX_REMEMBERED = 1_000;

/** No place, or too much at once. Trying again later can help. */
export class PoolBusy extends Error {
  override readonly name = "PoolBusy";
}
/** This person's sandboxes keep dying. */
export class PersonHeld extends Error {
  override readonly name = "PersonHeld";
  constructor(readonly retryAfterMs: number) {
    super("The person is on hold");
  }
}
/** The sandbox is gone. A fresh one may do better. */
export class SandboxLost extends Error {
  override readonly name = "SandboxLost";
}
/** The owner's access ended while the request was under way. */
export class PersonForgotten extends Error {
  override readonly name = "PersonForgotten";
}

export interface Person {
  /** userPsId */
  id: string;
  epoch: number;
}

/** A sandbox that has its person. */
export interface Link {
  /** Resolves when nothing can be sent any more, whoever ended it. */
  closed: Promise<void>;
  /** Ends it, and everything open in it. Safe to repeat. */
  close(): void;
}

export interface PoolOptions<P extends Person, Secret, L extends Link> {
  host: Pick<HostControl, "start" | "stop" | "list" | "events">;
  /** What the sandbox will need. Runs before a sandbox is taken. */
  prepare(person: P): Promise<Secret>;
  /**
   * Gives a waiting sandbox its person. Any failure uses the sandbox up.
   * A failure other than `SandboxLost` is not the sandbox's fault and is not
   * counted against the person.
   */
  assign(
    person: P,
    slot: Slot,
    secret: Secret,
    signal: AbortSignal,
  ): Promise<L>;
  clock: Clock;
  report: Report;
  /** Waiting sandboxes to keep while there is room. */
  spare: number;
}

export interface Lease<L extends Link> {
  link: L;
  slotId: string;
  /** Aborted when the sandbox is taken away, with the error that says why. */
  ended: AbortSignal;
  /** The request is over. Safe to repeat. */
  release(): void;
}

export interface Pool<P extends Person, L extends Link> {
  /** Begins to follow the host and to fill up. `onDrain`: it asks us to leave. */
  open(onDrain: (deadlineMs: number) => void): void;
  /**
   * The person's sandbox, for one request. Rejects with one of the errors
   * above, with the error of `prepare`, or with the reason of `signal`.
   */
  acquire(person: P, signal: AbortSignal): Promise<Lease<L>>;
  /** Ends every sandbox of this identity, in use or not. */
  forget(id: string): void;
  /**
   * Takes nobody new, lets open requests finish until `deadlineMs`, ends the
   * rest, and resolves on the last stop or the deadline, whichever is first.
   */
  stopStarting(): void;
  drain(deadlineMs: number): Promise<void>;
  numbers(): { used: number; total: number; queued: number; open: number };
}

interface Place<P, L> {
  readonly key: string;
  readonly person: P;
  /** Requests that use it or wait for it. */
  open: number;
  idleSince: number;
  slot?: Slot;
  link?: L;
  /** Aborted with the reason why it ended. */
  readonly ended: AbortController;
  ready: Promise<{ link: L; slot: Slot }>;
  cancelIdle?: () => void;
}

interface Waiter {
  give(slot: Slot): void;
}

export function createPool<P extends Person, Secret, L extends Link>(
  options: PoolOptions<P, Secret, L>,
): Pool<P, L> {
  const { host, clock, report, spare } = options;
  const people = new Map<string, Place<P, L>>();
  const waiting: Slot[] = [];
  const queue: Waiter[] = [];
  const stopping = new Set<string>();
  /** Dead before we heard that they had started. */
  const deadEarly = new Set<string>();
  const deaths = new Map<string, number[]>();
  const holds = new Map<string, number>();
  let capacity = 0;
  let starting = 0;
  let launchNumber = 0;
  const retries = new Map<string, () => void>();
  const stopped = new AbortController();
  let open = 0;
  let failedStarts = 0;
  let mayStartAt = 0;
  let cancelCompare: (() => void) | undefined;
  let cancelFollow: (() => void) | undefined;
  let cancelLook: (() => void) | undefined;
  let acceptingStarts = true;
  let draining = false;
  let deadlineReached = false;
  let cancelDrain: (() => void) | undefined;
  const closing = new AbortController();
  const emptied: (() => void)[] = [];

  const placed = () => [...people.values()].filter(({ slot }) => slot);
  const taken = () =>
    waiting.length + starting + stopping.size + placed().length;
  const keyOf = ({ id, epoch }: Person) => `${id}:${epoch}`;

  // --- Sandboxes

  /** Puts ready sandboxes to use, makes room for the queue, and refills. */
  function balance() {
    while (queue.length > 0 && waiting.length > 0)
      queue.shift()!.give(waiting.shift()!);
    if (draining) {
      if (taken() === 0 || deadlineReached) {
        cancelDrain?.();
        for (const cancel of retries.values()) cancel();
        retries.clear();
        stopped.abort();
        for (const done of emptied.splice(0)) done();
      }
      return;
    }
    // Places that are free or about to be, less the sandboxes already coming.
    let short =
      queue.length - starting - stopping.size - Math.max(0, capacity - taken());
    while (short > 0 && evictLongestIdle()) short--;

    const now = clock.now();
    const wanted = queue.length + spare;
    while (
      acceptingStarts &&
      now >= mayStartAt &&
      starting < POOL_LIMITS.startsAtOnce &&
      taken() < capacity &&
      waiting.length + starting < wanted
    )
      void start();

    cancelLook?.();
    cancelLook = undefined;
    const next = nextLook(now);
    if (next !== undefined) cancelLook = clock.after(next - now, balance);
  }

  /** When the passing of time alone will change what `balance` does. */
  function nextLook(now: number): number | undefined {
    const times = mayStartAt > now ? [mayStartAt] : [];
    if (queue.length > 0)
      for (const place of people.values())
        if (isIdle(place))
          times.push(place.idleSince + POOL_LIMITS.evictableAfterMs);
    const later = times.filter((time) => time > now);
    return later.length > 0 ? Math.min(...later) : undefined;
  }

  async function start() {
    starting++;
    launchNumber++;
    const startedAt = clock.now();
    let slot: Slot | undefined;
    try {
      // A launch in flight may already occupy a place. During drain, wait
      // for its ID so we can stop it before acknowledging the launcher.
      slot = await bounded(clock, host.start(), {
        signal: stopped.signal,
        late: (slot) => stop(slot.slotId),
      });
      if (deadEarly.delete(slot.slotId)) slot = undefined;
    } catch {
      // The host says why in its own log.
    }
    starting--;
    if (!slot) {
      report("sandbox-not-started");
      holdStarts();
    } else if (draining) {
      stop(slot.slotId);
    } else {
      report("sandbox-started", {
        slotId: slot.slotId,
        ms: clock.now() - startedAt,
      });
      waiting.push(slot);
    }
    balance();
  }

  function holdStarts() {
    const wait = START_RETRY_MS.first * 2 ** Math.min(failedStarts++, 10);
    mayStartAt = clock.now() + Math.min(wait, START_RETRY_MS.most);
  }

  /** Kills a sandbox. Its place counts as taken until the host says so. */
  function stoppedSlot(slotId: string) {
    retries.get(slotId)?.();
    retries.delete(slotId);
    return stopping.delete(slotId);
  }

  function stop(slotId: string) {
    if (stopping.has(slotId)) return;
    stopping.add(slotId);
    const attempt = async () => {
      if (!stopping.has(slotId)) return;
      try {
        await bounded(clock, host.stop(slotId), { signal: stopped.signal });
      } catch {
        // A failed stop must not count as a successful drain.
        if (!stopped.signal.aborted && stopping.has(slotId)) {
          retries.set(
            slotId,
            clock.after(RECONNECT_MS, () => void attempt()),
          );
          return;
        }
      }
      stoppedSlot(slotId);
      balance();
    };
    void attempt();
  }

  /** The host, or a lost connection, says that this sandbox is gone. */
  function died(slotId: string) {
    const index = waiting.findIndex((slot) => slot.slotId === slotId);
    if (index >= 0) {
      waiting.splice(index, 1);
      report("sandbox-dead", { slotId });
      // One that dies while it waits would be replaced in a tight loop.
      holdStarts();
      return balance();
    }
    const place = placed().find(({ slot }) => slot?.slotId === slotId);
    if (place) return lose(place);
    if (stoppedSlot(slotId)) return balance();
    deadEarly.add(slotId);
    trim(deadEarly);
  }

  // --- People

  const isIdle = (place: Place<P, L>) =>
    place.open === 0 && place.link !== undefined;

  function evictLongestIdle(): boolean {
    const before = clock.now() - POOL_LIMITS.evictableAfterMs;
    const [victim] = [...people.values()]
      .filter((place) => isIdle(place) && place.idleSince <= before)
      .sort((a, b) => a.idleSince - b.idleSince);
    if (!victim) return false;
    report("sandbox-evicted", { slotId: victim.slot!.slotId });
    end(victim, new SandboxLost("Evicted"));
    return true;
  }

  /** Takes the place away. Whoever uses it or waits for it gets `reason`. */
  function end(place: Place<P, L>, reason: Error) {
    if (place.ended.signal.aborted) return;
    place.cancelIdle?.();
    // Only its own entry: the person may have a newer one already.
    if (people.get(place.key) === place) people.delete(place.key);
    place.ended.abort(reason);
    place.link?.close();
    if (place.slot) stop(place.slot.slotId);
  }

  /** The sandbox ended by itself. */
  function lose(place: Place<P, L>) {
    if (place.ended.signal.aborted) return;
    report("sandbox-dead", { slotId: place.slot!.slotId });
    countDeath(place.person.id);
    end(place, new SandboxLost("Died"));
    balance();
  }

  function countDeath(id: string) {
    const now = clock.now();
    const since = now - POOL_LIMITS.deathWindowMs;
    for (const [other, times] of deaths)
      if (times.every((time) => time <= since)) deaths.delete(other);
    const recent = [...(deaths.get(id) ?? []), now].filter((t) => t > since);
    deaths.set(id, recent);
    trim(deaths);
    if (recent.length < POOL_LIMITS.deathsBeforeHold) return;
    for (const [other, until] of holds) if (until <= now) holds.delete(other);
    holds.set(id, now + POOL_LIMITS.holdMs);
    trim(holds);
    report("person-held");
  }

  function inQueue(place: Place<P, L>): Promise<Slot> {
    return new Promise((resolve, reject) => {
      const { signal } = place.ended;
      if (signal.aborted) return reject(signal.reason);
      const leave = () => {
        const index = queue.indexOf(waiter);
        if (index >= 0) queue.splice(index, 1);
        cancel();
        signal.removeEventListener("abort", stopped);
      };
      const stopped = () => {
        leave();
        reject(signal.reason);
        balance();
      };
      const waiter: Waiter = {
        give(slot) {
          leave();
          // In the same step, so that the slot always has somebody to end it.
          place.slot = slot;
          resolve(slot);
        },
      };
      const cancel = clock.after(POOL_LIMITS.queueMs, () => {
        leave();
        reject(new PoolBusy("No place came free"));
        balance();
      });
      signal.addEventListener("abort", stopped, { once: true });
      queue.push(waiter);
      balance();
    });
  }

  async function settleIn(place: Place<P, L>) {
    const { person } = place;
    const { signal } = place.ended;
    const secret = await untilAborted(options.prepare(person), signal);
    const slot = await inQueue(place);
    signal.throwIfAborted();
    const startedAt = clock.now();
    const link = await bounded(
      clock,
      options.assign(person, slot, secret, signal),
      {
        signal,
        late: (link) => link.close(),
        timeout: new SandboxLost("Handoff timed out"),
      },
    );
    // Resolution and the continuation are distinct microtasks.
    if (signal.aborted) {
      link.close();
      throw signal.reason;
    }
    place.link = link;
    failedStarts = 0;
    void link.closed.then(() => lose(place));
    report("sandbox-assigned", {
      slotId: slot.slotId,
      ms: clock.now() - startedAt,
    });
    // Every request gave up meanwhile. From here on it is simply idle.
    if (place.open === 0) rest(place);
    return { link, slot };
  }

  function newPlace(person: P): Place<P, L> {
    const key = keyOf(person);
    const place: Place<P, L> = {
      key,
      person,
      open: 0,
      idleSince: clock.now(),
      ended: new AbortController(),
      ready: undefined as never,
    };
    people.set(key, place);
    place.ready = settleIn(place).catch((error: unknown) => {
      if (error instanceof SandboxLost && place.slot) lose(place);
      else end(place, error as Error);
      balance();
      throw error;
    });
    place.ready.catch(() => undefined);
    return place;
  }

  /** The last request left: keep it warm for a while, or not while leaving. */
  function rest(place: Place<P, L>) {
    place.idleSince = clock.now();
    if (!place.link) {
      // Nobody waits for it any more. One that is being assigned goes on.
      if (!place.slot) end(place, new SandboxLost("Not needed"));
    } else if (draining) {
      end(place, new SandboxLost("Drained"));
    } else {
      place.cancelIdle = clock.after(POOL_LIMITS.idleReleaseMs, () => {
        report("sandbox-released", { slotId: place.slot!.slotId });
        end(place, new SandboxLost("Idle"));
        balance();
      });
    }
    balance();
  }

  // --- The host

  function onEvent(event: HostEvent) {
    if (event.type === "dead") died(event.slotId);
    if (event.type === "ready") balance();
  }

  async function compareWithHost() {
    // Only what we had before asking: a later one is missing from the answer.
    const known = [
      ...waiting.map(({ slotId }) => slotId),
      ...placed().map(({ slot }) => slot!.slotId),
    ];
    const retiring = [...stopping];
    const before = launchNumber;
    const canIdentify = starting === 0;
    const { capacity: places, slots } = await bounded(clock, host.list(), {
      signal: closing.signal,
    });
    if (draining) return;
    capacity = Number.isSafeInteger(places) && places > 0 ? places : 0;
    const alive = new Set(
      slots.filter(({ state }) => state !== "dead").map((s) => s.slotId),
    );
    for (const slotId of retiring) if (!alive.has(slotId)) stoppedSlot(slotId);
    // Without a launch correlation ID we can only identify orphans across
    // a list that overlapped no start. Never add one to the waiting list.
    if (canIdentify && before === launchNumber) {
      const accounted = new Set([...known, ...retiring]);
      for (const id of alive) if (!accounted.has(id)) stop(id);
    }
    for (const slotId of known) if (!alive.has(slotId)) died(slotId);
    balance();
  }

  function keepComparing() {
    if (closing.signal.aborted) return;
    compareWithHost()
      .catch(() => report("host-unreachable"))
      .finally(() => {
        if (!draining)
          cancelCompare = clock.after(
            capacity > 0 ? LIST_EVERY_MS : RECONNECT_MS,
            keepComparing,
          );
      });
  }

  async function follow(onDrain: (deadlineMs: number) => void) {
    try {
      for await (const event of host.events(closing.signal)) {
        if (event.type === "drain") onDrain(event.deadlineMs);
        else onEvent(event);
      }
    } catch {
      // Below: whatever ended the stream, open it again.
    }
    if (closing.signal.aborted) return;
    cancelFollow = clock.after(RECONNECT_MS, () => {
      if (draining) return;
      compareWithHost().catch(() => report("host-unreachable"));
      void follow(onDrain);
    });
  }

  return {
    open(onDrain) {
      void follow(onDrain);
      keepComparing();
    },

    async acquire(person, signal) {
      signal.throwIfAborted();
      const key = keyOf(person);
      const held = (holds.get(person.id) ?? 0) - clock.now();
      if (held > 0) throw new PersonHeld(held);
      // A later epoch ends every earlier one, also for a request that was let
      // in just before the change.
      for (const other of [...people.values()]) {
        if (other.person.id !== person.id) continue;
        if (other.person.epoch > person.epoch)
          throw new PersonForgotten("An earlier epoch");
        if (other.person.epoch < person.epoch)
          end(other, new PersonForgotten("A later epoch"));
      }
      if (draining) throw new PoolBusy("Leaving");
      if (
        open >= POOL_LIMITS.openInAll ||
        (people.get(key)?.open ?? 0) >= POOL_LIMITS.openPerPerson
      )
        throw new PoolBusy("Too many requests at once");
      const place = people.get(key) ?? newPlace(person);
      place.open++;
      open++;
      place.cancelIdle?.();
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        open--;
        place.open--;
        if (place.open === 0 && !place.ended.signal.aborted) rest(place);
      };
      try {
        const { link, slot } = await untilAborted(place.ready, signal);
        const ended = place.ended.signal;
        ended.throwIfAborted();
        signal.throwIfAborted();
        return { link, slotId: slot.slotId, ended, release };
      } catch (error) {
        release();
        throw error;
      }
    },

    forget(id) {
      for (const place of [...people.values()])
        if (place.person.id === id)
          end(place, new PersonForgotten("Access ended"));
      balance();
    },

    stopStarting() {
      acceptingStarts = false;
    },
    async drain(deadlineMs) {
      const empty = new Promise<void>((resolve) => emptied.push(resolve));
      if (!draining) {
        draining = true;
        report("draining", { count: open });
        closing.abort();
        cancelCompare?.();
        cancelFollow?.();
        for (const slot of waiting.splice(0)) stop(slot.slotId);
        for (const place of [...people.values()])
          if (!place.slot) end(place, new PoolBusy("Leaving"));
          else if (isIdle(place)) end(place, new SandboxLost("Drained"));
        cancelLook?.();
        cancelDrain = clock.after(
          Math.min(deadlineMs, POOL_LIMITS.drainMs),
          () => {
            for (const place of [...people.values()])
              end(place, new PoolBusy("Leaving"));
            // A lost acknowledgement from the launcher cannot prolong drain.
            stopped.abort();
            deadlineReached = true;
            balance();
          },
        );
      }
      balance();
      await empty;
    },

    numbers: () => ({
      used: placed().length,
      total: capacity,
      queued: queue.length,
      open,
    }),
  };
}

/** Keeps the newest entries of something that others can make grow. */
function trim(entries: Map<string, unknown> | Set<string>) {
  for (const key of entries.keys()) {
    if (entries.size <= MAX_REMEMBERED) return;
    entries.delete(key);
  }
}
