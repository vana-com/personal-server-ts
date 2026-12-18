/**
 * The person sandboxes of one host. Some wait, loaded and empty; one is given
 * to a person when their first request comes, and stays theirs until it is
 * idle, dead or needed. A sandbox serves one person once: it is killed
 * afterwards, never cleaned.
 *
 * People are told apart by identity and epoch together. Nothing here knows what
 * a person's secret is or how a request travels: `prepare` and `assign` do.
 */

import type { HostControl, Slot } from "../contracts/index.js";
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
  /** Best-effort background work after the last request, before closing. */
  flush?(ms: number): Promise<void> | undefined;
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
  stopStarting(): void;
  /** True only after an empty list and, if requested, a successful acknowledgement. */
  drain(
    deadlineMs: number,
    acknowledge?: () => Promise<void>,
  ): Promise<boolean>;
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
  // A null entry is live. Stopping entries carry their retry cancellation.
  // Unanswered starts reserve capacity until a subsequent list is clean.
  const held = new Map<string, (() => void) | null>();
  let uncertain = 0;
  const orphans = new Set<string>();
  /** Dead before we heard that they had started. */
  const deadEarly = new Set<string>();
  const deaths = new Map<string, number[]>();
  const holds = new Map<string, number>();
  let capacity = 0;
  let starting = 0;
  let launchNumber = 0;
  const stopped = new AbortController();
  let open = 0;
  let failedStarts = 0;
  let mayStartAt = 0;
  let cancelCompare: (() => void) | undefined;
  let cancelFollow: (() => void) | undefined;
  let cancelLook: (() => void) | undefined;
  let acceptingStarts = true;
  let draining = false;
  let flushUntil = 0;
  let cancelDrain: (() => void) | undefined;
  const closing = new AbortController();
  let acknowledge: (() => Promise<void>) | undefined;
  let finish!: (clean: boolean) => void;
  const done = new Promise<boolean>((resolve) => (finish = resolve));

  function finishDrain(clean: boolean) {
    cancelDrain?.();
    cancelCompare?.();
    for (const cancel of held.values()) cancel?.();
    stopped.abort();
    finish(clean);
  }

  const placed = () => [...people.values()].filter(({ slot }) => slot);
  const keyOf = ({ id, epoch }: Person) => `${id}:${epoch}`;

  // --- Sandboxes

  /** Puts ready sandboxes to use, makes room for the queue, and refills. */
  function balance() {
    while (queue.length > 0 && waiting.length > 0)
      queue.shift()!.give(waiting.shift()!);
    if (draining) {
      if (!starting && !people.size) void reconcile();
      return;
    }
    let short = queue.length + placed().length - capacity;
    while (short > 0 && evictLongestIdle()) short--;

    const now = clock.now();
    const wanted = queue.length + spare;
    while (
      acceptingStarts &&
      now >= mayStartAt &&
      starting < POOL_LIMITS.startsAtOnce &&
      held.size + starting + Math.max(0, uncertain - orphans.size) < capacity &&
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
    const launch = new AbortController();
    try {
      const slot = await bounded(clock, host.start(launch.signal), {
        signal: closing.signal,
        late: (slot) => stopOrphan(slot.slotId),
      });
      if (deadEarly.delete(slot.slotId) || draining || slot.state !== "ready") {
        if (!draining) holdStarts();
        if (!held.has(slot.slotId)) void stop(slot.slotId);
      } else {
        held.set(slot.slotId, null);
        report("sandbox-started", {
          slotId: slot.slotId,
          ms: clock.now() - startedAt,
        });
        waiting.push(slot);
      }
    } catch (error) {
      launch.abort();
      const code = (error as { code?: string } | null)?.code;
      if (code !== "full" && code !== "launch-failed" && code !== "draining")
        uncertain++;
      holdStarts();
    }
    starting--;
    if (!draining && !starting && uncertain) await reconcile();
    balance();
  }

  function holdStarts(deadSlot?: string) {
    if (deadSlot) report("sandbox-dead", { slotId: deadSlot });
    else report("sandbox-not-started");
    const wait = START_RETRY_MS.first * 2 ** Math.min(failedStarts++, 10);
    mayStartAt = clock.now() + Math.min(wait, START_RETRY_MS.most);
  }

  function drop(slotId: string) {
    held.get(slotId)?.();
    held.delete(slotId);
    orphans.delete(slotId);
  }

  function stopOrphan(slotId: string) {
    if (held.has(slotId)) return;
    orphans.add(slotId);
    void stop(slotId);
  }

  async function stop(slotId: string) {
    held.set(slotId, () => {});
    try {
      await bounded(clock, host.stop(slotId), { signal: stopped.signal });
    } catch {
      if (!stopped.signal.aborted && held.has(slotId)) {
        held.set(
          slotId,
          clock.after(RECONNECT_MS, () => void stop(slotId)),
        );
        return;
      }
    }
    drop(slotId);
    balance();
  }

  /** The host, or a lost connection, says that this sandbox is gone. */
  function died(slotId: string, listed = false) {
    const index = waiting.findIndex((slot) => slot.slotId === slotId);
    if (index >= 0) {
      waiting.splice(index, 1);
      if (listed) return void stop(slotId);
      drop(slotId);
      // One that dies while it waits would be replaced in a tight loop.
      holdStarts(slotId);
      return balance();
    }
    const place = placed().find(({ slot }) => slot?.slotId === slotId);
    if (place && listed) return end(place, new SandboxLost("No longer ready"));
    if (place) return lose(place);
    if (held.has(slotId)) {
      drop(slotId);
      return balance();
    }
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
    if (place.slot) void stop(place.slot.slotId);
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

  function drainPlace(place: Place<P, L>) {
    place.cancelIdle?.();
    const ms = flushUntil - clock.now();
    const flush = ms > 0 && place.link?.flush?.(ms);
    const close = () => {
      end(place, new SandboxLost("Drained"));
      balance();
    };
    if (!flush) return close();
    void bounded(clock, flush, {
      ms: Math.max(0, flushUntil - clock.now()),
      signal: place.ended.signal,
    }).then(close, close);
  }

  /** The last request left: keep it warm for a while, or not while leaving. */
  function rest(place: Place<P, L>) {
    place.idleSince = clock.now();
    if (draining) return drainPlace(place);
    if (!place.slot) end(place, new SandboxLost("Not needed"));
    else if (place.link) {
      place.cancelIdle = clock.after(POOL_LIMITS.idleReleaseMs, () => {
        report("sandbox-released", { slotId: place.slot!.slotId });
        end(place, new SandboxLost("Idle"));
        balance();
      });
    }
    balance();
  }

  // --- The host

  let comparing = false;
  let relist = false;
  async function reconcile() {
    if (comparing || stopped.signal.aborted) return;
    comparing = true;
    relist = false;
    cancelCompare?.();
    const signal = draining ? stopped.signal : closing.signal;
    const before = starting ? -1 : launchNumber;
    const known = new Set(held.keys());
    try {
      const { capacity: places, slots } = await bounded(clock, host.list(), {
        signal,
      });
      if (signal.aborted) return;
      capacity = Number.isSafeInteger(places) && places > 0 ? places : 0;
      const listed = new Map(slots.map((s) => [s.slotId, s.state]));
      // Quarantine every non-ready slot before rebalancing. A listed slot
      // still occupies its place and is not a failure of its person.
      for (const [id, state] of listed) {
        // A launch may reply after its death. Slot IDs are never reused.
        if (state === "dead" && !held.has(id) && starting) died(id);
        if (
          held.get(id) === null &&
          state !== "ready" &&
          (state === "dead" || known.has(id))
        )
          died(id, true);
      }
      // A list overlapping a start cannot distinguish it from an orphan.
      if (before === launchNumber) {
        const unknown = [...listed.keys()].filter(
          (id) => held.get(id) !== null,
        );
        if (!unknown.length) uncertain = 0;
        for (const id of unknown) stopOrphan(id);
        if (draining && !listed.size && !people.size) {
          if (acknowledge)
            await bounded(clock, acknowledge(), { signal, ms: 1000 });
          return finishDrain(true);
        }
      }
      for (const id of known) if (held.has(id) && !listed.has(id)) died(id);
      balance();
    } catch {
      if (!signal.aborted) report("host-unreachable");
    } finally {
      if (!signal.aborted) {
        comparing = false;
        if (relist) void reconcile();
        else {
          const delay =
            draining || uncertain
              ? 100
              : capacity
                ? LIST_EVERY_MS
                : RECONNECT_MS;
          cancelCompare = clock.after(delay, () => void reconcile());
        }
      }
    }
  }

  async function follow(onDrain: (deadlineMs: number) => void) {
    try {
      for await (const event of host.events(closing.signal)) {
        if (event.type === "drain") onDrain(event.deadlineMs);
        else if (event.type === "dead") died(event.slotId);
        else if (event.type === "ready") balance();
      }
    } catch {
      // Below: whatever ended the stream, open it again.
    }
    if (closing.signal.aborted) return;
    cancelFollow = clock.after(RECONNECT_MS, () => {
      if (draining) return;
      void follow(onDrain);
      if (comparing) relist = true;
      else void reconcile();
    });
  }

  return {
    open(onDrain) {
      void follow(onDrain);
      void reconcile();
    },

    async acquire(person, signal) {
      signal.throwIfAborted();
      const key = keyOf(person);
      const delay = (holds.get(person.id) ?? 0) - clock.now();
      if (delay > 0) throw new PersonHeld(delay);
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
    drain(deadlineMs, ack) {
      if (draining) return done;
      draining = true;
      // Preserve time for stopping sandboxes and acknowledging the launcher.
      const remaining = Math.min(deadlineMs, POOL_LIMITS.drainMs);
      const deadline = clock.now() + remaining;
      flushUntil = deadline - Math.min(1000, remaining / 2);
      acknowledge = ack;
      report("draining", { count: open });
      closing.abort();
      cancelCompare?.();
      comparing = false;
      cancelFollow?.();
      cancelLook?.();
      const timeout = () => {
        for (const place of [...people.values()])
          end(place, new PoolBusy("Leaving"));
        finishDrain(false);
      };
      for (const slot of waiting.splice(0)) void stop(slot.slotId);
      for (const place of [...people.values()])
        if (!place.slot) end(place, new PoolBusy("Leaving"));
        else if (!place.open) drainPlace(place);
      // Synchronous teardown and flush setup share the original deadline.
      const left = deadline - clock.now();
      if (left <= 0) timeout();
      else {
        cancelDrain = clock.after(left, timeout);
        balance();
      }
      return done;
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
