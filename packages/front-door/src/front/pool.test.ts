/** Sections 6.2 and 6.3 of the plan, on a fake clock and a fake host. */
import { afterEach, expect, it } from "vitest";
import type { HostEvent, Slot } from "../contracts/index.js";
import { createFakeHost, type FakeHost } from "../testing/index.js";
import { createFakeClock, deferred, settle } from "./clock.test-utils.js";
import {
  createPool,
  PersonForgotten,
  PersonHeld,
  POOL_LIMITS,
  PoolBusy,
  SandboxLost,
  type Person,
  type PoolOptions,
} from "./pool.js";
import { createReport } from "./report.js";

interface TestLink {
  closed: Promise<void>;
  close(): void;
  person: string;
}
const SECOND = 1_000;
const MINUTE = 60 * SECOND;
const never = new AbortController().signal;
const person = (id: string, epoch = 1): Person => ({ id, epoch });

const leaving: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const leave of leaving.splice(0)) await leave();
});

async function setUp(
  options: {
    capacity?: number;
    spare?: number;
    host?: Partial<FakeHost>;
  } & Partial<
    Pick<PoolOptions<Person, string, TestLink>, "prepare" | "assign">
  > = {},
) {
  const clock = createFakeClock();
  const fake = createFakeHost({ capacity: options.capacity ?? 10 });
  const log: { event: string; slotId?: string }[] = [];
  const report = createReport((line) => void log.push(JSON.parse(line)));
  /** Starts wait for the test when it sets this. */
  const starts: { held: boolean; waiting: (() => void)[]; made: number } = {
    held: false,
    waiting: [],
    made: 0,
  };
  const host = {
    ...fake,
    async start() {
      starts.made++;
      if (starts.held) await new Promise<void>((go) => starts.waiting.push(go));
      return fake.start();
    },
    ...options.host,
  };
  const links: (TestLink & { slotId: string })[] = [];
  const drains: number[] = [];
  const pool = createPool<Person, string, TestLink>({
    host,
    clock,
    report,
    spare: options.spare ?? 2,
    prepare: options.prepare ?? (async ({ id }) => `secret of ${id}`),
    assign:
      options.assign ??
      (async ({ id }, { slotId }) => {
        let close!: () => void;
        const closed = new Promise<void>((resolve) => (close = resolve));
        const link = { closed, close, person: id, slotId };
        links.push(link);
        return link;
      }),
  });
  pool.open((deadlineMs) => void drains.push(deadlineMs));
  leaving.push(async () => {
    starts.held = false;
    for (const go of starts.waiting.splice(0)) go();
    const done = pool.drain(0);
    await clock.advance(1);
    await done;
  });
  await clock.advance(0);
  const slots = async () => (await fake.list()).slots;
  const events = () => log.map(({ event }) => event);
  return {
    pool,
    clock,
    fake,
    links,
    starts,
    slots,
    events,
    drains,
    report,
    /** Asks for a place and, once it is there, leaves again. */
    async visit(id: string) {
      const lease = await pool.acquire(person(id), never);
      lease.release();
      return lease;
    },
  };
}
/** What became of a promise so far, without waiting for it. */
async function stateOf(promise: Promise<unknown>) {
  let state: unknown = "pending";
  promise.then(
    (value) => (state = value),
    (error: unknown) => (state = error),
  );
  await settle();
  return state;
}

it("keeps some sandboxes waiting, refills, and starts at most two at once", async () => {
  const { pool, starts, slots, clock } = await setUp({ spare: 3 });
  expect(await slots()).toHaveLength(3);

  starts.held = true;
  starts.made = 0;
  for (const id of ["a", "b", "c"]) await pool.acquire(person(id), never);
  await clock.advance(999);
  expect(starts.made).toBe(2);
  starts.waiting.shift()!();
  await settle();
  expect(starts.made).toBe(3);
});

it("gives a person their own sandbox, once, and nobody else's", async () => {
  const { pool, links, slots } = await setUp();
  const [a, b, again] = await Promise.all([
    pool.acquire(person("a"), never),
    pool.acquire(person("b"), never),
    pool.acquire(person("a"), never),
  ]);
  expect(links.map((link) => link.person).sort()).toEqual(["a", "b"]);
  expect(again.slotId).toBe(a.slotId);
  expect(b.slotId).not.toBe(a.slotId);

  // Released sandboxes are killed, not reused.
  for (const lease of [a, again]) lease.release();
  pool.forget("a");
  await settle();
  expect((await slots()).map((slot) => slot.slotId)).not.toContain(a.slotId);
  const later = await pool.acquire(person("c"), never);
  expect(later.slotId).not.toBe(a.slotId);
});

it("releases a person after ten idle minutes, counted from their last request", async () => {
  const { pool, visit, clock, slots, links } = await setUp();
  const { slotId } = await visit("a");
  await clock.advance(9 * MINUTE);
  expect((await visit("a")).slotId).toBe(slotId);
  await clock.advance(POOL_LIMITS.idleReleaseMs - 1);
  expect(pool.numbers().used).toBe(1);
  await clock.advance(1);
  expect(pool.numbers().used).toBe(0);
  expect(links).toHaveLength(1);
  expect((await slots()).map((slot) => slot.slotId)).not.toContain(slotId);

  const open = await pool.acquire(person("b"), never);
  await clock.advance(60 * MINUTE);
  expect(open.ended.aborted).toBe(false);
});

it("uses every place for people, also the ones of waiting sandboxes", async () => {
  const { pool, visit, slots } = await setUp({ capacity: 3, spare: 2 });
  for (const id of ["a", "b", "c"]) await visit(id);
  expect(pool.numbers()).toMatchObject({ used: 3, total: 3, queued: 0 });
  expect(await slots()).toHaveLength(3);
});

it("when full, ends the person who is idle the longest, and only after 30 s", async () => {
  const { pool, visit, clock, events } = await setUp({ capacity: 3 });
  const busy = await pool.acquire(person("busy"), never);
  await clock.advance(1);
  await visit("older");
  await clock.advance(5 * SECOND);
  await visit("newer");

  const next = pool.acquire(person("next"), never);
  next.catch(() => undefined);
  await clock.advance(23 * SECOND);
  expect(await stateOf(next)).toBeInstanceOf(PoolBusy);

  const again = pool.acquire(person("next"), never);
  await clock.advance(2 * SECOND);
  expect((await again).link.person).toBe("next");
  expect(events().filter((event) => event === "sandbox-evicted")).toHaveLength(
    1,
  );
  // "newer" is still there, and the one with an open request was never asked.
  expect(busy.ended.aborted).toBe(false);
  expect(pool.numbers()).toMatchObject({ used: 3 });
  const newer = await pool.acquire(person("newer"), never);
  expect(newer.link.person).toBe("newer");
  expect(pool.numbers()).toMatchObject({ used: 3 });
});

it("queues first come, first served, and says busy after 20 s", async () => {
  const { pool, clock } = await setUp({ capacity: 2 });
  const a = await pool.acquire(person("a"), never);
  const b = await pool.acquire(person("b"), never);
  const first = pool.acquire(person("first"), never);
  await clock.advance(SECOND);
  const second = pool.acquire(person("second"), never);
  const third = pool.acquire(person("third"), never);
  third.catch(() => undefined);
  await settle();
  expect(pool.numbers().queued).toBe(3);

  pool.forget("a");
  await clock.advance(0);
  expect(await stateOf(first)).toMatchObject({ link: { person: "first" } });
  expect(await stateOf(second)).toBe("pending");
  pool.forget("b");
  await clock.advance(0);
  expect(await stateOf(second)).toMatchObject({ link: { person: "second" } });

  await clock.advance(19 * SECOND - 1);
  expect(await stateOf(third)).toBe("pending");
  await clock.advance(SECOND + 1);
  expect(await stateOf(third)).toBeInstanceOf(PoolBusy);
  expect(pool.numbers()).toMatchObject({ queued: 0, open: 4 });
  a.release();
  b.release();
  expect(pool.numbers().open).toBe(2);
});

it("takes a request that was cancelled out of the queue", async () => {
  const { pool, clock } = await setUp({ capacity: 1 });
  await pool.acquire(person("a"), never);
  const gone = new AbortController();
  const left = pool.acquire(person("b"), gone.signal);
  gone.abort(new Error("left"));
  await expect(left).rejects.toThrow("left");
  expect(pool.numbers()).toMatchObject({ queued: 0, open: 1 });
  const next = pool.acquire(person("c"), never);
  pool.forget("a");
  await clock.advance(0);
  expect((await next).link.person).toBe("c");
});

it("starts the idle time of a sandbox whose only request left during the handoff", async () => {
  let hand!: () => void;
  const handed = new Promise<void>((resolve) => (hand = resolve));
  const { pool, clock } = await setUp({
    assign: async ({ id }) => {
      await handed;
      return { person: id, closed: new Promise(() => {}), close() {} };
    },
  });
  const gone = new AbortController();
  const left = pool.acquire(person("a"), gone.signal);
  left.catch(() => undefined);
  await settle();
  gone.abort(new Error("left"));
  hand();
  await clock.advance(POOL_LIMITS.idleReleaseMs - 1);
  expect(pool.numbers().used).toBe(1);
  await clock.advance(1);
  expect(pool.numbers().used).toBe(0);
});

it.each<
  [string, (s: Awaited<ReturnType<typeof setUp>>, slotId: string) => unknown]
>([
  ["the host says so", ({ fake }, slotId) => fake.kill(slotId)],
  [
    "its connection ends",
    ({ links }, slotId) => links.find((l) => l.slotId === slotId)!.close(),
  ],
])("takes a sandbox for dead when %s, and replaces it", async (_, kill) => {
  const set = await setUp();
  const { pool, slots, events, clock, report } = set;
  const lease = await pool.acquire(person("a"), never);
  await kill(set, lease.slotId);
  await clock.advance(0);
  expect(lease.ended.reason).toBeInstanceOf(SandboxLost);
  expect(events()).toContain("sandbox-dead");
  expect(report.takeCounts()).toMatchObject({ sandbox_deaths: 1 });
  expect((await slots()).map((slot) => slot.slotId)).not.toContain(
    lease.slotId,
  );

  const next = await pool.acquire(person("a"), never);
  expect(next.slotId).not.toBe(lease.slotId);
  await clock.advance(0);
  expect(await slots()).toHaveLength(3);
});

it("notices a death that the event stream missed", async () => {
  const deaf: Partial<FakeHost> = {
    events: async function* (signal) {
      await new Promise((resolve) => signal.addEventListener("abort", resolve));
    } as (signal: AbortSignal) => AsyncIterable<HostEvent>,
  };
  const { pool, fake, clock } = await setUp({ host: deaf });
  const lease = await pool.acquire(person("a"), never);
  await fake.kill(lease.slotId);
  await clock.advance(30 * SECOND);
  expect(lease.ended.reason).toBeInstanceOf(SandboxLost);
});

it("does not give out a waiting sandbox that died", async () => {
  const { pool, fake, slots, clock } = await setUp();
  const [first] = await slots();
  await fake.kill(first!.slotId);
  await settle();
  const leases = await Promise.all(
    ["a", "b"].map((id) => {
      const lease = pool.acquire(person(id), never);
      return clock.advance(2 * SECOND).then(() => lease);
    }),
  );
  expect(leases.map(({ slotId }) => slotId)).not.toContain(first!.slotId);
});

it("holds a person for 60 s after two deaths in ten minutes, and nobody else", async () => {
  const { pool, fake, clock } = await setUp();
  const die = async () => {
    const { slotId } = await pool.acquire(person("a"), never);
    await fake.kill(slotId);
    await clock.advance(0);
  };
  await die();
  // Long enough ago not to count.
  await clock.advance(POOL_LIMITS.deathWindowMs);
  await die();
  await clock.advance(MINUTE);
  await die();
  const refused = pool.acquire(person("a"), never);
  await expect(refused).rejects.toBeInstanceOf(PersonHeld);
  await expect(refused).rejects.toMatchObject({ retryAfterMs: 60 * SECOND });
  expect((await pool.acquire(person("b"), never)).link.person).toBe("b");
  // A new epoch is the same person.
  await expect(pool.acquire(person("a", 2), never)).rejects.toBeInstanceOf(
    PersonHeld,
  );
  await clock.advance(POOL_LIMITS.holdMs);
  expect((await pool.acquire(person("a"), never)).link.person).toBe("a");
});

it("counts a failed handoff as a death, but not a failure before or beside it", async () => {
  const failures: Error[] = [];
  const { pool, slots, clock } = await setUp({
    prepare: async () => {
      const error = failures[0];
      if (error?.message === "before") throw failures.shift();
      return "secret";
    },
    assign: async ({ id }) => {
      const error = failures.shift();
      if (error) throw error;
      return { person: id, closed: new Promise(() => {}), close() {} };
    },
  });
  const before = (await slots()).map(({ slotId }) => slotId);
  for (let i = 0; i < 3; i++) {
    failures.push(new Error("before"));
    await expect(pool.acquire(person("a"), never)).rejects.toThrow("before");
  }
  // No sandbox was used up for nothing.
  expect((await slots()).map(({ slotId }) => slotId)).toEqual(before);
  for (let i = 0; i < 3; i++) {
    failures.push(new Error("beside"));
    await expect(pool.acquire(person("a"), never)).rejects.toThrow("beside");
    await clock.advance(0);
  }
  for (let i = 0; i < 2; i++) {
    failures.push(new SandboxLost());
    await expect(pool.acquire(person("a"), never)).rejects.toBeInstanceOf(
      SandboxLost,
    );
    await clock.advance(0);
  }
  await expect(pool.acquire(person("a"), never)).rejects.toBeInstanceOf(
    PersonHeld,
  );
});

it("waits longer after each start that fails", async () => {
  let tries = 0;
  const { clock } = await setUp({
    spare: 1,
    host: {
      async start() {
        tries++;
        throw new Error("full");
      },
    },
  });
  expect(tries).toBe(1);
  await clock.advance(SECOND);
  expect(tries).toBe(2);
  await clock.advance(SECOND);
  expect(tries).toBe(2);
  await clock.advance(10 * MINUTE);
  expect(tries).toBeLessThan(50);
});

it("ends the earlier epoch, and refuses a request that still has it", async () => {
  const { pool } = await setUp();
  const old = await pool.acquire(person("a", 1), never);
  const current = await pool.acquire(person("a", 2), never);
  expect(old.ended.reason).toBeInstanceOf(PersonForgotten);
  await expect(pool.acquire(person("a", 1), never)).rejects.toBeInstanceOf(
    PersonForgotten,
  );
  expect(current.ended.aborted).toBe(false);
});

it("limits the open requests of one person and of all", async () => {
  const { pool } = await setUp({ capacity: 40 });
  const { openPerPerson, openInAll } = POOL_LIMITS;
  const ask = (id: string) => pool.acquire(person(id), never);
  const leases = await Promise.all(
    Array.from({ length: openPerPerson }, () => ask("a")),
  );
  await expect(ask("a")).rejects.toBeInstanceOf(PoolBusy);
  leases.pop()!.release();
  await ask("a");
  for (let i = openPerPerson; i < openInAll; i++)
    await ask(`p${Math.floor(i / openPerPerson)}`);
  await expect(ask("z")).rejects.toBeInstanceOf(PoolBusy);
});

it("drains: lets open requests finish, takes nobody new, and leaves no sandbox", async () => {
  const { pool, fake, visit, clock, slots, drains } = await setUp();
  await visit("idle");
  const lease = await pool.acquire(person("a"), never);
  fake.drain(MINUTE);
  await settle();
  expect(drains).toEqual([MINUTE]);

  let over = false;
  const done = pool.drain(MINUTE).then(() => (over = true));
  await clock.advance(30 * SECOND);
  expect((await slots()).map(({ slotId }) => slotId)).toEqual([lease.slotId]);
  await expect(pool.acquire(person("b"), never)).rejects.toBeInstanceOf(
    PoolBusy,
  );
  expect(lease.ended.aborted).toBe(false);
  expect(over).toBe(false);
  lease.release();
  await done;
  expect(await slots()).toEqual([]);
});

it("includes synchronous flush setup in the hard drain deadline", async () => {
  const { pool, clock, visit } = await setUp({
    capacity: 1,
    host: { stop: () => new Promise(() => {}) },
    async assign({ id }) {
      const closed = deferred<void>();
      return {
        person: id,
        closed: closed.promise,
        close: () => closed.resolve(),
        flush() {
          clock.elapse(100);
          return Promise.resolve();
        },
      };
    },
  });
  await visit("idle");
  const start = clock.now();
  let elapsed: number | undefined;
  const done = pool.drain(5000).then(() => {
    elapsed = clock.now() - start;
  });
  await clock.advance(5000);
  await done;
  expect(elapsed).toBe(5000);
});

it("bounds a stalled flush by the budget left when the last request ends", async () => {
  const budgets: number[] = [];
  const { pool, clock } = await setUp({
    async assign({ id }) {
      const closed = deferred<void>();
      return {
        person: id,
        closed: closed.promise,
        close: () => closed.resolve(),
        flush(ms: number) {
          budgets.push(ms);
          return new Promise<void>(() => {});
        },
      };
    },
  });
  const lease = await pool.acquire(person("a"), never);
  const done = pool.drain(5000);
  await clock.advance(1500);
  expect(budgets).toEqual([]);
  lease.release();
  expect(budgets).toEqual([2500]);
  await clock.advance(2499);
  expect(lease.ended.aborted).toBe(false);
  await clock.advance(1);
  expect(lease.ended.aborted).toBe(true);
  expect(await done).toBe(true);
});

it("drains: ends what is still open at the deadline, 60 s at most", async () => {
  const { pool, clock, slots } = await setUp({ capacity: 1 });
  const lease = await pool.acquire(person("a"), never);
  const queued = pool.acquire(person("b"), never);
  queued.catch(() => undefined);
  const done = pool.drain(10 * MINUTE);
  await expect(queued).rejects.toBeInstanceOf(PoolBusy);
  await clock.advance(POOL_LIMITS.drainMs - 1);
  expect(lease.ended.aborted).toBe(false);
  await clock.advance(1);
  expect(lease.ended.aborted).toBe(true);
  await done;
  expect(await slots()).toEqual([]);
});

it("takes a place as used until the host has stopped the sandbox", async () => {
  let stopped!: () => void;
  const stops: string[] = [];
  const slot = (n: number): Slot => ({
    slotId: `s${n}`,
    address: "10.9.1.2",
    state: "ready",
  });
  let started = 0;
  const { pool } = await setUp({
    host: {
      start: async () => slot(++started),
      list: async () => ({
        capacity: 1,
        slots: started ? [slot(started)] : [],
      }),
      stop: (slotId) => {
        stops.push(slotId);
        return new Promise((resolve) => (stopped = resolve));
      },
    },
  });
  await pool.acquire(person("a"), never);
  const next = pool.acquire(person("b"), never);
  pool.forget("a");
  await settle();
  expect([stops, started]).toEqual([["s1"], 1]);
  stopped();
  expect((await next).slotId).toBe("s2");
  const done = pool.drain(0);
  pool.forget("b");
  await settle();
  stopped();
  await done;
});

it("lists again after reconnect even when the previous list is late", async () => {
  const previous = deferred<void>();
  let lists = 0;
  const { clock } = await setUp({
    spare: 0,
    host: {
      events: async function* () {
        return;
      },
      async list() {
        if (++lists === 1) await previous.promise;
        return { capacity: 1, slots: [] };
      },
    },
  });
  await clock.advance(SECOND);
  previous.resolve();
  await settle();
  expect(lists).toBe(2);
});

it("cancels event reconnect and periodic comparison at drain", async () => {
  let subscriptions = 0;
  const { pool, clock } = await setUp({
    host: {
      events: async function* () {
        subscriptions++;
        return;
      },
    },
  });
  await pool.drain(1000);
  await clock.advance(30000);
  expect(subscriptions).toBe(1);
  expect(clock.pending()).toBe(0);
});

it("recovers silent starts and discards a late slot", async () => {
  const late = deferred<Slot>();
  let calls = 0;
  const stopped: string[] = [];
  const { clock, pool } = await setUp({
    host: {
      start: async () => {
        const n = ++calls;
        if (n <= 2) return late.promise;
        return { state: "ready", slotId: "s" + n, address: "10.9.1.2" };
      },
      stop: async (id) => {
        stopped.push(id);
      },
    },
  });
  await clock.advance(15000);
  expect(calls).toBe(4);
  late.resolve({ state: "ready", slotId: "orphan", address: "10.9.2.2" });
  await settle();
  expect(stopped).toContain("orphan");
  expect((await pool.acquire(person("a"), never)).slotId).toBe("s3");
});

it("recovers a silent initial list and kills unclaimed sandboxes instead of adopting them", async () => {
  const launcher = createFakeHost({ capacity: 1 });
  const orphan = await launcher.start();
  let first = true;
  const { clock } = await setUp({
    host: {
      ...launcher,
      list: async () => {
        if (first) {
          first = false;
          return new Promise(() => {});
        }
        return launcher.list();
      },
    },
  });
  await clock.advance(15000);
  const { slots } = await launcher.list();
  expect(slots).toHaveLength(1);
  expect(slots[0]!.slotId).not.toBe(orphan.slotId);
});

it("reclaims missing stop acknowledgements even without death events", async () => {
  const launcher = createFakeHost({ capacity: 1 });
  const { pool, clock } = await setUp({
    host: {
      ...launcher,
      events: async function* () {
        await new Promise(() => {});
      },
      stop: async (id) => {
        await launcher.stop(id);
        return new Promise(() => {});
      },
    },
  });
  const lease = await pool.acquire(person("a"), never);
  lease.release();
  pool.forget("a");
  await clock.advance(31000);
  expect((await launcher.list()).slots).toHaveLength(1);
});

it("bounds a silent handoff independently and closes a late link", async () => {
  const handoff = deferred<TestLink>();
  const { pool, clock, slots } = await setUp({
    capacity: 1,
    assign: () => handoff.promise,
  });
  const pending = pool.acquire(person("a"), never);
  pending.catch(() => {});
  await clock.advance(11000);
  expect(await stateOf(pending)).toBeInstanceOf(SandboxLost);
  expect(pool.numbers().open).toBe(0);
  expect(await slots()).toHaveLength(1);
  let closed = 0;
  handoff.resolve({
    person: "a",
    closed: new Promise(() => {}),
    close() {
      closed++;
    },
  });
  await settle();
  expect(closed).toBe(1);
});

it("closes a resolved assignment forgotten before the lease is claimed", async () => {
  const handoff = deferred<TestLink>();
  const { pool } = await setUp({ assign: () => handoff.promise });
  const pending = pool.acquire(person("a"), never);
  pending.catch(() => {});
  await settle();
  let closed = 0;
  handoff.resolve({
    person: "a",
    closed: new Promise(() => {}),
    close() {
      closed++;
    },
  });
  queueMicrotask(() => pool.forget("a"));
  await expect(pending).rejects.toThrow(PersonForgotten);
  expect(closed).toBe(1);
});

it("retries full with backoff after dead without a second launcher event", async () => {
  const launcher = createFakeHost({ capacity: 1 });
  let attempts = 0;
  const { pool, clock } = await setUp({
    host: {
      ...launcher,
      start: async () => {
        attempts++;
        if (attempts === 2) throw new Error("full");
        return launcher.start();
      },
    },
  });
  const first = await pool.acquire(person("a"), never);
  await launcher.kill(first.slotId);
  first.release();
  const next = pool.acquire(person("b"), never);
  await clock.advance(999);
  expect(attempts).toBe(2);
  await clock.advance(1);
  expect(attempts).toBe(3);
  const lease = await next;
  expect(lease.slotId).not.toBe(first.slotId);
  lease.release();
});

it("reserves a timed-out launch until its late slot is stopped outside drain", async () => {
  const launcher = createFakeHost({ capacity: 1 });
  const late = deferred<void>(),
    removed = deferred<void>();
  let calls = 0;
  const { clock, pool } = await setUp({
    capacity: 1,
    host: {
      ...launcher,
      async start() {
        calls++;
        const slot = await launcher.start();
        if (calls === 1) await late.promise;
        return slot;
      },
      async stop(id) {
        await removed.promise;
        await launcher.stop(id);
      },
    },
  });
  await clock.advance(12000);
  expect(calls).toBe(1);
  late.resolve();
  await settle();
  expect(calls).toBe(1);
  removed.resolve();
  await clock.advance(100);
  expect(calls).toBe(2);
  (await pool.acquire(person("next"), never)).release();
});

it("stops an abandoned handoff in time for drain acknowledgement", async () => {
  const { pool, clock, slots } = await setUp({
    capacity: 1,
    assign: () => new Promise(() => {}),
  });
  const abort = new AbortController();
  const waiting = pool.acquire(person("a"), abort.signal).catch(() => {});
  await settle();
  abort.abort();
  await waiting;
  const done = pool.drain(1000);
  await clock.advance(1);
  const remaining = await slots();
  await clock.advance(999);
  await done;
  expect(remaining).toHaveLength(0);
});

it("closes a lost start and reclaims its place after stopping and relisting the orphan", async () => {
  const launcher = createFakeHost({ capacity: 1 });
  let signal: AbortSignal | undefined;
  let starts = 0;
  const history: string[] = [];
  const { pool, clock } = await setUp({
    capacity: 1,
    spare: 1,
    host: {
      ...launcher,
      async start(cancel?: AbortSignal) {
        history.push("start");
        const slot = await launcher.start();
        if (++starts > 1) return slot;
        signal = cancel;
        return new Promise<Slot>(() => {});
      },
      async list() {
        history.push("list");
        return launcher.list();
      },
      async stop(id) {
        history.push("stop");
        await launcher.stop(id);
      },
    },
  });
  await clock.advance(12000);
  expect(signal?.aborted).toBe(true);
  expect(history).toEqual(["list", "start", "list", "stop", "list", "start"]);
  (await pool.acquire(person("next"), never)).release();
});

it("retries definite launcher refusals without waiting for a list", async () => {
  const launcher = createFakeHost({ capacity: 1 });
  let starts = 0,
    lists = 0;
  const { clock, pool } = await setUp({
    spare: 1,
    host: {
      ...launcher,
      async start() {
        starts++;
        if (starts <= 2)
          throw Object.assign(Error(), {
            code: starts === 1 ? "launch-failed" : "full",
          });
        return launcher.start();
      },
      async list() {
        lists++;
        return launcher.list();
      },
    },
  });
  await clock.advance(2999);
  expect(starts).toBe(2);
  await clock.advance(1);
  expect(starts).toBe(3);
  expect(lists).toBe(1);
  (await pool.acquire(person("a"), never)).release();
});

it("requires a fresh list after a slow orphan stop before refilling", async () => {
  const launcher = createFakeHost({ capacity: 1 });
  const remove = deferred<void>();
  const history: string[] = [];
  let first = true;
  const { clock } = await setUp({
    spare: 1,
    host: {
      ...launcher,
      async start() {
        history.push("start");
        const slot = await launcher.start();
        if (!first) return slot;
        first = false;
        throw Error("transport closed");
      },
      async list() {
        history.push("list");
        return launcher.list();
      },
      async stop(id) {
        await remove.promise;
        await launcher.stop(id);
        history.push("removed");
      },
    },
  });
  await clock.advance(1200);
  remove.resolve();
  await clock.advance(200);
  expect(history.slice(-3)).toEqual(["removed", "list", "start"]);
});

it("counts a lost launch with a hanging orphan stop as one occupied place", async () => {
  const launcher = createFakeHost({ capacity: 2 });
  let orphan: string | undefined;
  const { pool, clock } = await setUp({
    spare: 1,
    host: {
      ...launcher,
      async start() {
        const slot = await launcher.start();
        if (orphan) return slot;
        orphan = slot.slotId;
        throw Error("lost reply");
      },
      async stop(id) {
        if (id === orphan) return new Promise<void>(() => {});
        await launcher.stop(id);
      },
    },
  });
  await clock.advance(1200);
  expect((await launcher.list()).slots).toHaveLength(2);
  const next = await pool.acquire(person("next"), never);
  expect(next.slotId).not.toBe(orphan);
  next.release();
});

it("retires listed dead slots without assigning them or holding their person", async () => {
  const launcher = createFakeHost({ capacity: 2 });
  const dead = new Set<string>();
  const cleanup = deferred<void>();
  const { pool, clock, events } = await setUp({
    spare: 2,
    host: {
      ...launcher,
      async list() {
        const result = await launcher.list();
        for (const slot of result.slots)
          if (dead.has(slot.slotId)) slot.state = "dead";
        return result;
      },
      async stop(id) {
        if (dead.has(id)) await cleanup.promise;
        await launcher.stop(id);
      },
    },
  });
  const first = await pool.acquire(person("a"), never);
  for (const slot of (await launcher.list()).slots) dead.add(slot.slotId);
  await clock.advance(30000);
  expect(first.ended.aborted).toBe(true);
  first.release();
  const next = pool.acquire(person("a"), never);
  expect(await stateOf(next)).toBe("pending");
  expect((await launcher.list()).slots).toHaveLength(2);
  cleanup.resolve();
  const second = await next;
  expect(dead.has(second.slotId)).toBe(false);
  dead.add(second.slotId);
  await clock.advance(30000);
  expect(second.ended.aborted).toBe(true);
  second.release();
  (await pool.acquire(person("a"), never)).release();
  expect(events()).not.toContain("person-held");
});

it("ignores a delayed ready reply after a list already showed its slot dead", async () => {
  const launcher = createFakeHost({ capacity: 1 });
  const reply = deferred<void>();
  let dead: string | undefined;
  const { clock, pool } = await setUp({
    spare: 0,
    host: {
      ...launcher,
      async start() {
        const slot = await launcher.start();
        if (!dead) {
          dead = slot.slotId;
          await reply.promise;
        }
        return slot;
      },
      async list() {
        const result = await launcher.list();
        for (const slot of result.slots)
          if (slot.slotId === dead) slot.state = "dead";
        return result;
      },
    },
  });
  await clock.advance(29000);
  const next = pool.acquire(person("next"), never);
  await clock.advance(1100);
  reply.resolve();
  await clock.advance(2000);
  const lease = await next;
  expect(lease.slotId).not.toBe(dead);
  lease.release();
});
