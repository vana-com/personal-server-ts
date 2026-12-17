import { expect, it } from "vitest";
import { createFakeHost } from "../testing/fake-host.js";
import { createFakeClock, deferred } from "./clock.test-utils.js";
import { createPool, type Lease, type Link, type Person } from "./pool.js";
import { createReport } from "./report.js";

interface Visit {
  at: number;
  abort: AbortController;
  settled?: boolean;
  done?: boolean;
  lease?: Lease<Link>;
}

it.each(Array.from({ length: 100 }, (_, i) => i + 1))(
  "accounts for every launcher place through drain (seed %i)",
  async (seed) => {
    const random = (limit: number) => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return Math.floor((seed * limit) / 2 ** 32);
    };
    const capacity = 1 + random(5);
    const clock = createFakeClock();
    const fake = createFakeHost({ capacity });
    const delay = (ms: number) =>
      new Promise<void>((resolve) => clock.after(ms, resolve));
    const cleaning = new Set<string>();
    const late = new Set<string>();
    const active = new Map<string, string>();
    const assigned = new Map<string, string>();
    const visits: Visit[] = [];
    // A thrown assertion inside assign would look like an ordinary handoff failure.
    const errors: string[] = [];
    const pool = createPool<Person, Person, Link>({
      host: {
        ...fake,
        async start() {
          const outcome = random(12);
          if (
            !outcome ||
            cleaning.size + (await fake.list()).slots.length >= capacity
          )
            throw Error("full");
          if (outcome === 1) throw Error("failed");
          const slot = await fake.start();
          if (!random(4)) await delay(1 + random(12000));
          return slot;
        },
        async *events(signal) {
          for await (const event of fake.events(signal)) {
            if (event.type === "dead" && late.delete(event.slotId))
              await delay(1 + random(100));
            yield event;
          }
        },
      },
      clock,
      spare: random(3),
      report: createReport(() => {}),
      prepare: async (person) => person,
      async assign({ id }, { slotId }) {
        if (active.has(id)) errors.push("duplicate assignment");
        if (assigned.has(slotId)) errors.push("reused sandbox");
        active.set(id, slotId);
        assigned.set(slotId, id);
        const closed = deferred<void>();
        return {
          closed: closed.promise,
          close() {
            if (active.get(id) === slotId) active.delete(id);
            closed.resolve();
          },
        };
      },
    });
    let remaining: number | undefined;
    pool.open((ms) => {
      pool.stopStarting();
      void pool.drain(ms).then(async () => {
        remaining = (await fake.list()).slots.length;
      });
    });

    async function advance(ms: number) {
      await clock.advance(ms);
      const { used, total, queued, open } = pool.numbers();
      const { slots } = await fake.list();
      if (
        used < 0 ||
        used > total ||
        total > capacity ||
        queued < 0 ||
        open < 0 ||
        slots.length > capacity
      )
        throw Error("invalid place counts");
      const people = slots
        .map((slot) => assigned.get(slot.slotId))
        .filter((id) => id !== undefined);
      if (people.length !== new Set(people).size)
        throw Error("two slots for one person");
      if (visits.some((v) => !v.settled && clock.now() - v.at > 30000))
        throw Error("stuck acquisition");
    }
    await advance(0);
    const steps = 10 + random(41);
    for (let i = 0; i < steps; i++) {
      const op = random(12);
      if (op < 5) {
        const id = "p" + random(8);
        const visit: Visit = { at: clock.now(), abort: new AbortController() };
        visits.push(visit);
        const { signal } = visit.abort;
        void pool.acquire({ id, epoch: 1 }, signal).then(
          (lease) => {
            visit.settled = true;
            visit.lease = lease;
            if (lease.ended.aborted || signal.aborted) lease.release();
            else {
              lease.ended.addEventListener("abort", lease.release, {
                once: true,
              });
              signal.addEventListener("abort", lease.release, { once: true });
            }
          },
          () => {
            visit.settled = true;
          },
        );
      } else if (op < 8) {
        const eligible = visits.filter(
          (v) => !v.done && !v.lease?.ended.aborted,
        );
        const visit = eligible[random(eligible.length)];
        if (visit) {
          visit.done = true;
          if (op === 5 || !visit.lease) visit.abort.abort();
          else visit.lease.release();
        }
      } else if (op < 10) {
        const { slots } = await fake.list();
        const id = slots[random(slots.length)]?.slotId;
        if (id) {
          // Death notification and cleanup can finish in either order.
          if (op === 8) {
            cleaning.add(id);
            clock.after(1 + random(900), () => cleaning.delete(id));
          } else late.add(id);
          await fake.kill(id);
        }
      }
      await advance(
        op === 10
          ? 31000
          : op === 11
            ? random(4)
              ? 21000
              : 600001
            : [0, 0, 1, 250, 1001, 3100][random(6)]!,
      );
    }
    fake.drain(20000);
    await advance(150);
    for (const v of visits) if (v.lease && random(2)) v.lease.release();
    await advance(20000 - 150);
    expect(remaining).toBe(0);
    expect(errors).toEqual([]);
    expect(pool.numbers()).toMatchObject({ used: 0, open: 0, queued: 0 });
    expect(visits.every((v) => v.settled)).toBe(true);
    expect(active.size).toBe(0);
    expect((await fake.list()).slots).toHaveLength(0);
    expect(clock.pending()).toBe(0);
  },
);
