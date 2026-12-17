/**
 * S1's `createFakeHost` stands in for the launcher in other tests, so both have
 * to behave alike. Differences that are meant are named at the end.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import type { HostControl, HostEvent } from "../contracts/index.js";
import { setImmediate } from "node:timers/promises";
import { createFakeHost } from "../testing/index.js";
import { createTestHost } from "./launcher.test-utils.js";

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0)) await cleanup();
});

interface Host {
  control: Omit<HostControl, "drained"> & {
    drain(deadlineMs: number): void | Promise<void>;
  };
  /** The sandbox with this address dies by itself. */
  crash(slotId: string): Promise<void>;
}
const hosts: Record<string, (capacity: number) => Promise<Host>> = {
  async fake(capacity) {
    const control = createFakeHost({
      capacity,
      tlsChain: "PEM",
      cleanup: () => setImmediate(),
    });
    return { control, crash: (slotId) => control.kill(slotId) };
  },
  async launcher(capacity) {
    const host = await createTestHost({ capacity });
    cleanups.push(host.cleanup);
    await host.launcher.open(async () => undefined);
    return {
      control: host.launcher,
      crash: host.launcher.kill,
    };
  },
};

describe.each(Object.keys(hosts))("%s", (name) => {
  it("keeps the front address reserved and reuses only the stopped place", async () => {
    const { control } = await hosts[name]!(3);
    const [a, b, c] = [
      await control.start(),
      await control.start(),
      await control.start(),
    ];
    await control.stop(b.slotId);
    const d = await control.start();
    expect([a.address, d.address, c.address]).toEqual([
      "10.9.2.2",
      "10.9.3.2",
      "10.9.4.2",
    ]);
    expect(d.slotId).not.toBe(b.slotId);
  });

  it("can still be full immediately after dead until stop completes", async () => {
    const { control } = await hosts[name]!(1);
    const slot = await control.start();
    const controller = new AbortController();
    const events = control.events(controller.signal)[Symbol.asyncIterator]();
    const stopped = control.stop(slot.slotId);
    try {
      expect((await events.next()).value).toEqual({
        type: "dead",
        slotId: slot.slotId,
      });
      await expect(control.start()).rejects.toMatchObject({ code: "full" });
    } finally {
      controller.abort();
      await stopped;
    }
    expect((await control.start()).address).toBe(slot.address);
  });

  it("expires occupied slots at the drain deadline", async () => {
    const { control } = await hosts[name]!(1);
    await control.start();
    const done = control.drain(30);
    expect((await control.list()).slots).toHaveLength(1);
    await done;
    await vi.waitFor(async () =>
      expect((await control.list()).slots).toEqual([]),
    );
  });

  it("refuses starts after drain and tells late subscribers", async () => {
    const { control } = await hosts[name]!(1);
    await control.drain(0);
    await expect(control.start()).rejects.toThrow();
    const stop = new AbortController();
    const source = control.events(stop.signal)[Symbol.asyncIterator]();
    try {
      expect((await source.next()).value).toEqual({
        type: "drain",
        deadlineMs: 0,
      });
    } finally {
      stop.abort();
    }
  });

  it("starts until full, and has room again after a stop", async () => {
    const { control } = await hosts[name]!(2);
    const slots = [await control.start(), await control.start()];
    expect(slots.map((slot) => slot.state)).toEqual(["ready", "ready"]);
    expect(await control.list()).toEqual({ capacity: 2, slots });
    await expect(control.start()).rejects.toThrow();
    await control.stop(slots[0]!.slotId);
    await control.stop(slots[0]!.slotId);
    const next = await control.start();
    expect(slots.map((slot) => slot.slotId)).not.toContain(next.slotId);
    expect((await control.list()).slots).toEqual([slots[1], next]);
  });

  it("says ready once and dead once, for a stop and for a crash", async () => {
    const { control, crash } = await hosts[name]!(2);
    const events: HostEvent[] = [];
    const stop = new AbortController();
    const source = control.events(stop.signal);
    const reader = (async () => {
      for await (const event of source) events.push(event);
    })();
    const a = await control.start();
    const b = await control.start();
    await control.stop(a.slotId);
    await crash(b.slotId);
    await vi.waitFor(() => expect(events).toHaveLength(4));
    expect(events).toEqual([
      { type: "ready", slotId: a.slotId },
      { type: "ready", slotId: b.slotId },
      { type: "dead", slotId: a.slotId },
      { type: "dead", slotId: b.slotId },
    ]);
    expect((await control.list()).slots).toEqual([]);
    stop.abort();
    await reader;
  });
});
