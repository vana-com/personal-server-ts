/**
 * S1's `createFakeHost` stands in for the launcher in other tests, so both have
 * to behave alike. Differences that are meant are named at the end.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import type { HostControl, HostEvent } from "../contracts/index.js";
import { createFakeHost } from "../testing/index.js";
import { createTestHost } from "./launcher.test-utils.js";

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0)) await cleanup();
});

interface Host {
  control: HostControl;
  /** The sandbox with this address dies by itself. */
  crash(slotId: string, address: string): Promise<void>;
}
const hosts: Record<string, (capacity: number) => Promise<Host>> = {
  async fake(capacity) {
    const control = createFakeHost({ capacity, tlsChain: "PEM" });
    return { control, crash: (slotId) => control.kill(slotId) };
  },
  async launcher(capacity) {
    const host = await createTestHost({ capacity });
    cleanups.push(host.cleanup);
    await host.launcher.open(async () => undefined);
    return {
      control: host.launcher,
      async crash(_, address) {
        process.kill(host.pid(`tap${address.split(".")[2]}`), "SIGKILL");
      },
    };
  },
};

describe.each(Object.keys(hosts))("%s", (name) => {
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
    await crash(b.slotId, b.address);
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
