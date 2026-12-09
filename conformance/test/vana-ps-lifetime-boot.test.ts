// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import type { ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import test from "node:test";
import { launchVanaClockProcess, type ClockBootConfig } from "../src/vana-ps-clock-process.ts";
import { startRecordingProxy } from "../src/vana-ps-recording-proxy.ts";
import { grantLifetimeBoot } from "../src/vana-ps-lifetime-boot.ts";

const T0 = Date.UTC(2026, 6, 1);
const DAY = 86_400_000;

type ClockHost = NonNullable<Parameters<typeof launchVanaClockProcess>[2]>;

/** A fake process host: it records the configuration each launch was given. */
function fakeHost() {
  const launches: (ClockBootConfig | undefined)[] = [];
  const files = new Map<string, string>();
  const host: ClockHost = {
    temp: (async () => "/fake-state") as unknown as ClockHost["temp"],
    read: async (name) => files.get(name) ?? "",
    write: async (name, value) => { files.set(name, value); },
    move: async (from, to) => { files.set(to, files.get(from)!); files.delete(from); },
    remove: async () => undefined,
    startProxy: (upstream) => startRecordingProxy(upstream),
    copy: async () => undefined,
    launch: (_boot, _dir, _origin, extra) => {
      // The boot configuration the kit passed: only the lifetime, never the owner key or variant.
      launches.push({ ...(extra?.grantLifetimeSeconds !== undefined && { grantLifetimeSeconds: extra.grantLifetimeSeconds }) });
      const child = new EventEmitter();
      queueMicrotask(() => child.emit("message", {
        ready: true,
        baseUrl: "http://127.0.0.1:45678",
        clientId: "client",
        ownerBootstrapToken: `boot-${launches.length}`,
        redirectUri: "https://example.invalid/callback",
        sourceId: "https://example.invalid/source",
      }));
      return Object.assign(child, {
        kill: () => { queueMicrotask(() => child.emit("close", 0, null)); return true; },
      }) as unknown as ChildProcess;
    },
  };
  return { host, launches };
}

test("a grant ending the case asks for boots the server with that lifetime in its own configuration", async () => {
  const { host, launches } = fakeHost();
  const proc = await launchVanaClockProcess("/fake/boot.mts", T0, host);
  assert.deepEqual(launches, [{}]);
  const control = grantLifetimeBoot(proc);
  assert.equal(await control.ensureEndsAt(T0 + 2 * DAY), true);
  assert.deepEqual(launches.at(-1), { grantLifetimeSeconds: 2 * 86_400 });
  assert.equal(proc.ownerBootstrapToken, "boot-2");
  await proc.close();
});

test("the lifetime counts from the fixture's present instant, and the same lifetime boots once", async () => {
  const { host, launches } = fakeHost();
  const proc = await launchVanaClockProcess("/fake/boot.mts", T0, host);
  const control = grantLifetimeBoot(proc);
  await proc.advanceTo(T0 + DAY);
  assert.equal(await control.ensureEndsAt(T0 + 5 * DAY), true);
  assert.deepEqual(launches.at(-1), { grantLifetimeSeconds: 4 * 86_400 });
  const count = launches.length;
  assert.equal(await control.ensureEndsAt(T0 + 5 * DAY), true);
  assert.equal(launches.length, count);
  assert.equal(await control.ensureEndsAt(T0 + 6 * DAY), true);
  assert.equal(launches.length, count + 1);
  await proc.close();
});

test("an ending that is past, fractional or beyond the server's bound boots nothing", async () => {
  const { host, launches } = fakeHost();
  const proc = await launchVanaClockProcess("/fake/boot.mts", T0, host);
  const control = grantLifetimeBoot(proc);
  assert.equal(await control.ensureEndsAt(T0), false);
  assert.equal(await control.ensureEndsAt(T0 - DAY), false);
  assert.equal(await control.ensureEndsAt(T0 + 1500), false);
  assert.equal(await control.ensureEndsAt(T0 + 101 * 365 * DAY), false);
  assert.equal(launches.length, 1);
  await proc.close();
});

test("a later restart keeps the lifetime an earlier one set", async () => {
  const { host, launches } = fakeHost();
  const proc = await launchVanaClockProcess("/fake/boot.mts", T0, host);
  await grantLifetimeBoot(proc).ensureEndsAt(T0 + 2 * DAY);
  await proc.restart();
  assert.deepEqual(launches.at(-1), { grantLifetimeSeconds: 2 * 86_400 });
  await proc.close();
});
