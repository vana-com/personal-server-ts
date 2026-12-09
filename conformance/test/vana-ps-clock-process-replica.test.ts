// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Process bookkeeping of the stale-replica fixture, against inert children and real loopback upstreams.

import assert from "node:assert/strict";
import type { ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { launchVanaClockProcess } from "../src/vana-ps-clock-process.ts";
import { startRecordingProxy } from "../src/vana-ps-recording-proxy.ts";

type ClockHost = NonNullable<Parameters<typeof launchVanaClockProcess>[2]>;

interface Child extends EventEmitter { pid: number; dir: string; origin: string; killed: string[] }

/** Each launch gets its own real upstream, so the proxy's forwarding is observable. */
async function world(options: { stubborn?: (launch: number) => boolean } = {}) {
  const files = new Map<string, string>();
  const launches: { dir: string; origin: string; extra: unknown; child: Child; token: string }[] = [];
  const servers: Server[] = [];
  const copies: [string, string][] = [];
  let seq = 0;
  const host: { -readonly [K in keyof ClockHost]: ClockHost[K] } = {
    startProxy: (upstream) => startRecordingProxy(upstream),
    temp: (async () => `/synthetic-${++seq}`) as unknown as ClockHost["temp"],
    read: async (name) => files.get(name) ?? "",
    write: async (name, value) => { files.set(name, value); },
    move: async (from, to) => { files.set(to, files.get(from)!); files.delete(from); },
    remove: async (dir) => { for (const file of [...files.keys()]) if (file.startsWith(`${dir}/`)) files.delete(file); },
    copy: async (from, to) => { copies.push([from, to]); },
    launch: (_boot, dir, origin, extra) => {
      const index = launches.length;
      const child = new EventEmitter() as Child;
      Object.assign(child, { pid: 1000 + index, dir, origin, killed: [] });
      const server = createServer((_req, res) => { res.writeHead(200); res.end(`from-${index}`); });
      servers.push(server);
      const token = `token-${index}`;
      launches.push({ dir, origin, extra, child, token });
      void new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok)).then(() => {
        child.emit("message", {
          ready: true,
          baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
          // A restart on the same state keeps the client the declaration registered; the kit refuses a restart that does not.
          clientId: "client",
          ownerBootstrapToken: token,
          redirectUri: "https://example.invalid/callback",
          sourceId: "https://example.invalid/source",
        });
      });
      return Object.assign(child, {
        kill: (signal: string) => {
          child.killed.push(signal);
          if (options.stubborn?.(index) && signal !== "SIGKILL") return true;
          if (options.stubborn?.(index) && child.killed.length < 3) return true;
          server.closeAllConnections();
          server.close();
          queueMicrotask(() => child.emit("close", 0, null));
          return true;
        },
      }) as unknown as ChildProcess;
    },
  };
  const die = (index: number) => { servers[index]?.closeAllConnections(); servers[index]?.close(); launches[index]!.child.emit("close", 1, null); };
  return { host, launches, files, copies, die };
}

const T0 = Date.UTC(2026, 6, 1);

test("the replica publishes its own origin, never the proxy's, and its answers are attributed to it", async () => {
  const w = await world();
  const proc = await launchVanaClockProcess("/b.mts", T0, w.host);
  const replica = await proc.freezeReplica();
  // Boot 0 original (proxy origin), boot 1 original again (proxy origin), boot 2 the replica (its own origin).
  assert.equal(w.launches[0]!.origin, proc.proxy.url);
  assert.equal(w.launches[1]!.origin, proc.proxy.url);
  assert.equal(w.launches[2]!.origin, "");
  assert.ok(replica.endpoint.startsWith("http://127.0.0.1:"));
  assert.notEqual(new URL(replica.endpoint).origin, proc.proxy.url);
  assert.equal(replica.instanceId.startsWith("pid:1002@http://127.0.0.1:"), true);
  assert.deepEqual(w.copies.length, 1);
  await proc.close();
});

test("serving() names the instance only when a probe through the proxy was forwarded to its own origin", async () => {
  const w = await world();
  const proc = await launchVanaClockProcess("/b.mts", T0, w.host);
  const first = await proc.serving();
  assert.match(first, /^pid:1000@http:\/\/127\.0\.0\.1:\d+$/u);
  const replica = await proc.freezeReplica();
  const original = await proc.serving();
  assert.notEqual(original, first);
  assert.notEqual(original, replica.instanceId);
  await replica.takeOver();
  assert.equal(await proc.serving(), replica.instanceId);
  // The probe was recorded as forwarded to the replica's origin.
  const last = proc.proxy.exchanges().at(-1)!;
  assert.equal(last.servedBy, new URL(replica.endpoint).origin);
  await proc.close();
});

test("a spontaneous exit of the serving process leaves no instance name and no clock advance", async () => {
  const w = await world();
  const proc = await launchVanaClockProcess("/b.mts", T0, w.host);
  w.die(0);
  assert.equal(await proc.serving(), "");
  await assert.rejects(proc.advanceTo(T0 + 1), /not running/u);
  assert.equal(proc.now(), T0);
  await proc.restart();
  assert.match(await proc.serving(), /^pid:1001@/u);
  await proc.advanceTo(T0 + 1);
  await proc.close();
});

test("a stop that is not confirmed keeps the process tracked, and the clock write still reaches it", async () => {
  const w = await world({ stubborn: (index) => index === 0 });
  const proc = await launchVanaClockProcess("/b.mts", T0, w.host);
  // The first child ignores SIGTERM and the first SIGKILL; the stop gives up within its bounds.
  await assert.rejects(proc.restart(), /could not be stopped/u);
  assert.equal(w.launches.length, 1);
  await proc.advanceTo(T0 + 5);
  assert.equal(w.files.get("/synthetic-1/clock.ms"), `${T0 + 5}\n`);
  await proc.close();
});

test("a boot that fails its readiness receipt is stopped before the error is thrown", async () => {
  const w = await world();
  const original = w.host.launch;
  w.host.launch = (boot, dir, origin, extra) => {
    const child = original(boot, dir, origin, extra);
    // Replace the receipt of the second launch with a bad one by emitting first.
    if (w.launches.length === 2) queueMicrotask(() => child.emit("message", { ready: true, baseUrl: "https://example.invalid" }));
    return child;
  };
  const proc = await launchVanaClockProcess("/b.mts", T0, w.host);
  await assert.rejects(proc.restart(), /loopback readiness/u);
  assert.deepEqual(w.launches[1]!.child.killed, ["SIGTERM"]);
  await proc.close();
});

test("Ready fields follow the serving process after a restart and a takeover", async () => {
  const w = await world();
  const proc = await launchVanaClockProcess("/b.mts", T0, w.host);
  assert.equal(proc.ownerBootstrapToken, "token-0");
  await proc.restart();
  assert.equal(proc.ownerBootstrapToken, "token-1");
  assert.equal(proc.clientId, "client");
  const replica = await proc.freezeReplica();
  assert.equal(proc.ownerBootstrapToken, "token-2"); // the original, started again; the replica is launch 3
  await replica.takeOver();
  assert.equal(proc.ownerBootstrapToken, "token-3");
  assert.equal(proc.baseUrl, proc.proxy.url);
  await proc.close();
});

test("takeOver is refused after the replica restarted, exited, or the fixture closed", async () => {
  const w = await world();
  const proc = await launchVanaClockProcess("/b.mts", T0, w.host);
  const gone = await proc.freezeReplica();
  w.die(2);
  await assert.rejects(gone.takeOver(), /no longer the live replica/u);
  await proc.close();
  await assert.rejects(gone.takeOver(), /closed/u);

  const again = await world();
  const second = await launchVanaClockProcess("/b.mts", T0, again.host);
  const replica = await second.freezeReplica();
  await replica.takeOver();
  await second.restart(); // restarts the replica; the closure names the old replica object
  await assert.rejects(replica.takeOver(), /no longer the live replica/u);
  await second.close();
});

test("a variant is passed as launch configuration and the process object claims nothing from it", async () => {
  const w = await world();
  const proc = await launchVanaClockProcess("/b.mts", T0, w.host, { variant: "no-consent-time" });
  assert.equal((w.launches[0]!.extra as { variant?: string }).variant, "no-consent-time");
  assert.equal("variant" in proc, false);
  await proc.close();
});

test("advanceTo moves every clock together or reports no decision", async () => {
  const w = await world();
  const proc = await launchVanaClockProcess("/b.mts", T0, w.host);
  await proc.freezeReplica();
  const move = w.host.move;
  let moves = 0;
  w.host.move = async (from: string, to: string) => {
    if (++moves === 2) throw new Error("rename failed");
    await move(from, to);
  };
  await assert.rejects(proc.advanceTo(T0 + 9), /rename failed/u);
  assert.equal(proc.now(), T0);
  await assert.rejects(proc.advanceTo(T0 + 10), /different times/u);
  await proc.close();
});
