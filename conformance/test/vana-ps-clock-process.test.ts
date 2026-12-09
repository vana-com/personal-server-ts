// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import type { ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import { join } from "node:path";
import test from "node:test";
import { launchVanaClockProcess } from "../src/vana-ps-clock-process.ts";
import { startRecordingProxy } from "../src/vana-ps-recording-proxy.ts";

type ClockHost = NonNullable<Parameters<typeof launchVanaClockProcess>[2]>;

function inertHost(origin: string | ((launch: number) => string) = "http://127.0.0.1:45678", token: (launch: number) => string = () => "inert") {
  let launches = 0;
  const files = new Map<string, string>();
  const events: string[] = [];
  let seq = 0;
  const host: ClockHost = {
    startProxy: (upstream) => startRecordingProxy(upstream),
    temp: (async () => `/synthetic-clock-${++seq}`) as unknown as ClockHost["temp"],
    read: async (name) => files.get(name) ?? "",
    write: async (name, value) => {
      assert.equal(files.has(name), false);
      files.set(name, value);
    },
    move: async (from, to) => {
      assert.ok(files.has(from));
      files.set(to, files.get(from)!);
      files.delete(from);
    },
    remove: async (dir) => {
      events.push(`remove:${dir}`);
      for (const file of files.keys()) if (file.startsWith(`${dir}/`)) files.delete(file);
    },
    launch: (_boot, dir) => {
      events.push(`launch:${dir}`);
      launches += 1;
      const baseUrl = typeof origin === "function" ? origin(launches) : origin;
      const process = new EventEmitter();
      queueMicrotask(() =>
        process.emit("message", {
          ready: true,
          baseUrl,
          clientId: "synthetic-client",
          ownerBootstrapToken: token(launches),
          redirectUri: "https://example.invalid/callback",
          sourceId: "https://example.invalid/synthetic-source",
        }),
      );
      return Object.assign(process, {
        kill: (signal: string) => {
          events.push(`kill:${signal}:${dir}`);
          queueMicrotask(() => process.emit("close", 0, null));
          return true;
        },
      }) as unknown as ChildProcess;
    },
  };
  return { host, events, files };
}

test("each open owns an independent clock, and teardown waits for the owned process", async () => {
  const { host, events, files } = inertHost();
  const start = Date.UTC(2026, 6, 1);
  const main = "/inert-main/clock.ms";
  files.set(main, "111\n");
  const first = await launchVanaClockProcess("/synthetic/boot.mts", start, host);
  const second = await launchVanaClockProcess("/synthetic/boot.mts", start + 1, host);
  const firstClock = join("/synthetic-clock-1", "clock.ms");
  const secondClock = join("/synthetic-clock-2", "clock.ms");
  assert.equal(files.get(firstClock), `${start}\n`);

  // An inert responder samples the file as the launcher boot script does.
  const syntheticExpiry = Number(files.get(firstClock)) + 3000;
  assert.equal(syntheticExpiry, start + 3000);
  await first.advanceTo(start + 3001);
  assert.ok(Number(files.get(firstClock)) > syntheticExpiry);
  assert.equal(first.now(), start + 3001);
  assert.equal(files.get(secondClock), `${start + 1}\n`);
  assert.equal(files.get(main), "111\n");
  assert.equal(files.has(`${firstClock}.next`), false);

  await Promise.all([first.close(), first.close()]);
  assert.deepEqual(events.slice(-2), ["kill:SIGTERM:/synthetic-clock-1", "remove:/synthetic-clock-1"]);
  assert.equal(files.has(firstClock), false);
  await assert.rejects(first.advanceTo(start), /closed/u);
  await second.close();
  assert.deepEqual([...files.keys()], [main]);
});

test("untrusted IPC origin is not exposed, and startup failure cleans the child", async () => {
  const { host, events, files } = inertHost("https://example.invalid");
  await assert.rejects(
    launchVanaClockProcess("/synthetic/boot.mts", 0, host),
    /loopback readiness/u,
  );
  assert.deepEqual(events.slice(-2), ["kill:SIGTERM:/synthetic-clock-1", "remove:/synthetic-clock-1"]);
  assert.equal(files.size, 0);
});

test("a non-finite time is rejected before creating state", async () => {
  const { host, files, events } = inertHost();
  await assert.rejects(launchVanaClockProcess("/synthetic/boot.mts", Number.NaN, host), /finite/u);
  assert.equal(files.size, 0);
  assert.deepEqual(events, []);
});

test("a restart stops the process and starts a new one on the same state directory and clock", async () => {
  const { host, events, files } = inertHost();
  const start = Date.UTC(2026, 6, 1);
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", start, host);
  await proc.advanceTo(start + 5000);
  await proc.restart();
  // The first process was stopped before the second launched, both on the one state directory.
  assert.deepEqual(events, [
    "launch:/synthetic-clock-1",
    "kill:SIGTERM:/synthetic-clock-1",
    "launch:/synthetic-clock-1",
  ]);
  assert.equal(files.get(join("/synthetic-clock-1", "clock.ms")), `${start + 5000}\n`);
  // The fixture is still open: the clock moves and the process closes once.
  await proc.advanceTo(start + 6000);
  await proc.close();
  assert.deepEqual(events.slice(-2), ["kill:SIGTERM:/synthetic-clock-1", "remove:/synthetic-clock-1"]);
});

test("a restart that comes back at another address closes the fixture", async () => {
  const { host } = inertHost((launch) => (launch === 1 ? "http://127.0.0.1:45678" : "http://127.0.0.1:45679"));
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", 0, host);
  await assert.rejects(proc.restart(), /did not keep its address/u);
  await assert.rejects(proc.advanceTo(1), /closed/u);
  await proc.close();
});

test("a restart callback runs with no flag set, and its failure closes the fixture", async () => {
  const previous = process.env.VANA_TEST_HOOKS;
  try {
    delete process.env.VANA_TEST_HOOKS;
    let ran = false;
    const proc = await launchVanaClockProcess("/synthetic/boot.mts", 0, inertHost().host);
    await proc.restart(async () => { ran = true; });
    assert.equal(ran, true);
    await assert.rejects(proc.restart(async () => { throw new Error("torn copy"); }), /torn copy/u);
    await assert.rejects(proc.advanceTo(1), /closed/u);
    await proc.close();
  } finally {
    if (previous !== undefined) process.env.VANA_TEST_HOOKS = previous;
  }
});

test("after a restart the process reports the new boot credential", async () => {
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", 0, inertHost(undefined, (launch) => `boot-${launch}`).host);
  assert.equal(proc.ownerBootstrapToken, "boot-1");
  await proc.restart();
  assert.equal(proc.ownerBootstrapToken, "boot-2");
  await proc.close();
});

test("the server is booted with the proxy's origin, and callers reach it through the proxy", async () => {
  const { createServer } = await import("node:http");
  const upstream = createServer((_req, res) => { res.writeHead(200, { "content-type": "text/plain" }); res.end("product"); });
  await new Promise<void>((ok) => upstream.listen(0, "127.0.0.1", ok));
  const port = (upstream.address() as import("node:net").AddressInfo).port;
  const inert = inertHost(`http://127.0.0.1:${port}`);
  let bootedWith = "";
  const host: ClockHost = {
    ...inert.host,
    launch: (boot, dir, origin) => { bootedWith = origin; return inert.host.launch(boot, dir, origin); },
  };
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", Date.UTC(2026, 6, 1), host);
  try {
    assert.equal(proc.baseUrl, proc.proxy.url);
    assert.equal(bootedWith, proc.proxy.url);
    assert.notEqual(proc.baseUrl, `http://127.0.0.1:${port}`);
    const answer = await fetch(`${proc.baseUrl}/x`);
    assert.equal(await answer.text(), "product");
    assert.equal(proc.proxy.exchanges().length, 1);
  } finally {
    await proc.close();
    await new Promise<void>((ok) => { upstream.closeAllConnections(); upstream.close(() => ok()); });
  }
});

test("a restart boots the new process with the same proxy origin, and the proxy keeps forwarding to it", async () => {
  const { createServer } = await import("node:http");
  // One address, a per-boot answer: the test can tell which process answered.
  let boot = 1;
  const upstream = createServer((_req, res) => { res.writeHead(200, { "content-type": "text/plain" }); res.end(`product-${boot}`); });
  await new Promise<void>((ok) => upstream.listen(0, "127.0.0.1", ok));
  const port = (upstream.address() as import("node:net").AddressInfo).port;
  const inert = inertHost(`http://127.0.0.1:${port}`);
  const bootedWith: string[] = [];
  const host: ClockHost = {
    ...inert.host,
    launch: (boot, dir, origin) => { bootedWith.push(origin); return inert.host.launch(boot, dir, origin); },
  };
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", Date.UTC(2026, 6, 1), host);
  try {
    const front = proc.baseUrl;
    assert.equal(await (await fetch(`${proc.baseUrl}/x`)).text(), "product-1");
    // A request held before the restart is not answered by the restarted process.
    const hold = proc.proxy.hold((r) => r.path === "/across");
    const across = fetch(`${proc.baseUrl}/across`);
    assert.equal(await hold.started, true);
    await proc.restart(async () => { boot = 2; });
    await hold.release();
    await assert.rejects(across);
    assert.deepEqual(bootedWith, [proc.proxy.url, proc.proxy.url]);
    assert.equal(proc.baseUrl, front);
    const answer = await fetch(`${proc.baseUrl}/x`);
    assert.equal(await answer.text(), "product-2");
    const exchanges = proc.proxy.exchanges();
    assert.equal(exchanges.find((e) => e.path === "/across")?.status, undefined);
    assert.equal(exchanges.at(-1)?.generation, 1);
  } finally {
    await proc.close();
    await new Promise<void>((ok) => { upstream.closeAllConnections(); upstream.close(() => ok()); });
  }
});
