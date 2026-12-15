// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import type { ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { launchVanaClockProcess } from "../src/vana-ps-clock-process.ts";
import { startRecordingProxy } from "../src/vana-ps-recording-proxy.ts";

type ClockHost = NonNullable<Parameters<typeof launchVanaClockProcess>[1]>;

function inertHost(origin: string | ((launch: number) => string) = "http://127.0.0.1:45678", token: (launch: number) => string = () => "inert") {
  let launches = 0;
  const events: string[] = [];
  let seq = 0;
  const host: ClockHost = {
    startProxy: (upstream) => startRecordingProxy(upstream),
    temp: async () => `/synthetic-clock-${++seq}`,
    remove: async (dir) => {
      events.push(`remove:${dir}`);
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
  return { host, events };
}

test("each open owns independent state, and teardown waits for the owned process", async () => {
  const { host, events } = inertHost();
  const first = await launchVanaClockProcess("/synthetic/boot.mts", host);
  const second = await launchVanaClockProcess("/synthetic/boot.mts", host);
  assert.deepEqual(events, ["launch:/synthetic-clock-1", "launch:/synthetic-clock-2"]);
  assert.notEqual(first.baseUrl, second.baseUrl);

  await Promise.all([first.close(), first.close()]);
  assert.deepEqual(events.slice(-2), ["kill:SIGTERM:/synthetic-clock-1", "remove:/synthetic-clock-1"]);
  await assert.rejects(first.restart(), /closed/u);
  await second.close();
  assert.deepEqual(events.slice(-2), ["kill:SIGTERM:/synthetic-clock-2", "remove:/synthetic-clock-2"]);
});

test("untrusted IPC origin is not exposed, and startup failure cleans the child", async () => {
  const { host, events } = inertHost("https://example.invalid");
  await assert.rejects(
    launchVanaClockProcess("/synthetic/boot.mts", host),
    /loopback readiness/u,
  );
  assert.deepEqual(events.slice(-2), ["kill:SIGTERM:/synthetic-clock-1", "remove:/synthetic-clock-1"]);
});

test("launching a disposable process does not write a clock file", async () => {
  const state = await mkdtemp(join(tmpdir(), "pdpp-vana-real-clock-test-"));
  const { host } = inertHost();
  try {
    const proc = await launchVanaClockProcess("/synthetic/boot.mts", { ...host, temp: async () => state });
    try {
      assert.deepEqual(await readdir(state), []);
    } finally {
      await proc.close();
    }
  } finally {
    await rm(state, { recursive: true, force: true });
  }
});

test("a restart stops the process and starts a new one on the same state directory", async () => {
  const { host, events } = inertHost();
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", host);
  await proc.restart();
  // The first process was stopped before the second launched, both on the one state directory.
  assert.deepEqual(events, [
    "launch:/synthetic-clock-1",
    "kill:SIGTERM:/synthetic-clock-1",
    "launch:/synthetic-clock-1",
  ]);
  await proc.close();
  assert.deepEqual(events.slice(-2), ["kill:SIGTERM:/synthetic-clock-1", "remove:/synthetic-clock-1"]);
});

test("a restart gives the launcher a one-boot lifetime override and a default restart drops it", async () => {
  const inert = inertHost();
  const overrides: Array<string | undefined> = [];
  const host: ClockHost = {
    ...inert.host,
    launch: (boot, dir, origin, env) => {
      overrides.push(env.PDPP_CLOCK_GRANT_LIFETIME_SECONDS);
      return inert.host.launch(boot, dir, origin, env);
    },
  };
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", host);
  try {
    await proc.restart(undefined, { grantLifetimeSeconds: 20 });
    assert.equal(proc.grantLifetimeSeconds, 20);
    await proc.restart();
    assert.equal(proc.grantLifetimeSeconds, undefined);
    assert.deepEqual(overrides, [undefined, "20", undefined]);
  } finally {
    await proc.close();
  }
});

test("a restart that comes back at another address closes the fixture", async () => {
  const { host } = inertHost((launch) => (launch === 1 ? "http://127.0.0.1:45678" : "http://127.0.0.1:45679"));
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", host);
  await assert.rejects(proc.restart(), /did not keep its address/u);
  await assert.rejects(proc.restart(), /closed/u);
  await proc.close();
});

test("a restart callback runs with no flag set, and its failure closes the fixture", async () => {
  const previous = process.env.VANA_TEST_HOOKS;
  const { createServer } = await import("node:http");
  const upstream = createServer((_req, res) => { res.end("product"); });
  await new Promise<void>((ok) => upstream.listen(0, "127.0.0.1", ok));
  try {
    delete process.env.VANA_TEST_HOOKS;
    const port = (upstream.address() as import("node:net").AddressInfo).port;
    const { host, events } = inertHost(`http://127.0.0.1:${port}`);
    const proc = await launchVanaClockProcess("/synthetic/boot.mts", host);
    try {
      let ran = false;
      await proc.restart(async () => { ran = true; });
      assert.equal(ran, true);
      assert.equal(await (await fetch(`${proc.baseUrl}/before`)).text(), "product");

      const copyError = new Error("torn copy");
      await assert.rejects(proc.restart(async () => { throw copyError; }), (error) => error === copyError);
      await assert.rejects(proc.restart(), /closed/u);
      assert.equal(events.filter((event) => event.startsWith("launch:")).length, 2);
      await assert.rejects(fetch(`${proc.baseUrl}/after`, { signal: AbortSignal.timeout(1000) }));
      const unanswered = proc.proxy.exchanges().find((exchange) => exchange.path === "/after");
      assert.ok(unanswered);
      assert.equal(unanswered.forwardedAt, undefined);
      assert.equal(unanswered.status, undefined);
    } finally {
      await proc.close();
    }
    assert.deepEqual(events, [
      "launch:/synthetic-clock-1",
      "kill:SIGTERM:/synthetic-clock-1",
      "launch:/synthetic-clock-1",
      "kill:SIGTERM:/synthetic-clock-1",
      "remove:/synthetic-clock-1",
    ]);
  } finally {
    if (previous === undefined) delete process.env.VANA_TEST_HOOKS;
    else process.env.VANA_TEST_HOOKS = previous;
    await new Promise<void>((ok) => { upstream.closeAllConnections(); upstream.close(() => ok()); });
  }
});

test("after a restart the process reports the new boot credential", async () => {
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", inertHost(undefined, (launch) => `boot-${launch}`).host);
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
    launch: (boot, dir, origin, env) => { bootedWith = origin; return inert.host.launch(boot, dir, origin, env); },
  };
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", host);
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
    launch: (boot, dir, origin, env) => { bootedWith.push(origin); return inert.host.launch(boot, dir, origin, env); },
  };
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", host);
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

test("the run's owner key reaches the fixture's boot, and without one the boot gets none", async () => {
  const envs: NodeJS.ProcessEnv[] = [];
  const { host } = inertHost();
  const launch = host.launch;
  const watching: ClockHost = { ...host, launch: (boot, dir, origin, env) => (envs.push(env), launch(boot, dir, origin, env)) };
  const keyed = await launchVanaClockProcess("/synthetic/boot.mts", watching, { ownerKey: "0xrun-owner" });
  await keyed.restart();
  const plain = await launchVanaClockProcess("/synthetic/boot.mts", watching);
  assert.deepEqual(envs.map((env) => env.PDPP_CLOCK_OWNER_KEY), ["0xrun-owner", "0xrun-owner", undefined]);
  await Promise.all([keyed.close(), plain.close()]);
});

test("a launch's confidential client secret reaches every boot of that server, and no other launch gets one", async () => {
  const envs: NodeJS.ProcessEnv[] = [];
  const { host } = inertHost();
  const launch = host.launch;
  const watching: ClockHost = { ...host, launch: (boot, dir, origin, env) => (envs.push(env), launch(boot, dir, origin, env)) };
  const confidential = await launchVanaClockProcess("/synthetic/boot.mts", watching, { confidentialClientSecret: "inert-secret" });
  await confidential.restart();
  const plain = await launchVanaClockProcess("/synthetic/boot.mts", watching);
  assert.deepEqual(envs.map((env) => env.PDPP_VANA_CONFIDENTIAL_CLIENT_SECRET), ["inert-secret", "inert-secret", undefined]);
  await Promise.all([confidential.close(), plain.close()]);
});

test("a launch that asks for a short access-token lifetime hands it to every boot, and no other launch gets one", async () => {
  const envs: NodeJS.ProcessEnv[] = [];
  const { host } = inertHost();
  const launch = host.launch;
  const watching: ClockHost = { ...host, launch: (boot, dir, origin, env) => (envs.push(env), launch(boot, dir, origin, env)) };
  const short = await launchVanaClockProcess("/synthetic/boot.mts", watching, { accessTokenSeconds: 120 });
  await short.restart();
  const plain = await launchVanaClockProcess("/synthetic/boot.mts", watching);
  assert.deepEqual(envs.map((env) => env.PDPP_CLOCK_ACCESS_TOKEN_SECONDS), ["120", "120", undefined]);
  await Promise.all([short.close(), plain.close()]);
});

test("a launch that names admitted client hosts hands them to every boot, and no other launch gets any", async () => {
  const envs: NodeJS.ProcessEnv[] = [];
  const { host } = inertHost();
  const launch = host.launch;
  const watching: ClockHost = { ...host, launch: (boot, dir, origin, env) => (envs.push(env), launch(boot, dir, origin, env)) };
  const admitting = await launchVanaClockProcess("/synthetic/boot.mts", watching, { urlHostedClientHosts: ["documents.example", "other.example"] });
  await admitting.restart();
  const plain = await launchVanaClockProcess("/synthetic/boot.mts", watching);
  assert.deepEqual(envs.map((env) => env.PDPP_CLOCK_URL_HOSTED_CLIENT_HOSTS), ["documents.example,other.example", "documents.example,other.example", undefined]);
  await Promise.all([admitting.close(), plain.close()]);
});

test("a restart can load the clock shim into the server process for one boot, and nothing else carries it", async () => {
  const inert = inertHost();
  const envs: Array<Pick<NodeJS.ProcessEnv, "LD_PRELOAD" | "FAKETIME" | "FAKETIME_DONT_FAKE_MONOTONIC">> = [];
  const host: ClockHost = {
    ...inert.host,
    launch: (boot, dir, origin, env) => {
      envs.push({ LD_PRELOAD: env.LD_PRELOAD, FAKETIME: env.FAKETIME, FAKETIME_DONT_FAKE_MONOTONIC: env.FAKETIME_DONT_FAKE_MONOTONIC });
      return inert.host.launch(boot, dir, origin, env);
    },
  };
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", host);
  try {
    await proc.restart(undefined, { wallClockOffsetSeconds: -3600 });
    await proc.restart();
    assert.equal(envs[0]?.LD_PRELOAD, undefined);
    assert.deepEqual(envs[1], {
      LD_PRELOAD: "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1",
      FAKETIME: "-3600s",
      FAKETIME_DONT_FAKE_MONOTONIC: "1",
    });
    assert.deepEqual(envs[2], { LD_PRELOAD: undefined, FAKETIME: undefined, FAKETIME_DONT_FAKE_MONOTONIC: undefined });
  } finally {
    await proc.close();
  }
});

test("a server that exits before it is ready names its exit status and its last output", async () => {
  const { host } = inertHost();
  const refusing: ClockHost = {
    ...host,
    launch: () => {
      const stderr = new EventEmitter();
      const process = Object.assign(new EventEmitter(), {
        stdout: null,
        stderr: Object.assign(stderr, { setEncoding: () => stderr }),
        kill: () => true,
      });
      queueMicrotask(() => {
        stderr.emit("data", "Error: listen EADDRINUSE: address already in use 127.0.0.1:41234\n");
        process.emit("close", 1, null);
      });
      return process as unknown as ChildProcess;
    },
  };
  await assert.rejects(launchVanaClockProcess("/synthetic/boot.mts", refusing), (error: Error) => {
    assert.match(error.message, /^The disposable clock server exited before it was ready \(exit 1, signal none\); its last output:\n/u);
    assert.match(error.message, /EADDRINUSE/u);
    return true;
  });
});

test("a launch that names a read budget gives it to every boot of that server, and a launch that names none gives none", async () => {
  const seen: Array<{ burst: string | undefined; perSecond: string | undefined }> = [];
  const make = () => {
    const inert = inertHost();
    const host: ClockHost = {
      ...inert.host,
      launch: (boot, dir, origin, env) => {
        seen.push({ burst: env.PDPP_CLOCK_RECORD_READ_BURST, perSecond: env.PDPP_CLOCK_RECORD_READ_PER_SECOND });
        return inert.host.launch(boot, dir, origin, env);
      },
    };
    return host;
  };
  const limited = await launchVanaClockProcess("/synthetic/boot.mts", make(), { recordReadRate: { burstRequests: 20, requestsPerSecond: 5 } });
  try {
    await limited.restart();
  } finally {
    await limited.close();
  }
  const plain = await launchVanaClockProcess("/synthetic/boot.mts", make());
  await plain.close();
  assert.deepEqual(seen, [
    { burst: "20", perSecond: "5" },
    { burst: "20", perSecond: "5" },
    { burst: undefined, perSecond: undefined },
  ]);
});
