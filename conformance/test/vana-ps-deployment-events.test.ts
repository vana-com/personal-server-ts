// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import type { ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  crashAfterRevocationMembers,
  evidenceWriteFaultMember,
  historyLossMembers,
  LIFECYCLE_ABSENT,
  type MountTools,
} from "../src/vana-ps-deployment-events.ts";
import { launchVanaClockProcess } from "../src/vana-ps-clock-process.ts";
import { startRecordingProxy, type RecordingProxy } from "../src/vana-ps-recording-proxy.ts";
import { stoppedWith } from "./stops.ts";

/** A product stand-in that answers every request with the given status. */
async function upstream(status: () => number): Promise<{ server: Server; url: string; seen: string[] }> {
  const seen: string[] = [];
  const server = createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    req.resume();
    req.on("end", () => {
      res.writeHead(status(), { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  return { server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen };
}

async function front(status: () => number = () => 200) {
  const product = await upstream(status);
  const proxy = await startRecordingProxy(product.url);
  return {
    proxy,
    seen: product.seen,
    close: async () => {
      await proxy.close();
      await new Promise((ok) => product.server.close(ok));
    },
  };
}

const post = (proxy: RecordingProxy, path: string) => fetch(`${proxy.url}${path}`, { method: "POST", body: "x" });
const revoke = (proxy: RecordingProxy, token: string) =>
  fetch(`${proxy.url}/pdpp/v1/token/revoke`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ token, client_id: "client" }).toString(),
  });

test("an after-answer hook runs once the product has answered, before the caller sees the answer", async () => {
  const f = await front();
  try {
    const order: string[] = [];
    const armed = f.proxy.afterNextAnswer(
      () => true,
      async ({ status }) => {
        order.push(`hook:${status}:upstream-saw-${f.seen.length}`);
        return "relay";
      },
    );
    const answer = await post(f.proxy, "/a");
    order.push(`caller:${answer.status}`);
    assert.deepEqual(order, ["hook:200:upstream-saw-1", "caller:200"]);
    assert.equal(await armed.done, true);
    // One-shot: the next request is not held back by it.
    assert.equal((await post(f.proxy, "/b")).status, 200);
  } finally {
    await f.close();
  }
});

test("a dropped answer reaches the caller as no response at all", async () => {
  const f = await front();
  try {
    f.proxy.afterNextAnswer(() => true, async () => "drop");
    await assert.rejects(post(f.proxy, "/a"));
    assert.equal(f.seen.length, 1);
  } finally {
    await f.close();
  }
});

test("the hook belongs to the next request that matches, not to an earlier one that does not", async () => {
  const f = await front();
  try {
    let ran = 0;
    const armed = f.proxy.afterNextAnswer(
      (request) => request.path === "/wanted",
      async () => {
        ran += 1;
        return "relay";
      },
    );
    await fetch(`${f.proxy.url}/other`);
    assert.equal(ran, 0);
    await post(f.proxy, "/wanted");
    assert.equal(ran, 1);
    assert.equal(await armed.done, true);
  } finally {
    await f.close();
  }
});

test("a disarmed or abandoned hook settles as not run", async () => {
  const f = await front();
  const armed = f.proxy.afterNextAnswer(() => true, async () => "relay");
  armed.disarm();
  assert.equal(await armed.done, false);
  const left = f.proxy.afterNextAnswer(() => true, async () => "relay");
  await f.close();
  assert.equal(await left.done, false);
});

function crashingProcess(proxy: RecordingProxy) {
  const events: string[] = [];
  return {
    events,
    process: {
      proxy,
      stateDir: "/synthetic-state",
      onClose: () => undefined,
      crash: async () => {
        events.push("crash");
      },
      restart: async () => {
        events.push("restart");
      },
    },
  };
}

test("the revocation crash kills the process after the product acknowledged, and the case sees no response", async () => {
  const f = await front();
  try {
    const { process, events } = crashingProcess(f.proxy);
    const members = crashAfterRevocationMembers(process);
    await members.crashAfterRetainingRevocation!();
    // Other routes pass through while the crash waits for a revocation.
    assert.equal((await post(f.proxy, "/pdpp/v1/authorize")).status, 200);
    assert.deepEqual(events, []);
    await assert.rejects(post(f.proxy, "/pdpp/v1/token/revoke"));
    // The product did receive and answer the revocation: the crash came after, not instead of, its answer.
    assert.equal(f.seen.at(-1), "POST /pdpp/v1/token/revoke");
    assert.deepEqual(events, ["crash"]);
    await members.restartAfterRevocationCrash!();
    assert.deepEqual(events, ["crash", "restart"]);
  } finally {
    await f.close();
  }
});

test("a refused revocation is no acknowledged revocation: nothing crashes and the restart is refused", async () => {
  const f = await front(() => 503);
  try {
    const { process, events } = crashingProcess(f.proxy);
    const members = crashAfterRevocationMembers(process);
    await members.crashAfterRetainingRevocation!();
    assert.equal((await post(f.proxy, "/pdpp/v1/token/revoke")).status, 503);
    assert.deepEqual(events, []);
    await assert.rejects(members.restartAfterRevocationCrash!(), /did not happen/u);
    assert.deepEqual(events, []);
  } finally {
    await f.close();
  }
});

test("the in-request crash forwards the revocation unchanged and kills the process the chosen time after it", async () => {
  const f = await front();
  try {
    const { process, events } = crashingProcess(f.proxy);
    let sending: string | undefined;
    const members = crashAfterRevocationMembers(process, () => sending);
    await members.crashDuringRevocation(20);
    // Other routes, and a revocation of another token than the fixture's, pass through unheld and kill nothing.
    assert.equal((await post(f.proxy, "/pdpp/v1/authorize")).status, 200);
    sending = "fixture-token";
    assert.equal((await revoke(f.proxy, "stray-token")).status, 200);
    assert.deepEqual(events, []);
    // This product answers at once, before the kill, so its own answer reaches the caller.
    assert.equal((await revoke(f.proxy, "fixture-token")).status, 200);
    assert.equal(f.seen.at(-1), "POST /pdpp/v1/token/revoke");
    // The restart waits for the kill, then starts the process again.
    await members.restartAfterRevocationCrash!();
    assert.deepEqual(events, ["crash", "restart"]);
  } finally {
    await f.close();
  }
});

test("arming the after-answer crash withdraws an unused in-request hold, so one revocation meets one crash", async () => {
  const f = await front();
  try {
    const { process, events } = crashingProcess(f.proxy);
    const members = crashAfterRevocationMembers(process);
    await members.crashDuringRevocation(0);
    await members.crashAfterRetainingRevocation!();
    // The revocation passes unheld to the product; only the after-answer crash acts on it.
    await assert.rejects(post(f.proxy, "/pdpp/v1/token/revoke"));
    assert.deepEqual(events, ["crash"]);
    await members.restartAfterRevocationCrash!();
    assert.deepEqual(events, ["crash", "restart"]);
  } finally {
    await f.close();
  }
});

test("an in-request crash with no revocation kills nothing and the restart is refused", async () => {
  const f = await front();
  try {
    const { process, events } = crashingProcess(f.proxy);
    const members = crashAfterRevocationMembers(process);
    await members.crashDuringRevocation(0);
    await f.proxy.close();
    await assert.rejects(members.restartAfterRevocationCrash!(), /did not happen/u);
    assert.deepEqual(events, []);
  } finally {
    await f.close();
  }
});

test("history loss removes the database and its sidecars while the server is stopped, and nothing else", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-events-test-"));
  try {
    for (const name of ["pdpp-auth.db", "pdpp-auth.db-wal", "pdpp-auth.db-shm", "pdpp-auth.db.history-anchor.json", "owner.key"])
      await writeFile(join(dir, name), name);
    const steps: string[] = [];
    const members = historyLossMembers(
      {
        restart: async (whileStopped) => {
          steps.push("stopped");
          await whileStopped?.(dir);
          steps.push("started");
        },
      },
      async () => ({ status: 200 }),
    );
    await members.loseHistory!();
    assert.deepEqual(steps, ["stopped", "started"]);
    assert.deepEqual((await readdir(dir)).sort(), ["owner.key", "pdpp-auth.db.history-anchor.json"]);
    await members.restoreAuthoritativeHistory!();
    const failing = historyLossMembers({ restart: async () => undefined }, async () => ({ status: 503 }));
    await assert.rejects(failing.restoreAuthoritativeHistory!(), /503/u);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

async function evidenceFixture(privileged = true) {
  const f = await front();
  const state = await mkdtemp(join(tmpdir(), "pdpp-events-test-"));
  await mkdir(state, { recursive: true });
  await writeFile(join(state, "pdpp-auth.db.history-anchor.json"), "{}");
  const calls: string[] = [];
  const closers: (() => Promise<void>)[] = [];
  const tools: MountTools = {
    privileged: async () => privileged,
    readOnly: async (file) => {
      calls.push(`ro:${file}`);
    },
    release: async (file) => {
      calls.push(`release:${file}`);
    },
  };
  const member = evidenceWriteFaultMember(
    { proxy: f.proxy, stateDir: state, onClose: (cleanup) => void closers.push(cleanup) },
    tools,
  );
  return {
    ...f,
    state,
    calls,
    closers,
    member,
    done: async () => {
      await f.close();
      await rm(state, { recursive: true, force: true });
    },
  };
}

test("the anchor is mounted read-only until the next terminal-event write is answered, then released", async () => {
  const e = await evidenceFixture();
  try {
    const anchor = join(e.state, "pdpp-auth.db.history-anchor.json");
    await e.member.failNextTerminalEvidenceWrite!();
    assert.deepEqual(e.calls, [`ro:${anchor}`]);
    // A read, and the owner's token mint, are not terminal-event writes: the fault stays.
    await fetch(`${e.proxy.url}/pdpp/v1/grants`);
    await post(e.proxy, "/pdpp/v1/owner/token");
    assert.deepEqual(e.calls, [`ro:${anchor}`]);
    // The write is answered; the mount is gone before the caller can retry.
    const seenBefore = e.calls.length;
    const answer = await post(e.proxy, "/pdpp/v1/owner/grants/erasure");
    assert.equal(answer.status, 200);
    assert.deepEqual(e.calls.slice(seenBefore), [`release:${anchor}`]);
    // A cleanup at close finds nothing left to undo.
    for (const closer of e.closers) await closer();
    assert.deepEqual(e.calls, [`ro:${anchor}`, `release:${anchor}`]);
  } finally {
    await e.done();
  }
});

test("an armed fault no write consumed is undone when the server closes", async () => {
  const e = await evidenceFixture();
  try {
    await e.member.failNextTerminalEvidenceWrite!();
    for (const closer of e.closers) await closer();
    assert.deepEqual(e.calls.map((call) => call.split(":")[0]), ["ro", "release"]);
  } finally {
    await e.done();
  }
});

test("without the operator's right to mount, the member names the control it lacks", async () => {
  const e = await evidenceFixture(false);
  try {
    await assert.rejects(
      e.member.failNextTerminalEvidenceWrite!(),
      stoppedWith("control:lifecycleDeployment.open.failNextTerminalEvidenceWrite"),
    );
    assert.deepEqual(e.calls, []);
  } finally {
    await e.done();
  }
});

test("the absent members carry a declaration and the code that shows it", () => {
  for (const claim of Object.values(LIFECYCLE_ABSENT)) {
    assert.equal(claim.supported, false);
    assert.match(claim.source, /packages\/.*\.ts:\d+|docs\/pdpp-durability-statement\.md/u);
    assert.match(claim.source, /Core \d+/u);
  }
});

test("a crash is a SIGKILL that leaves the fixture open, and a plain restart brings the server back", async () => {
  const events: string[] = [];
  let launches = 0;
  const proc = await launchVanaClockProcess("/synthetic/boot.mts", {
    startProxy: (upstream) => startRecordingProxy(upstream),
    temp: async () => "/synthetic-crash",
    remove: async (dir) => {
      events.push(`remove:${dir}`);
    },
    launch: () => {
      launches += 1;
      const child = new EventEmitter();
      queueMicrotask(() =>
        child.emit("message", {
          ready: true,
          baseUrl: "http://127.0.0.1:45679",
          clientId: "c",
          ownerBootstrapToken: `boot-${launches}`,
          redirectUri: "https://example.invalid/cb",
          sourceId: "https://example.invalid/s",
        }),
      );
      return Object.assign(child, {
        kill: (signal: string) => {
          events.push(`kill:${signal}`);
          queueMicrotask(() => child.emit("close", null, signal));
          return true;
        },
      }) as unknown as ChildProcess;
    },
  });
  assert.equal(proc.stateDir, "/synthetic-crash");
  proc.onClose(async () => {
    events.push("cleanup");
  });
  await proc.crash();
  assert.deepEqual(events, ["kill:SIGKILL"]);
  await proc.restart();
  assert.equal(launches, 2);
  assert.equal(proc.ownerBootstrapToken, "boot-2");
  await proc.close();
  // The undo runs before the data directory goes.
  assert.deepEqual(events.slice(-3), ["cleanup", "kill:SIGTERM", "remove:/synthetic-crash"]);
  await assert.rejects(proc.crash(), /closed/u);
});
