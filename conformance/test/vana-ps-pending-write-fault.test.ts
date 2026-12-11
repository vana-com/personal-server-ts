// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { startRecordingProxy, type RecordingProxy } from "../src/vana-ps-recording-proxy.ts";
import {
  openFailedByOperator,
  PENDING_ACTION_FILE,
  pendingActionWriteFaultMember,
  type PendingWriteTools,
} from "../src/vana-ps-pending-write-fault.ts";
import { stoppedWith } from "./stops.ts";

const STATE = "/state";
const JOURNAL = `${STATE}/${PENDING_ACTION_FILE}`;

test("the witness is a failed open of the record file made by the operator, and nothing else", () => {
  const injected = `4 openat(AT_FDCWD, "${JOURNAL}", O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC, 0600) = -1 EIO (Input/output error) (INJECTED)`;
  const let_through = `4 openat(AT_FDCWD, "${JOURNAL}", O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC, 0600) = 20`;
  const other = `4 openat(AT_FDCWD, "${STATE}/pdpp-auth.db", O_RDWR) = -1 EIO (Input/output error) (INJECTED)`;
  assert.equal(openFailedByOperator(injected, JOURNAL), true);
  assert.equal(openFailedByOperator(let_through, JOURNAL), false);
  assert.equal(openFailedByOperator(other, JOURNAL), false);
  assert.equal(openFailedByOperator("", JOURNAL), false);
});

async function front() {
  const server: Server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    });
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const proxy = await startRecordingProxy(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  return { proxy, close: async () => { await proxy.close(); await new Promise((ok) => server.close(ok)); } };
}

function fixture(proxy: RecordingProxy, options: { privileged?: boolean; log?: string } = {}) {
  const calls: string[] = [];
  const closers: (() => Promise<void>)[] = [];
  const tools: PendingWriteTools = {
    privileged: async () => options.privileged ?? true,
    failFirstOpenOf: async (pid, file) => {
      calls.push(`attach:${pid}:${file}`);
      return { log: async () => options.log ?? "", stop: async () => void calls.push("detach") };
    },
  };
  const member = pendingActionWriteFaultMember(
    { pid: 4242, stateDir: STATE, proxy, onClose: (cleanup) => void closers.push(cleanup) },
    tools,
  );
  return { calls, closers, member };
}

const post = (proxy: RecordingProxy, path: string) => fetch(`${proxy.url}${path}`, { method: "POST", body: "x" });

test("the open of the record file is failed until the owner's next ending is answered, then the tracer is gone", async () => {
  const f = await front();
  try {
    const log = `9 openat(AT_FDCWD, "${JOURNAL}", O_WRONLY|O_APPEND, 0600) = -1 EIO (Input/output error) (INJECTED)`;
    const { calls, member } = fixture(f.proxy, { log });
    await member.failNextPendingActionWrite!();
    assert.deepEqual(calls, [`attach:4242:${JOURNAL}`]);
    // A read and the owner's token mint are not an ending: the fault stays.
    await fetch(`${f.proxy.url}/pdpp/v1/grants`);
    await post(f.proxy, "/pdpp/v1/owner/token");
    assert.deepEqual(calls, [`attach:4242:${JOURNAL}`]);
    assert.equal((await post(f.proxy, "/pdpp/v1/owner/grants/end")).status, 200);
    assert.deepEqual(calls, [`attach:4242:${JOURNAL}`, "detach"]);
    assert.equal(await member.observePendingActionWriteFailure!(), true);
  } finally {
    await f.close();
  }
});

test("a request that met no failed open is reported as such", async () => {
  const f = await front();
  try {
    const { member } = fixture(f.proxy, { log: "" });
    await member.failNextPendingActionWrite!();
    await post(f.proxy, "/pdpp/v1/owner/grants/erasure");
    assert.equal(await member.observePendingActionWriteFailure!(), false);
  } finally {
    await f.close();
  }
});

test("an armed fault no request consumed is undone when the server closes", async () => {
  const f = await front();
  try {
    const { calls, closers, member } = fixture(f.proxy);
    await member.failNextPendingActionWrite!();
    for (const closer of closers) await closer();
    assert.deepEqual(calls.map((call) => call.split(":")[0]), ["attach", "detach"]);
  } finally {
    await f.close();
  }
});

test("without the operator's right to trace, the member names the control it lacks", async () => {
  const f = await front();
  try {
    const { calls, member } = fixture(f.proxy, { privileged: false });
    await assert.rejects(
      member.failNextPendingActionWrite!(),
      stoppedWith("control:lifecycleDeployment.open.failNextPendingActionWrite"),
    );
    assert.deepEqual(calls, []);
  } finally {
    await f.close();
  }
});
