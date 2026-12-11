// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import {
  anchorRewritesBeforeFailure,
  childWriteFault,
  parseRenames,
  type TraceTools,
  type Tracer,
} from "../src/vana-ps-child-write-fault.ts";
import { ANCHOR_FILE } from "../src/vana-ps-deployment-events.ts";
import { stoppedWith } from "./stops.ts";

const PID = 4242;
const mint = async () => "owner-token";

const line = (to: string, tail: string, pid = PID) =>
  `${pid} rename("${to}.tmp-ab12", "${to}") = ${tail}`;
const OK = "0";
const INJECTED = "-1 EIO (Input/output error) (INJECTED)";

test("the tracer's own log is read as rename calls: through, injected, or failed another way", () => {
  const log = [
    "strace: Process 4242 attached with 6 threads",
    line("/s/anchor", OK),
    line("/s/anchor", INJECTED),
    `${PID} rename("/s/a", "/s/b") = -1 ENOENT (No such file or directory)`,
    `${PID} openat(AT_FDCWD, "/s/x", O_RDONLY) = 3`,
    `${PID} +++ exited with 0 +++`,
  ].join("\n");
  assert.deepEqual(parseRenames(log), [
    { pid: PID, to: "/s/anchor", outcome: "ok" },
    { pid: PID, to: "/s/anchor", outcome: "injected" },
    { pid: PID, to: "/s/b", outcome: "failed" },
  ]);
});

test("the count of anchor rewrites before the failure needs the log to show exactly that and nothing else", () => {
  const anchor = "/s/anchor";
  const calls = (...tails: string[]) => parseRenames(tails.map((tail) => line(anchor, tail)).join("\n"));
  assert.equal(anchorRewritesBeforeFailure(calls(OK, INJECTED, INJECTED), anchor, PID), 1);
  assert.equal(anchorRewritesBeforeFailure(calls(INJECTED), anchor, PID), 0);
  // Controlled defects: each of these must give no witness.
  assert.equal(anchorRewritesBeforeFailure(calls(OK, OK), anchor, PID), null, "no failure was made");
  assert.equal(anchorRewritesBeforeFailure(calls(OK, "-1 EBUSY (Device busy)"), anchor, PID), null, "another error");
  assert.equal(anchorRewritesBeforeFailure(calls(OK, INJECTED), anchor, PID + 1), null, "another process");
  assert.equal(
    anchorRewritesBeforeFailure(parseRenames([line("/s/other", OK), line(anchor, INJECTED)].join("\n")), anchor, PID),
    null,
    "a rename that is not the anchor's shifts the count",
  );
});

interface Attach {
  pid: number;
  from: number;
}

async function scene(options: { privileged?: boolean; pid?: number | undefined; log?: string } = {}) {
  const stateDir = await mkdtemp(join(tmpdir(), "pdpp-child-write-test-"));
  const db = new DatabaseSync(join(stateDir, "pdpp-auth.db"));
  db.exec(
    "CREATE TABLE pdpp_owner_dispositions (id INTEGER PRIMARY KEY AUTOINCREMENT, grant_id TEXT NOT NULL, disposition TEXT NOT NULL, path TEXT NOT NULL, action_id TEXT NOT NULL, recorded_at TEXT NOT NULL)",
  );
  const insert = (grantId: string) =>
    db
      .prepare("INSERT INTO pdpp_owner_dispositions (grant_id, disposition, path, action_id, recorded_at) VALUES (?, 'delete', 'revoke', 'x', 't')")
      .run(grantId);
  insert("earlier-grant");
  const attaches: Attach[] = [];
  let stops = 0;
  let log = options.log ?? "";
  const tracer: Tracer = { log: async () => log, stop: async () => void (stops += 1) };
  const tools: TraceTools = {
    privileged: async () => options.privileged ?? true,
    failRenamesFrom: async (pid, from) => {
      attaches.push({ pid, from });
      return tracer;
    },
  };
  const closers: (() => Promise<void>)[] = [];
  const fault = childWriteFault(
    {
      pid: "pid" in options ? options.pid : PID,
      stateDir,
      onClose: (cleanup) => void closers.push(cleanup),
    },
    tools,
  );
  return {
    fault,
    attaches,
    closers,
    stops: () => stops,
    insert,
    setLog: (text: string) => void (log = text),
    anchor: join(stateDir, ANCHOR_FILE),
    done: async () => {
      db.close();
      await rm(stateDir, { recursive: true, force: true });
    },
  };
}

const through = (anchor: string, ...tails: string[]) => tails.map((tail) => line(anchor, tail)).join("\n");

test("the chosen grant's write is the rename at its place in the request; the witness names it and the grant before it", async () => {
  const s = await scene();
  try {
    await s.fault.members.failNextChildWrite!("b", "interrupt");
    await s.fault.beforeOwnerEnd(["a", "b", "c"], mint);
    assert.deepEqual(s.attaches, [{ pid: PID, from: 2 }]);
    // Minting is itself a write the fault would fail, so the token made before the attach is held while it is attached.
    assert.equal(s.fault.heldOwnerToken(), "owner-token");
    s.insert("a");
    s.insert("b");
    s.insert("c");
    s.setLog(through(s.anchor, OK, INJECTED, INJECTED));
    assert.deepEqual(await s.fault.members.observeChildWriteInterruption!(), {
      grantId: "b",
      precedingGrantId: "a",
      instanceId: String(PID),
    });
    assert.equal(await s.fault.members.servingInstance!(), String(PID));
    // The fault is for one request: the tracer is gone before a restart, and again at close without a second stop.
    await s.fault.detach();
    assert.equal(s.fault.heldOwnerToken(), undefined);
    for (const closer of s.closers) await closer();
    assert.equal(s.closers.length, 1);
    assert.ok(s.stops() >= 1);
  } finally {
    await s.done();
  }
});

test("the witness is null when the log or the order of the rows does not fit the chosen grant", async () => {
  const run = async (arrange: (s: Awaited<ReturnType<typeof scene>>) => void) => {
    const s = await scene();
    try {
      await s.fault.members.failNextChildWrite!("b");
      await s.fault.beforeOwnerEnd(["a", "b", "c"], mint);
      arrange(s);
      return await s.fault.members.observeChildWriteInterruption!();
    } finally {
      await s.done();
    }
  };
  // The kernel let both through: nothing was interrupted.
  assert.equal(await run((s) => { s.insert("a"); s.insert("b"); s.setLog(through(s.anchor, OK, OK)); }), null);
  // The first rewrite was the one failed: the grant before it was not recorded.
  assert.equal(await run((s) => { s.insert("a"); s.insert("b"); s.setLog(through(s.anchor, INJECTED, INJECTED)); }), null);
  // The product ended the grants in another order than the request named.
  assert.equal(await run((s) => { s.insert("c"); s.insert("b"); s.insert("a"); s.setLog(through(s.anchor, OK, INJECTED)); }), null);
  // The row of the chosen grant was never inserted.
  assert.equal(await run((s) => { s.insert("a"); s.setLog(through(s.anchor, OK, INJECTED)); }), null);
  // A rename that is not the anchor's.
  assert.equal(
    await run((s) => {
      s.insert("a"); s.insert("b");
      s.setLog(`${line("/x/other", OK)}\n${through(s.anchor, INJECTED)}`);
    }),
    null,
  );
});

test("nothing is traced unless a fault was armed, and never for the first grant of the request", async () => {
  const s = await scene();
  try {
    await s.fault.beforeOwnerEnd(["a", "b"], mint);
    assert.deepEqual(s.attaches, []);
    assert.equal(await s.fault.members.observeChildWriteInterruption!(), null);
    await s.fault.members.failNextChildWrite!("a");
    await assert.rejects(s.fault.beforeOwnerEnd(["a", "b"], mint), /not after the first grant/u);
    assert.deepEqual(s.attaches, []);
    // An armed fault is used by one request only.
    await s.fault.beforeOwnerEnd(["a", "b"], mint);
    assert.deepEqual(s.attaches, []);
  } finally {
    await s.done();
  }
});

test("without the operator's right to trace, the member names the control it lacks", async () => {
  const s = await scene({ privileged: false });
  try {
    await assert.rejects(
      s.fault.members.failNextChildWrite!("b"),
      stoppedWith("control:lifecycleDeployment.open.failNextChildWrite"),
    );
    await s.fault.beforeOwnerEnd(["a", "b"], mint);
    assert.deepEqual(s.attaches, []);
  } finally {
    await s.done();
  }
});

test("with no server running there is no serving instance and nothing to trace", async () => {
  const s = await scene({ pid: undefined });
  try {
    assert.equal(await s.fault.members.servingInstance!(), null);
    await s.fault.members.failNextChildWrite!("b");
    await assert.rejects(s.fault.beforeOwnerEnd(["a", "b"], mint), /nothing to trace/u);
  } finally {
    await s.done();
  }
});
