// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The store fault hook changes only the history anchor file in the launcher's own state directory, and puts it back.
// The server here is a stand-in that records the order of stop and start; no Personal Server runs.

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  acceptedAsPending,
  ANCHOR_FILE,
  historyLossMembers,
  terminalEvidenceFault,
} from "../src/vana-ps-store-fault-hook.ts";

async function stateDir() {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-hook-h3-test-"));
  return { dir, done: () => rm(dir, { recursive: true, force: true }) };
}

test("loseHistory removes the anchor only while the server is stopped", async () => {
  const state = await stateDir();
  const events: string[] = [];
  try {
    await writeFile(join(state.dir, ANCHOR_FILE), "{}");
    const members = historyLossMembers({
      baseUrl: "http://127.0.0.1:1",
      ownerBootstrapToken: "t",
      stateDir: state.dir,
      restart: async (whileStopped) => {
        events.push("stop");
        await whileStopped?.(state.dir);
        events.push(await stat(join(state.dir, ANCHOR_FILE)).then(() => "anchor-present", () => "anchor-gone"));
        events.push("start");
      },
    });
    await members.loseHistory();
    assert.deepEqual(events, ["stop", "anchor-gone", "start"]);
  } finally {
    await state.done();
  }
});

test("loseHistory refuses to call a store with no anchor a lost history", async () => {
  const state = await stateDir();
  try {
    const members = historyLossMembers({
      baseUrl: "http://127.0.0.1:1",
      ownerBootstrapToken: "t",
      stateDir: state.dir,
      restart: async (whileStopped) => void (await whileStopped?.(state.dir)),
    });
    await assert.rejects(members.loseHistory());
  } finally {
    await state.done();
  }
});

test("the anchor fault covers one owner write and then the anchor is back unchanged", async () => {
  const state = await stateDir();
  try {
    const anchor = join(state.dir, ANCHOR_FILE);
    await writeFile(anchor, '{"seq":4}');
    const fault = terminalEvidenceFault({ stateDir: state.dir });
    const seen: boolean[] = [];
    const write = fault.guard(async () => {
      seen.push((await stat(anchor)).isDirectory());
      return 503;
    });
    assert.equal(await write(), 503); // not armed: the anchor is untouched
    await fault.failNextTerminalEvidenceWrite();
    assert.equal(await write(), 503);
    assert.equal(await write(), 503); // the fault ended after one write
    assert.deepEqual(seen, [false, true, false]);
    assert.equal(await readFile(anchor, "utf8"), '{"seq":4}');
  } finally {
    await state.done();
  }
});

test("the fault ends even when the owner write throws", async () => {
  const state = await stateDir();
  try {
    const anchor = join(state.dir, ANCHOR_FILE);
    await writeFile(anchor, "x");
    const fault = terminalEvidenceFault({ stateDir: state.dir });
    await fault.failNextTerminalEvidenceWrite();
    await assert.rejects(fault.guard(async () => { throw new Error("no answer"); })());
    assert.equal(await readFile(anchor, "utf8"), "x");
  } finally {
    await state.done();
  }
});

test("only a 202 that leaves every requested grant pending with the server's statement counts as accepted", () => {
  const body = (grants: unknown, statement: unknown = "pending", complete = false) => ({ result: { complete, statement, grants } });
  const pending = [{ grant_id: "g1", state: "pending" }];
  assert.equal(acceptedAsPending(202, body(pending), ["g1"]), true);
  assert.equal(acceptedAsPending(503, body(pending), ["g1"]), false);
  assert.equal(acceptedAsPending(202, body(pending, null), ["g1"]), false);
  assert.equal(acceptedAsPending(202, body(pending, "pending", true), ["g1"]), false);
  assert.equal(acceptedAsPending(202, body(pending), ["g1", "g2"]), false);
  assert.equal(acceptedAsPending(202, body([{ grant_id: "g1", state: "recorded" }]), ["g1"]), false);
  assert.equal(acceptedAsPending(202, undefined, ["g1"]), false);
});
