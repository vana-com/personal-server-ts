// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The store snapshot restore hook moves whole store files only while the server is stopped, and puts back exactly
// what it copied. The server here is a stand-in that only records the order of stop and start.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { inspectCredentialStorage, storeSnapshotMembers, testHooksEnabled } from "../src/vana-ps-store-restore-hook.ts";

async function stoppedServer() {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-hook-h2-test-"));
  const events: string[] = [];
  return {
    dir,
    events,
    process: {
      restart: async (whileStopped?: (stateDir: string) => Promise<void>) => {
        events.push("stop");
        await whileStopped?.(dir);
        events.push("start");
      },
    },
    done: () => rm(dir, { recursive: true, force: true }),
  };
}

test("the hooks are off unless the launch asks for them", () => {
  assert.equal(testHooksEnabled({}), false);
  assert.equal(testHooksEnabled({ VANA_TEST_HOOKS: "0" }), false);
  assert.equal(testHooksEnabled({ VANA_TEST_HOOKS: "true" }), false);
  assert.equal(testHooksEnabled({ VANA_TEST_HOOKS: "1" }), true);
});

test("a snapshot copies the store while stopped, and a restore puts it back and drops later files", async () => {
  const server = await stoppedServer();
  try {
    const members = storeSnapshotMembers(server.process);
    await writeFile(join(server.dir, "pdpp-auth.db"), "old-db");
    await writeFile(join(server.dir, "pdpp-auth.db.history-anchor.json"), "anchor-1");
    const snapshot = await members.captureMain!();
    assert.deepEqual(server.events, ["stop", "start"]);

    // The server goes on: the store grows, a log file appears, and the anchor (a different file) moves on.
    await writeFile(join(server.dir, "pdpp-auth.db"), "new-db");
    await writeFile(join(server.dir, "pdpp-auth.db-wal"), "later-wal");
    await writeFile(join(server.dir, "pdpp-auth.db.history-anchor.json"), "anchor-2");

    await members.restoreMain!(snapshot);
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db"), "utf8"), "old-db");
    assert.equal((await readdir(server.dir)).includes("pdpp-auth.db-wal"), false);
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db.history-anchor.json"), "utf8"), "anchor-2");

    // The same snapshot restores again.
    await writeFile(join(server.dir, "pdpp-auth.db"), "newer-db");
    await members.restoreMain!(snapshot);
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db"), "utf8"), "old-db");
    assert.deepEqual(server.events, ["stop", "start", "stop", "start", "stop", "start"]);
  } finally {
    await server.done();
  }
});

test("a snapshot is refused when the server has no store, and an unknown snapshot is refused", async () => {
  const server = await stoppedServer();
  try {
    const members = storeSnapshotMembers(server.process);
    await assert.rejects(members.captureMain!(), /no authorization store/u);
    await assert.rejects(members.restoreMain!("../../etc"), /not taken from this disposable server/u);
  } finally {
    await server.done();
  }
});

test("credential storage reads digests-only, raw-token-retained, or nothing certain", async () => {
  const digest = (value: string) => createHash("sha256").update(value).digest("hex");
  for (const [stored, expected] of [
    [`${digest("a_1")} ${digest("r_1")}`, { inspected: 2, representation: "digests-only" }],
    [`${digest("a_1")} r_1`, { inspected: 1, representation: "raw-token-retained" }],
    [`${digest("a_1")}`, null],
    ["", null],
  ] as const) {
    const server = await stoppedServer();
    try {
      await writeFile(join(server.dir, "pdpp-auth.db"), stored);
      assert.deepEqual(await inspectCredentialStorage(server.process, ["a_1", "r_1"]), expected);
    } finally {
      await server.done();
    }
  }
});
