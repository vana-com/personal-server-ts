// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The database-only restore copies pdpp-auth.db alone, while the server is stopped, and leaves the anchor file as it
// is. The server here is a stand-in that only records the order of stop and start.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { PdppResponse } from "@pdpp/conformance-suite";
import { vanaDatabaseOnlyRestore } from "../src/vana-ltr20.ts";

const sha = (text: string) => createHash("sha256").update(text).digest("hex");

async function server() {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-ltr20-test-"));
  const events: string[] = [];
  const reply = { status: 200, json: { current: true } } as unknown as PdppResponse;
  return {
    dir,
    events,
    control: vanaDatabaseOnlyRestore({
      ownerGet: async (path) => {
        events.push(`get ${path}`);
        return reply;
      },
      process: {
        restart: async (whileStopped) => {
          events.push("stop");
          await whileStopped?.(dir);
          events.push("start");
        },
      },
    }),
    done: async () => {
      await rm(dir, { recursive: true, force: true });
      await rm(`${dir}.db-only-backup`, { recursive: true, force: true });
    },
  };
}

test("a restore puts back the database alone and leaves the anchor file and other files as they are", async () => {
  const s = await server();
  try {
    await writeFile(join(s.dir, "pdpp-auth.db"), "old-db");
    await writeFile(join(s.dir, "pdpp-auth.db.history-anchor.json"), "anchor-1");
    await writeFile(join(s.dir, "owner.key"), "key-1");
    const snapshot = await s.control.snapshot();
    assert.deepEqual(s.events.slice(0, 3), ["stop", "start", "get /pdpp/v1/owner/lifecycle/history"]);
    assert.equal(snapshot.digests["pdpp-auth.db backup"], sha("old-db"));
    assert.equal(snapshot.digests.anchor, sha("anchor-1"));
    assert.ok(snapshot.stoppedAt <= snapshot.startedAt);

    await writeFile(join(s.dir, "pdpp-auth.db"), "new-db");
    await writeFile(join(s.dir, "pdpp-auth.db.history-anchor.json"), "anchor-2");
    await writeFile(join(s.dir, "owner.key"), "key-2");
    const restored = await s.control.restore();

    assert.equal(await readFile(join(s.dir, "pdpp-auth.db"), "utf8"), "old-db");
    assert.equal(await readFile(join(s.dir, "pdpp-auth.db.history-anchor.json"), "utf8"), "anchor-2");
    assert.equal(await readFile(join(s.dir, "owner.key"), "utf8"), "key-2");
    assert.equal(restored.digests["pdpp-auth.db live before"], sha("new-db"));
    assert.equal(restored.digests["pdpp-auth.db live after"], sha("old-db"));
    assert.equal(restored.digests["pdpp-auth.db backup"], sha("old-db"));
    assert.equal(restored.digests.anchorBefore, sha("anchor-2"));
    assert.equal(restored.digests.anchorAfter, sha("anchor-2"));
    assert.equal(restored.bootAnswer.status, 200);
    assert.deepEqual(s.events.slice(3), ["stop", "start", "get /pdpp/v1/owner/lifecycle/history"]);
  } finally {
    await s.done();
  }
});

test("a newer write-ahead sidecar is not left beside the older database file", async () => {
  const s = await server();
  try {
    await writeFile(join(s.dir, "pdpp-auth.db"), "old-db");
    await writeFile(join(s.dir, "pdpp-auth.db-wal"), "old-wal");
    await s.control.snapshot();
    await writeFile(join(s.dir, "pdpp-auth.db"), "new-db");
    await writeFile(join(s.dir, "pdpp-auth.db-wal"), "new-wal");
    await writeFile(join(s.dir, "pdpp-auth.db-shm"), "new-shm");
    const restored = await s.control.restore();
    assert.equal(await readFile(join(s.dir, "pdpp-auth.db-wal"), "utf8"), "old-wal");
    await assert.rejects(() => readFile(join(s.dir, "pdpp-auth.db-shm")), /ENOENT/u);
    assert.equal(restored.digests["pdpp-auth.db-shm live before"], sha("new-shm"));
    assert.equal(restored.digests["pdpp-auth.db-shm live after"], "absent");
  } finally {
    await s.done();
  }
});

test("a restore with no snapshot is refused before anything is copied", async () => {
  const s = await server();
  try {
    await writeFile(join(s.dir, "pdpp-auth.db"), "live");
    assert.throws(() => s.control.restore(), /No such database-only snapshot/u);
    assert.equal(await readFile(join(s.dir, "pdpp-auth.db"), "utf8"), "live");
  } finally {
    await s.done();
  }
});

test("a named earlier copy can be put back after a later one, and an unknown copy is refused", async () => {
  const s = await server();
  try {
    await writeFile(join(s.dir, "pdpp-auth.db"), "one");
    const first = await s.control.snapshot();
    await writeFile(join(s.dir, "pdpp-auth.db"), "two");
    const second = await s.control.snapshot();
    assert.notEqual(first.backup, second.backup);
    await s.control.restore(first.backup);
    assert.equal(await readFile(join(s.dir, "pdpp-auth.db"), "utf8"), "one");
    const back = await s.control.restore(second.backup);
    assert.equal(back.backup, second.backup);
    assert.equal(await readFile(join(s.dir, "pdpp-auth.db"), "utf8"), "two");
    assert.throws(() => s.control.restore("copy-9"), /No such database-only snapshot/u);
    assert.equal(s.control.name, "database-only");
  } finally {
    await s.done();
  }
});
