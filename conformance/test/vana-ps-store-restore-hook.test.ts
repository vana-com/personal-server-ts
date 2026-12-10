// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The store snapshot restore hook copies and restores the whole data directory only while the server is stopped, and
// puts back exactly what it copied, leaving nothing from the newer point. The server here is a stand-in that only records the order of stop and start.

import assert from "node:assert/strict";
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ProductAnswer } from "@pdpp/conformance-suite";
import { stageSingleUseCode, storeSnapshotMembers } from "../src/vana-ps-store-restore-hook.ts";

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
    done: async () => {
      await rm(dir, { recursive: true, force: true });
      await rm(`${dir}.backups`, { recursive: true, force: true });
    },
  };
}

test("a restore puts back the whole data directory: later files anywhere are gone, deleted files return", async () => {
  const server = await stoppedServer();
  try {
    const members = storeSnapshotMembers(server.process);
    await writeFile(join(server.dir, "pdpp-auth.db"), "old-db");
    await writeFile(join(server.dir, "pdpp-auth.db.history-anchor.json"), "anchor-1");
    await mkdir(join(server.dir, "journal"));
    await writeFile(join(server.dir, "journal", "pending.json"), "journal-1");
    await writeFile(join(server.dir, "owner.key"), "key", { mode: 0o600 });
    await writeFile(join(server.dir, "deleted-later"), "was here");
    const snapshot = await members.captureMain!();
    assert.deepEqual(server.events, ["stop", "start"]);

    // The server goes on: the store grows, the anchor moves, a new directory appears, a file is deleted.
    await writeFile(join(server.dir, "pdpp-auth.db"), "new-db");
    await writeFile(join(server.dir, "pdpp-auth.db-wal"), "later-wal");
    await writeFile(join(server.dir, "pdpp-auth.db.history-anchor.json"), "anchor-2");
    await writeFile(join(server.dir, "journal", "pending.json"), "journal-2");
    await writeFile(join(server.dir, "journal", "later.json"), "later");
    await mkdir(join(server.dir, "new-dir", "deep"), { recursive: true });
    await writeFile(join(server.dir, "new-dir", "deep", "f"), "later");
    await rm(join(server.dir, "deleted-later"));

    await members.restoreMain!(snapshot);
    assert.deepEqual((await readdir(server.dir)).sort(), ["deleted-later", "journal", "owner.key", "pdpp-auth.db", "pdpp-auth.db.history-anchor.json"]);
    assert.deepEqual(await readdir(join(server.dir, "journal")), ["pending.json"]);
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db"), "utf8"), "old-db");
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db.history-anchor.json"), "utf8"), "anchor-1");
    assert.equal(await readFile(join(server.dir, "journal", "pending.json"), "utf8"), "journal-1");
    assert.equal(await readFile(join(server.dir, "deleted-later"), "utf8"), "was here");
    assert.equal((await stat(join(server.dir, "owner.key"))).mode & 0o777, 0o600);

    // The same snapshot restores again.
    await writeFile(join(server.dir, "pdpp-auth.db"), "newer-db");
    await members.restoreMain!(snapshot);
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db"), "utf8"), "old-db");
    assert.deepEqual(server.events, ["stop", "start", "stop", "start", "stop", "start"]);
  } finally {
    await server.done();
  }
});

test("the backup lives outside the data directory, so a later snapshot holds no earlier backup", async () => {
  const server = await stoppedServer();
  try {
    const members = storeSnapshotMembers(server.process);
    await writeFile(join(server.dir, "pdpp-auth.db"), "db");
    const first = await members.captureMain!();
    assert.deepEqual(await readdir(server.dir), ["pdpp-auth.db"]);
    const second = await members.captureMain!();
    assert.deepEqual(await readdir(server.dir), ["pdpp-auth.db"]);
    await members.restoreMain!(first);
    await members.restoreMain!(second);
    assert.deepEqual(await readdir(server.dir), ["pdpp-auth.db"]);
  } finally {
    await rm(`${server.dir}.backups`, { recursive: true, force: true });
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

test("the staging member is supplied whatever the environment says", () => {
  const previous = process.env.VANA_TEST_HOOKS;
  try {
    for (const value of [undefined, "0", "true", "1"]) {
      if (value === undefined) delete process.env.VANA_TEST_HOOKS;
      else process.env.VANA_TEST_HOOKS = value;
      assert.equal(typeof stageSingleUseCode(deps(() => Promise.resolve(null))), "function");
      const { captureMain, restoreMain } = storeSnapshotMembers({ restart: async () => {} });
      assert.equal(typeof captureMain, "function");
      assert.equal(typeof restoreMain, "function");
    }
  } finally {
    if (previous === undefined) delete process.env.VANA_TEST_HOOKS;
    else process.env.VANA_TEST_HOOKS = previous;
  }
});

const deps = (ownerToken: () => Promise<string | null>) => ({
  baseUrl: "http://127.0.0.1:1",
  clientId: "c",
  redirectUri: "https://example.invalid/cb",
  ownerToken,
  detail: {},
  pkce: { verifier: "v", challenge: "c" },
});

/** A server whose answers are scripted by request path. */
async function scripted(answers: Record<string, { status: number; body: unknown }>, run: () => Promise<void>) {
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const path = new URL(String(input)).pathname.replace(/\/authorize\/[^/]+\//u, "/authorize/{s}/");
    const answer = answers[path];
    if (!answer) throw new Error(`unscripted ${path}`);
    return new Response(JSON.stringify(answer.body), { status: answer.status, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  try {
    await run();
  } finally {
    globalThis.fetch = realFetch;
  }
}

test("staging passes the server's refusal or error through with its status; null is only a missing owner token", async () => {
  assert.equal(await stageSingleUseCode(deps(() => Promise.resolve(null)))(), null);
  for (const status of [400, 403, 500]) {
    await scripted({ "/pdpp/v1/authorize": { status, body: { error: "invalid_request" } } }, async () => {
      const staged = stageSingleUseCode(deps(() => Promise.resolve("owner")));
      await assert.rejects(staged(), (error) => error instanceof ProductAnswer && error.status === status);
    });
  }
  await scripted(
    {
      "/pdpp/v1/authorize": { status: 201, body: { session_id: "s" } },
      "/pdpp/v1/authorize/{s}/review": { status: 503, body: { error: "unavailable" } },
    },
    async () => {
      const staged = stageSingleUseCode(deps(() => Promise.resolve("owner")));
      await assert.rejects(staged(), (error) => error instanceof ProductAnswer && error.status === 503);
    }
  );
});

test("a review without its digest is not approved", async () => {
  await scripted(
    {
      "/pdpp/v1/authorize": { status: 201, body: { session_id: "s" } },
      "/pdpp/v1/authorize/{s}/review": { status: 200, body: { review: {} } },
    },
    async () => {
      const staged = stageSingleUseCode(deps(() => Promise.resolve("owner")));
      await assert.rejects(staged(), (error) => error instanceof ProductAnswer && error.member === "authorization.review");
    }
  );
});
