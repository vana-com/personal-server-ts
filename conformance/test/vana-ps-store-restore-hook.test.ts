// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The store snapshot restore hook moves whole store files only while the server is stopped, and puts back exactly
// what it copied. The server here is a stand-in that only records the order of stop and start.

import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ProductAnswer } from "@pdpp/conformance-suite";
import { stageSingleUseCode, storeSnapshotMembers, testHooksEnabled } from "../src/vana-ps-store-restore-hook.ts";

/** Run with the hook flag set or unset, and restore the environment after. */
async function withFlag<T>(value: string | undefined, run: () => Promise<T>): Promise<T> {
  const previous = process.env.VANA_TEST_HOOKS;
  if (value === undefined) delete process.env.VANA_TEST_HOOKS;
  else process.env.VANA_TEST_HOOKS = value;
  try {
    return await run();
  } finally {
    if (previous === undefined) delete process.env.VANA_TEST_HOOKS;
    else process.env.VANA_TEST_HOOKS = previous;
  }
}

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
    process.env.VANA_TEST_HOOKS = "1";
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
    delete process.env.VANA_TEST_HOOKS;
    await server.done();
  }
});

test("a snapshot is refused when the server has no store, and an unknown snapshot is refused", async () => {
  const server = await stoppedServer();
  try {
    process.env.VANA_TEST_HOOKS = "1";
    const members = storeSnapshotMembers(server.process);
    await assert.rejects(members.captureMain!(), /no authorization store/u);
    await assert.rejects(members.restoreMain!("../../etc"), /not taken from this disposable server/u);
  } finally {
    delete process.env.VANA_TEST_HOOKS;
    await server.done();
  }
});

test("without VANA_TEST_HOOKS=1 neither the store members nor the staging member are supplied", async () => {
  const server = await stoppedServer();
  try {
    await withFlag(undefined, async () => {
      assert.deepEqual(storeSnapshotMembers(server.process), {});
      assert.equal(stageSingleUseCode(deps(() => Promise.reject(new Error("never")))), undefined);
    });
    assert.deepEqual(server.events, []);
  } finally {
    await server.done();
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
    await withFlag("1", run);
  } finally {
    globalThis.fetch = realFetch;
  }
}

test("staging passes the server's refusal or error through with its status; null is only a missing owner token", async () => {
  await withFlag("1", async () => {
    assert.equal(await stageSingleUseCode(deps(() => Promise.resolve(null)))!(), null);
  });
  for (const status of [400, 403, 500]) {
    await scripted({ "/pdpp/v1/authorize": { status, body: { error: "invalid_request" } } }, async () => {
      const staged = stageSingleUseCode(deps(() => Promise.resolve("owner")))!;
      await assert.rejects(staged(), (error) => error instanceof ProductAnswer && error.status === status);
    });
  }
  await scripted(
    {
      "/pdpp/v1/authorize": { status: 201, body: { session_id: "s" } },
      "/pdpp/v1/authorize/{s}/review": { status: 503, body: { error: "unavailable" } },
    },
    async () => {
      const staged = stageSingleUseCode(deps(() => Promise.resolve("owner")))!;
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
      const staged = stageSingleUseCode(deps(() => Promise.resolve("owner")))!;
      await assert.rejects(staged(), (error) => error instanceof ProductAnswer && error.member === "authorization.review");
    }
  );
});
