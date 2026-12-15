// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The store snapshot restore hook copies and restores the authorization database and its sidecars only while the server is stopped,
// puts back exactly what it copied and touches nothing else. The server here is a stand-in that only records the order of stop and start.

import assert from "node:assert/strict";
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ProductAnswer } from "@pdpp/conformance-suite";
import { timedWindowOpen } from "../src/vana-timed-window.ts";
import { stageAuthorizationCode, stageSingleUseCode, storeSnapshotMembers } from "../src/vana-ps-store-restore-hook.ts";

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
      await rm(`${dir}.db-only-backup`, { recursive: true, force: true });
    },
  };
}

test("a restore puts back the database and its sidecars only; the anchor and every other file stay as they are", async () => {
  const server = await stoppedServer();
  try {
    const members = storeSnapshotMembers(server.process);
    await writeFile(join(server.dir, "pdpp-auth.db"), "old-db");
    await writeFile(join(server.dir, "pdpp-auth.db-wal"), "old-wal");
    await writeFile(join(server.dir, "pdpp-auth.db.history-anchor.json"), "anchor-1");
    await writeFile(join(server.dir, "owner.key"), "key", { mode: 0o600 });
    const snapshot = await members.captureMain!();
    assert.deepEqual(server.events, ["stop", "start"]);

    // The server goes on: the store grows, a shared-memory sidecar appears, the anchor moves, another file appears.
    await writeFile(join(server.dir, "pdpp-auth.db"), "new-db");
    await writeFile(join(server.dir, "pdpp-auth.db-wal"), "new-wal");
    await writeFile(join(server.dir, "pdpp-auth.db-shm"), "new-shm");
    await writeFile(join(server.dir, "pdpp-auth.db.history-anchor.json"), "anchor-2");
    await writeFile(join(server.dir, "later-file"), "later");

    await members.restoreMain!(snapshot);
    assert.deepEqual((await readdir(server.dir)).sort(), ["later-file", "owner.key", "pdpp-auth.db", "pdpp-auth.db-wal", "pdpp-auth.db.history-anchor.json"]);
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db"), "utf8"), "old-db");
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db-wal"), "utf8"), "old-wal");
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db.history-anchor.json"), "utf8"), "anchor-2");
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

test("the copy lives outside the data directory, and each snapshot restores its own point", async () => {
  const server = await stoppedServer();
  try {
    const members = storeSnapshotMembers(server.process);
    await writeFile(join(server.dir, "pdpp-auth.db"), "one");
    const first = await members.captureMain!();
    await writeFile(join(server.dir, "pdpp-auth.db"), "two");
    const second = await members.captureMain!();
    assert.deepEqual(await readdir(server.dir), ["pdpp-auth.db"]);
    await members.restoreMain!(first);
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db"), "utf8"), "one");
    await members.restoreMain!(second);
    assert.equal(await readFile(join(server.dir, "pdpp-auth.db"), "utf8"), "two");
    assert.deepEqual(await readdir(server.dir), ["pdpp-auth.db"]);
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

test("a second redemption after a restore is judged after the owner's recovery; the first is never retried", async () => {
  const tokenAnswers = [
    { status: 200, body: { access_token: "t", token_type: "Bearer" } },
    { status: 503, body: { error: "temporarily_unavailable" } },
    { status: 400, body: { error: "invalid_grant" } },
  ];
  let recoveries = 0;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const path = new URL(String(input)).pathname.replace(/\/authorize\/[^/]+\//u, "/authorize/{s}/");
    const answer =
      path === "/pdpp/v1/authorize"
        ? { status: 201, body: { session_id: "s" } }
        : path === "/pdpp/v1/authorize/{s}/review"
          ? { status: 200, body: { review: { review_digest: "d" } } }
          : path === "/pdpp/v1/authorize/{s}/approve"
            ? { status: 200, body: { redirect_uri: "https://example.invalid/cb?code=abc" } }
            : tokenAnswers.shift();
    if (!answer) throw new Error(`unscripted ${path}`);
    return new Response(JSON.stringify(answer.body), {
      status: answer.status,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
  try {
    const redeem = await stageSingleUseCode({
      ...deps(() => Promise.resolve("owner")),
      reestablish: async () => {
        recoveries += 1;
        return { status: 200 };
      },
    })();
    assert.ok(redeem);
    assert.equal((await redeem()).status, 200);
    assert.equal(recoveries, 0);
    const second = await redeem();
    assert.equal(recoveries, 1);
    assert.equal(second.status, 400);
    assert.deepEqual(second.body, { error: "invalid_grant" });
  } finally {
    globalThis.fetch = realFetch;
  }
});

const approvalAnswers = (grant: unknown) => ({
  "/pdpp/v1/authorize": { status: 201, body: { session_id: "s" } },
  "/pdpp/v1/authorize/{s}/review": { status: 200, body: { review: { review_digest: "d" } } },
  "/pdpp/v1/authorize/{s}/approve": {
    status: 200,
    body: { redirect_uri: "https://example.invalid/cb?code=abc", ...(grant === undefined ? {} : { grant_id: grant }) },
  },
  "/pdpp/v1/token": { status: 200, body: { access_token: "t" } },
});

test("a staged authorization code names the grant its approval created, and the exchange is the ordinary one", async () => {
  await scripted(approvalAnswers("g-1"), async () => {
    const staged = await stageAuthorizationCode(deps(() => Promise.resolve("owner")))();
    assert.ok(staged);
    assert.equal(staged.grantId, "g-1");
    assert.equal((await staged.attempt()).status, 200);
  });
  assert.equal(await stageAuthorizationCode(deps(() => Promise.resolve(null)))(), null);
});

test("an approval that names no grant stages nothing; a code past its age is not exchanged", async () => {
  await scripted(approvalAnswers(undefined), async () => {
    assert.equal(await stageAuthorizationCode(deps(() => Promise.resolve("owner")))(), null);
  });
  const realNow = Date.now;
  await scripted(approvalAnswers("g-2"), async () => {
    const staged = await stageAuthorizationCode(deps(() => Promise.resolve("owner")))();
    assert.ok(staged);
    Date.now = () => realNow() + 50_000;
    try {
      await assert.rejects(staged.attempt(), /too old to be exchanged/u);
    } finally {
      Date.now = realNow;
    }
  });
});

test("a staged code keeps the owner's actions on their route until it is exchanged or runs out of time", async () => {
  const realNow = Date.now;
  try {
    await scripted(approvalAnswers("g-3"), async () => {
      const staged = await stageAuthorizationCode(deps(() => Promise.resolve("owner")))();
      assert.ok(staged);
      assert.equal(timedWindowOpen("http://127.0.0.1:1"), true, "the code is waiting");
      await staged.attempt();
      assert.equal(timedWindowOpen("http://127.0.0.1:1"), false, "the exchange closes the window");
    });
    await scripted(approvalAnswers("g-4"), async () => {
      const staged = await stageAuthorizationCode(deps(() => Promise.resolve("owner")))();
      assert.ok(staged);
      assert.equal(timedWindowOpen("http://127.0.0.1:1"), true);
      Date.now = () => realNow() + 50_000;
      assert.equal(timedWindowOpen("http://127.0.0.1:1"), false, "a code past the age the kit will exchange it at holds nothing");
    });
  } finally {
    Date.now = realNow;
  }
});
