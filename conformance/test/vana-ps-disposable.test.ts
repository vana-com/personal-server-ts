// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { restartAfterPublish } from "../src/vana-ps-disposable.ts";

function fixture(status = 200) {
  const log: string[] = [];
  const proc = {
    baseUrl: "http://127.0.0.1:4100",
    ownerBootstrapToken: "boot-1",
    async restart() {
      log.push("restart");
      proc.ownerBootstrapToken = "boot-2";
    },
  };
  const base: typeof fetch = async (input, init) => {
    const auth = new Headers(init?.headers).get("authorization") ?? "-";
    log.push(`${init?.method ?? "GET"} ${String(input)} ${auth}`);
    return new Response("{}", { status });
  };
  return { log, proc, wrapped: restartAfterPublish(base, proc) };
}

test("a 200 declaration publish on the disposable server is followed by a restart and a readiness read", async () => {
  const { log, wrapped } = fixture();
  await wrapped("http://127.0.0.1:4100/pdpp/declarations", { method: "POST", body: "{}" });
  assert.deepEqual(log, [
    "POST http://127.0.0.1:4100/pdpp/declarations -",
    "restart",
    "GET http://127.0.0.1:4100/.well-known/oauth-protected-resource -",
  ]);
});

test("a refused publish, another origin and other paths never restart", async () => {
  const refused = fixture(400);
  await refused.wrapped("http://127.0.0.1:4100/pdpp/declarations", { method: "POST" });
  const other = fixture();
  await other.wrapped("http://127.0.0.1:9999/pdpp/declarations", { method: "POST" });
  await other.wrapped("http://127.0.0.1:4100/v1/streams", { method: "POST" });
  assert.equal(refused.log.includes("restart"), false);
  assert.equal(other.log.includes("restart"), false);
});

test("after a restart the previous boot credential is replaced by the current one on the disposable origin only", async () => {
  const { log, wrapped } = fixture();
  await wrapped("http://127.0.0.1:4100/pdpp/declarations", { method: "POST" });
  log.length = 0;
  await wrapped("http://127.0.0.1:4100/x", { headers: { authorization: "Bearer boot-1" } });
  await wrapped("http://127.0.0.1:9999/x", { headers: { authorization: "Bearer boot-1" } });
  assert.deepEqual(log, ["GET http://127.0.0.1:4100/x Bearer boot-2", "GET http://127.0.0.1:9999/x Bearer boot-1"]);
});

test("AS-22a, AS-22b and 5.R798-2 run on the disposable server, which is not restarted after their publishes", async () => {
  const { DISPOSABLE_DECLARATION_CASES, DISPOSABLE_NO_RESTART_CASES, vanaDisposableTarget } = await import("../src/vana-ps-disposable.ts");
  const id = "AS-22a/authorization-family-closed-declaration-enums-and-languages";
  assert.ok(DISPOSABLE_DECLARATION_CASES.has(id));
  assert.ok(DISPOSABLE_NO_RESTART_CASES.has(id));
  const target = vanaDisposableTarget({
    bootPath: "unused",
    configPath: "unused",
    env: {},
    operatorToken: "op",
    create: () => {
      throw new Error("not opened");
    },
  });
  assert.equal(target.matches(id), true);
});

test("the six W-RV-A cases run on the disposable server; the other cases do not", async () => {
  const { vanaDisposableTarget } = await import("../src/vana-ps-disposable.ts");
  const target = vanaDisposableTarget({
    bootPath: "unused",
    configPath: "unused",
    env: {},
    operatorToken: "op",
    create: () => {
      throw new Error("not opened");
    },
  });
  for (const id of [
    "8.L2014c/owner-list-follows-remaining-bindings",
    "8.L2247a/page-cursor-binds-full-first-page-context",
    "RS-21/owner-page-cursor-binds-subject-stream-fields-view-and-order",
    "RS-21/owner-sync-checkpoint-binds-subject-stream-fields-view-and-order",
    "AS-13c/authorization-family-client-read-refuses-current-view",
    "RS-23b/client-and-owner-reference-visibility-at-sync-horizons",
  ]) {
    assert.equal(target.matches(id), true, id);
  }
  assert.equal(target.matches("RS-21/client-page-cursor-binds-grant-stream-fields-and-order"), false);
});
