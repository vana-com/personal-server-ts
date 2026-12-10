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

test("AS-12 and the staged-schema case of RS-32 run on the disposable server and restart after a publish", async () => {
  const { DISPOSABLE_DECLARATION_CASES, DISPOSABLE_NO_RESTART_CASES } = await import("../src/vana-ps-disposable.ts");
  for (const id of ["AS-12/authorization-family-declared-view-field-membership", "RS-32/staged-current-schema-does-not-affect-denial"]) {
    assert.ok(DISPOSABLE_DECLARATION_CASES.has(id), id);
    assert.equal(DISPOSABLE_NO_RESTART_CASES.has(id), false, id);
  }
});

test("the restarted declaration reader returns the product's stream metadata views unchanged, with the current boot credential", async () => {
  const { restartedDeclarationReader } = await import("../src/vana-s-crvf.ts");
  const seen: string[] = [];
  let boot = "boot-2";
  const views = [{ id: "overview", fields: ["title"] }];
  const http: typeof fetch = async (input, init) => {
    const url = String(input);
    seen.push(`${init?.method ?? "GET"} ${url} ${new Headers(init?.headers).get("authorization")}`);
    return url.endsWith("/pdpp/v1/owner/token")
      ? Response.json({ access_token: "owner-1" })
      : Response.json({ object: "stream_metadata", name: "books", views });
  };
  const read = restartedDeclarationReader({ baseUrl: "http://x.test", http, ownerBootstrapToken: () => boot }, "books");
  assert.deepEqual(await read("urn:s", "r1"), { source: { id: "urn:s" }, streams: [{ name: "books", views }] });
  assert.deepEqual(seen, ["POST http://x.test/pdpp/v1/owner/token Bearer boot-2", "GET http://x.test/v1/streams/books Bearer owner-1"]);
  boot = "boot-3";
  await read("urn:s", "r1");
  assert.equal(seen[2], "POST http://x.test/pdpp/v1/owner/token Bearer boot-3");
});

test("a stream the restarted product does not serve stops the read naming its answer", async () => {
  const { restartedDeclarationReader } = await import("../src/vana-s-crvf.ts");
  const http: typeof fetch = async (input) =>
    String(input).endsWith("/pdpp/v1/owner/token") ? Response.json({ access_token: "o" }) : new Response("{}", { status: 404 });
  const read = restartedDeclarationReader({ baseUrl: "http://x.test", http, ownerBootstrapToken: () => "b" }, "books");
  await assert.rejects(read("urn:s", "r"), /answered 404/);
});
