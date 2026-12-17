// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The stored-token control (isolated control): the kind of a grant's stored access tokens is rewritten in the stopped
// server's own store file, under the product's own column check, and read back from the file.

import assert from "node:assert/strict";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { withUnrecognizedTokenKind } from "../src/vana-ps-disposable.ts";
import { setStoredKindOfToken, setStoredTokenKind } from "../src/vana-ps-stored-token.ts";

async function store() {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-stored-token-test-"));
  const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
  // The product's table restricts the kind to its own two.
  db.exec(`CREATE TABLE pdpp_access_tokens (token_hash TEXT PRIMARY KEY, grant_id TEXT,
    token_kind TEXT NOT NULL CHECK (token_kind IN ('owner','client')));
    INSERT INTO pdpp_access_tokens VALUES ('h1', 'g1', 'client'), ('h2', 'g2', 'client');`);
  db.close();
  const kinds = () => {
    const reader = new DatabaseSync(join(dir, "pdpp-auth.db"));
    try {
      return reader
        .prepare("SELECT grant_id, token_kind FROM pdpp_access_tokens ORDER BY grant_id")
        .all()
        .map((row) => ({ ...row }));
    } finally {
      reader.close();
    }
  };
  return { dir, kinds };
}

test("only the named grant's stored token takes the new kind, and the file reads back as written", async () => {
  const { dir, kinds } = await store();
  assert.deepEqual(setStoredTokenKind(dir, "g1", "companion-profile-kind"), { grantId: "g1", kinds: ["companion-profile-kind"] });
  assert.deepEqual(kinds(), [
    { grant_id: "g1", token_kind: "companion-profile-kind" },
    { grant_id: "g2", token_kind: "client" },
  ]);
});

test("an owner token has no grant: its own stored row, found by the token's digest, takes the new kind", async () => {
  const { dir, kinds } = await store();
  assert.equal(setStoredKindOfToken(dir, "h2", "companion-profile-kind"), "companion-profile-kind");
  assert.deepEqual(kinds(), [
    { grant_id: "g1", token_kind: "client" },
    { grant_id: "g2", token_kind: "companion-profile-kind" },
  ]);
  assert.throws(() => setStoredKindOfToken(dir, "no-such-digest", "x"), /\S/u);
});

test("a grant with no stored access token is refused rather than reported as changed", async () => {
  const { dir } = await store();
  assert.throws(() => setStoredTokenKind(dir, "g9", "x"), /holds no access token of grant g9/u);
});

test("the control issues through the adapter's ordinary route, restarts the stopped server on the rewritten store, and returns that token", async () => {
  const { dir, kinds } = await store();
  const log: string[] = [];
  const adapter = {
    async issueGrant(request: unknown) {
      log.push(`issue ${JSON.stringify(request)}`);
      return { accessToken: "token-g1", grantId: "g1" };
    },
  };
  const proc = {
    async restart(whileStopped?: (stateDir: string) => Promise<void>) {
      log.push("stop");
      await whileStopped?.(dir);
      log.push("start");
    },
  };
  const wrapped = withUnrecognizedTokenKind(adapter as never, proc as never) as unknown as {
    tokenWithIntrospectedKind: (kind: string, request: unknown) => Promise<{ accessToken: string; isolatedControl?: string } | null>;
  };
  const result = await wrapped.tokenWithIntrospectedKind("companion-profile-kind", { streams: [] });
  assert.equal(result?.accessToken, "token-g1");
  // The result record labels the token as made by a fault from outside the product.
  assert.match(result?.isolatedControl ?? "", /stored token kind/);
  assert.deepEqual(log, ['issue {"streams":[]}', "stop", "start"]);
  assert.equal((kinds()[0] as { token_kind: string }).token_kind, "companion-profile-kind");
  assert.equal((kinds()[1] as { token_kind: string }).token_kind, "client");
});

test("no token is returned when the adapter issued no grant, and the server is not restarted", async () => {
  const adapter = { async issueGrant() { return null; } };
  const proc = { async restart() { throw new Error("must not restart"); } };
  const wrapped = withUnrecognizedTokenKind(adapter as never, proc as never) as unknown as {
    tokenWithIntrospectedKind: (kind: string, request: unknown) => Promise<unknown>;
  };
  assert.equal(await wrapped.tokenWithIntrospectedKind("x", {}), null);
});
