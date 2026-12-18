// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A restore case stops the product and starts it again on the same state folder, and Account comes up on a new database.
// The owner's browser keeps the session cookie it was given at the first start, so the restart must write that same
// token's digest again. Before, each start minted a new random token and the owner's review of a grant issued after the
// restore opened the sign-in page ("No page of the browser script matches the page the owner is on, /login").

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const lib = new URL("../scripts/account-session.sh", import.meta.url).pathname;
const script = new URL("../scripts/vana-account.sh", import.meta.url).pathname;
const sh = (code: string) => {
  const done = spawnSync("bash", ["-c", `. ${lib}; ${code}`], { encoding: "utf8" });
  assert.equal(done.status, 0, done.stderr);
  return done.stdout;
};

test("a second start of Account on the same state folder gives the owner's browser the same session token", () => {
  const dir = mkdtempSync(join(tmpdir(), "acct-session-"));
  try {
    const seed = join(dir, "session-seed");
    const first = sh(`session_seed ${seed}; session_token ${seed} 1`);
    const again = sh(`session_seed ${seed}; session_token ${seed} 1`);
    assert.match(first, /^as2_[A-Za-z0-9_-]{43}$/u);
    assert.equal(again, first);
    assert.notEqual(sh(`session_token ${seed} 2`), first, "the second owner has a session of their own");
    const other = join(dir, "other-seed");
    assert.notEqual(sh(`session_seed ${other}; session_token ${other} 1`), first, "another run's token differs");
    assert.equal((readFileSync(seed, "utf8")).trim().length, 64);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Account's stop keeps the seed and the second owner's key in a run's own state folder, and drops the sessions", () => {
  const text = readFileSync(script, "utf8");
  assert.match(text, /rm -f "\$STATE_DIR\/session-token" "\$STATE_DIR\/session-token-2" "\$STATE_DIR\/gateway-origins"/u);
  assert.match(text, /\[ -n "\$\{PDPP_VANA_ACCOUNT_STATE_DIR:-\}" \] \|\| rm -f "\$STATE_DIR\/session-seed" "\$STATE_DIR\/owner2-key"/u);
  assert.doesNotMatch(text, /openssl rand 32/u, "no start mints a random session token");
});

test("writing a session's digest again, when Account's database kept the row, is not an error", () => {
  const text = readFileSync(script, "utf8");
  const inserts = text.match(/INSERT INTO vana_account_sessions[\s\S]*?>\/dev\/null/gu) ?? [];
  assert.equal(inserts.length, 2, "one insert for each owner's session");
  for (const insert of inserts) {
    assert.match(insert, /ON CONFLICT DO NOTHING/u);
  }
});
