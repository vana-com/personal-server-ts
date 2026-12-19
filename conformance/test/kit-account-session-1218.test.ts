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

test("the kit declares the second owner the launcher provisions, in the first owner's form", () => {
  const base = JSON.parse(readFileSync(new URL("../v3/parameters.base.json", import.meta.url), "utf8")) as {
    configurations: { builds: string[] };
    identities: Record<string, { credential?: string; subject?: string; presentation?: { kind: string; name?: string } }>;
    launcher: { envNames: string[] };
  };
  const pages = JSON.parse(readFileSync(new URL("../v3/parts/pages.json", import.meta.url), "utf8")) as {
    identities: Record<string, { pageSession?: { name: string; credential: string; at?: string }; signerKey?: string }>;
    launcher: { envNames: string[] };
  };
  const declaration = JSON.parse(readFileSync(new URL("../v3/declaration.json", import.meta.url), "utf8")) as {
    notOffered: { action: string }[];
  };
  assert.ok(base.configurations.builds.includes("secondOwner"), "the launcher builds the secondOwner configuration");
  assert.deepEqual(base.identities.secondOwner, {
    credential: "${SECOND_OWNER_SESSION}",
    subject: "${SECOND_OWNER_ADDRESS}",
    presentation: { kind: "cookie", name: "vana_account_session" },
  });
  assert.deepEqual(pages.identities.secondOwner?.pageSession, {
    name: "vana_account_session",
    credential: "${SECOND_OWNER_SESSION}",
    at: "{app}/apps",
  });
  assert.equal(pages.identities.secondOwner?.signerKey, "${SECOND_OWNER_SIGNER_KEY}");
  for (const name of ["SECOND_OWNER_SESSION", "SECOND_OWNER_ADDRESS"]) assert.ok(base.launcher.envNames.includes(name), name);
  assert.ok(pages.launcher.envNames.includes("SECOND_OWNER_SIGNER_KEY"));
  assert.ok(!declaration.notOffered.some(({ action }) => action === "identities.secondOwner"), "secondOwner is offered, not listed as not offered");
  const launch = readFileSync(new URL("../v3/launch", import.meta.url), "utf8");
  for (const name of ["SECOND_OWNER_SESSION", "SECOND_OWNER_ADDRESS", "SECOND_OWNER_SIGNER_KEY"]) {
    assert.match(launch, new RegExp(`"${name}"`, "u"), `launch writes ${name} to the env file`);
  }
  assert.match(launch, /"secondOwner"/u, "launch accepts the secondOwner configuration");
  const account = readFileSync(script, "utf8");
  assert.match(account, /PDPP_VANA_OWNER2_ADDRESS/u, "vana-account.sh env names the second owner's address");
});

test("writing a session's digest again, when Account's database kept the row, is not an error", () => {
  const text = readFileSync(script, "utf8");
  const inserts = text.match(/INSERT INTO vana_account_sessions[\s\S]*?>\/dev\/null/gu) ?? [];
  assert.equal(inserts.length, 2, "one insert for each owner's session");
  for (const insert of inserts) {
    assert.match(insert, /ON CONFLICT DO NOTHING/u);
  }
});

test("an Account left running for another owner or Personal Server is started again, and the owner's wallet row takes the new address", () => {
  const text = readFileSync(script, "utf8");
  assert.match(text, /\[ "\$\(cat "\$STATE_DIR\/next\.owner" 2>\/dev\/null\)" != "\$OWNER_ADDRESS \$PS_PORT" \]/u);
  assert.match(text, /printf '%s %s' "\$OWNER_ADDRESS" "\$PS_PORT" >"\$STATE_DIR\/next\.owner"/u);
  assert.match(text, /'\$OWNER_ADDRESS', true, now\(\)\)\s+ON CONFLICT \(id\) DO UPDATE SET address = EXCLUDED\.address/u);
});
