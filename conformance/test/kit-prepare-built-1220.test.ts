// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// `launch prepare` names what `up` builds (adapter contract section 6.4): the run accepts a signed item only when this
// report equals the kit's pins. The product is digested from the product's own files at the commit built, so a commit
// that changes only the kit keeps the digest; Account is the commit of the checkout `up` runs.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

const launch = new URL("../v3/launch", import.meta.url).pathname;
const repo = new URL("../../", import.meta.url).pathname;
const git = (...args: string[]) => execFileSync("git", ["-C", repo, ...args], { encoding: "utf8" }).trim();

const scratch = mkdtempSync(join(tmpdir(), "kit-prepare-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

const prepare = (env: Record<string, string>) =>
  spawnSync(launch, ["prepare"], {
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", PDPP_STATE_DIR: mkdtempSync(join(scratch, "state-")), ...env },
  });

/** A stand-in Account checkout: a git repository with one committed file in apps/account. */
const accountCheckout = () => {
  const dir = mkdtempSync(join(scratch, "account-"));
  const run = (...args: string[]) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8" }).trim();
  mkdirSync(join(dir, "apps", "account"), { recursive: true });
  writeFileSync(join(dir, "apps", "account", "package.json"), "{}\n");
  run("init", "-q");
  run("add", ".");
  run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "account");
  return { dir, head: run("rev-parse", "HEAD") };
};

const lastLine = (stdout: string) => stdout.trimEnd().split("\n").at(-1) ?? "";

test("prepare reports the product digest of the commit built and the Account checkout's commit", () => {
  const head = git("rev-parse", "HEAD");
  const account = accountCheckout();
  // A folder beside apps/account (a per-instance slot) is not the code of the commit and does not count.
  mkdirSync(join(account.dir, "apps", "account-slot-p1"));
  writeFileSync(join(account.dir, "apps", "account-slot-p1", "x"), "");
  const result = prepare({ VANA_PS_COMMIT: head, VANA_ACCOUNT_CHECKOUT: account.dir });
  assert.equal(result.status, 0, result.stderr);
  const built = JSON.parse(lastLine(result.stdout)).built;
  assert.match(built.product, /^sha256:[a-f0-9]{64}$/u);
  assert.deepEqual(built.components, { account: account.head });
});

test("prepare reports nothing it cannot name: no Account checkout, or a second ref merged into the build", () => {
  const head = git("rev-parse", "HEAD");
  const noAccount = prepare({ VANA_PS_COMMIT: head, VANA_ACCOUNT_CHECKOUT: join(tmpdir(), "no-such-account-checkout") });
  assert.equal(noAccount.status, 0, noAccount.stderr);
  assert.equal(noAccount.stdout.trim(), "");
  assert.match(noAccount.stderr, /no Account checkout/u);

  const merged = prepare({ VANA_PS_COMMIT: head, VANA_ACCOUNT_CHECKOUT: accountCheckout().dir, PDPP_VANA_RS_REF: head });
  assert.equal(merged.status, 0, merged.stderr);
  assert.equal(merged.stdout.trim(), "");
  assert.match(merged.stderr, /second ref/u);
});

test("prepare reports nothing when the code that runs may not be the commit it would name", () => {
  const head = git("rev-parse", "HEAD");
  // A branch name can move before the build.
  const named = prepare({ VANA_PS_COMMIT: "HEAD", VANA_ACCOUNT_CHECKOUT: accountCheckout().dir });
  assert.equal(named.status, 0, named.stderr);
  assert.equal(named.stdout.trim(), "");
  assert.match(named.stderr, /not a full commit id/u);

  // A changed tracked file in the Account checkout.
  const edited = accountCheckout();
  writeFileSync(join(edited.dir, "apps", "account", "package.json"), '{"changed":true}\n');
  const fromEdited = prepare({ VANA_PS_COMMIT: head, VANA_ACCOUNT_CHECKOUT: edited.dir });
  assert.equal(fromEdited.status, 0, fromEdited.stderr);
  assert.equal(fromEdited.stdout.trim(), "");
  assert.match(fromEdited.stderr, /local changes/u);

  // A new file in apps/account, which `up` copies into the slot it runs.
  const added = accountCheckout();
  writeFileSync(join(added.dir, "apps", "account", "extra.ts"), "");
  const fromAdded = prepare({ VANA_PS_COMMIT: head, VANA_ACCOUNT_CHECKOUT: added.dir });
  assert.equal(fromAdded.status, 0, fromAdded.stderr);
  assert.equal(fromAdded.stdout.trim(), "");
  assert.match(fromAdded.stderr, /local changes/u);
});

test("prepare refuses a commit to build that the repository does not have", () => {
  const result = prepare({ VANA_PS_COMMIT: "0".repeat(40), VANA_ACCOUNT_CHECKOUT: accountCheckout().dir });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /is not in/u);
});
