// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// `launch prepare` names what `up` builds (adapter contract section 6.4): the run accepts a signed item only when this
// report equals the kit's pins. The product is digested from the product's own files at the commit built, so a commit
// that changes only the kit keeps the digest; Account is the commit of the checkout `up` runs.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const launch = new URL("../v3/launch", import.meta.url).pathname;
const repo = new URL("../../", import.meta.url).pathname;
const git = (...args: string[]) => execFileSync("git", ["-C", repo, ...args], { encoding: "utf8" }).trim();

const prepare = (env: Record<string, string>) =>
  spawnSync(launch, ["prepare"], {
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", PDPP_STATE_DIR: mkdtempSync(join(tmpdir(), "kit-prepare-")), ...env },
  });

const lastLine = (stdout: string) => stdout.trimEnd().split("\n").at(-1) ?? "";

test("prepare reports the product digest of the commit built and the Account checkout's commit", () => {
  const head = git("rev-parse", "HEAD");
  const result = prepare({ VANA_PS_COMMIT: head, VANA_ACCOUNT_CHECKOUT: repo });
  assert.equal(result.status, 0, result.stderr);
  const built = JSON.parse(lastLine(result.stdout)).built;
  assert.match(built.product, /^sha256:[a-f0-9]{64}$/u);
  assert.deepEqual(built.components, { account: head });
});

test("prepare reports nothing it cannot name: no Account checkout, or a second ref merged into the build", () => {
  const head = git("rev-parse", "HEAD");
  const noAccount = prepare({ VANA_PS_COMMIT: head, VANA_ACCOUNT_CHECKOUT: join(tmpdir(), "no-such-account-checkout") });
  assert.equal(noAccount.status, 0, noAccount.stderr);
  assert.equal(noAccount.stdout.trim(), "");
  assert.match(noAccount.stderr, /no Account checkout/u);

  const merged = prepare({ VANA_PS_COMMIT: head, VANA_ACCOUNT_CHECKOUT: repo, PDPP_VANA_RS_REF: head });
  assert.equal(merged.stdout.trim(), "");
  assert.match(merged.stderr, /second ref/u);
});

test("prepare refuses a commit to build that the repository does not have", () => {
  const result = prepare({ VANA_PS_COMMIT: "0".repeat(40), VANA_ACCOUNT_CHECKOUT: repo });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /is not in/u);
});
