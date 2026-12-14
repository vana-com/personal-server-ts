// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { parseReadingToken, readAccount, readingToken } from "../scripts/account-reading.mjs";
import { createVanaTarget, VANA_TARGET_CONFIG } from "../src/vana-personal-server.ts";
import { INAPPLICABILITY_EVIDENCE_PACKAGES_TREE, vanaInapplicableFor } from "../src/vana-ps-inapplicable.ts";

const SRC = new URL("../src/", import.meta.url);
const TREE = INAPPLICABILITY_EVIDENCE_PACKAGES_TREE;
const HEX = /\b[0-9a-f]{10,40}\b/;
const accountLines = (rows: ReturnType<typeof vanaInapplicableFor>) =>
  rows.flatMap(({ evidence }) => evidence.filter(({ source }) => /Account/.test(source)));

test("no kit evidence code writes an Account commit as a literal", () => {
  // Static rows cite the Account tree the run executed, which the run reads; a constant goes stale the day Account moves.
  for (const file of ["vana-ps-inapplicable.ts", "vana-fan-f32.ts", "vana-p3-inapplicable.ts"]) {
    const text = readFileSync(new URL(file, SRC), "utf8");
    for (const [index, line] of text.split("\n").entries()) {
      if (/\b(Account|unity-surfaces|ACCOUNT_COMMIT)\b/.test(line) && HEX.test(line)) {
        assert.fail(`${file}:${index + 1} names an Account commit: ${line.trim().slice(0, 120)}`);
      }
    }
  }
});

test("the Account line cites the commit of the tree the run executed, whichever commit that is", () => {
  for (const commit of ["1".repeat(40), "abcdef0123456789abcdef0123456789abcdef01"]) {
    const lines = accountLines(vanaInapplicableFor(TREE, undefined, { commit, holds: true }));
    assert.ok(lines.length > 0);
    for (const { source } of lines) {
      assert.match(source, new RegExp(`Account at commit ${commit.slice(0, 12)} `));
      assert.deepEqual(source.match(new RegExp(HEX.source, "g")), [commit.slice(0, 12)]);
    }
  }
});

test("with no Account in front of the server the rows stay and cite no Account; with a reading that is stale they stand down", () => {
  const withReading = vanaInapplicableFor(TREE, undefined, { commit: "2".repeat(40), holds: true }).map(({ recordId }) => recordId);
  const without = vanaInapplicableFor(TREE);
  assert.deepEqual(without.map(({ recordId }) => recordId), withReading);
  assert.equal(accountLines(without).length, 0);
  const stale = vanaInapplicableFor(TREE, undefined, { commit: "3".repeat(40), holds: false });
  assert.equal(accountLines(stale).length, 0);
  // The retrieval rows are the ones that rest on Account's code; the rest keep their force.
  assert.ok(withReading.includes("AS-48a") && !stale.some(({ recordId }) => recordId === "AS-48a"));
  assert.ok(stale.some(({ recordId }) => recordId === "8.17-18"));
  assert.throws(() => vanaInapplicableFor(TREE, undefined, { commit: "72e6ff62246c", holds: true }), /40-hex/);
});

test("the run takes the Account commit from its reading", () => {
  const env = {
    PDPP_VANA_BASE_URL: "http://127.0.0.1:8420",
    PDPP_VANA_TARGET_VERSION: "abc123",
    PDPP_VANA_OWNER_TOKEN: "owner",
    PDPP_VANA_OPERATOR_TOKEN: "operator",
    PDPP_VANA_BLOB_ID: "blob",
    PDPP_VANA_OUT_OF_GRANT_BLOB_ID: "other",
    PDPP_VANA_BLOB_SHA256: "0".repeat(64),
    PDPP_VANA_BLOB_SIZE: "1",
    PDPP_VANA_DISPOSABLE_INSTANCE: "disposable-instance",
    PDPP_VANA_TARGET_PACKAGES_TREE: TREE,
    PDPP_VANA_ACCOUNT_READING: readingToken({ commit: "4".repeat(40), holds: true }),
  };
  const rows = createVanaTarget(VANA_TARGET_CONFIG, env).declarations?.inapplicable ?? [];
  const lines = accountLines(rows);
  assert.ok(lines.length > 0);
  assert.ok(lines.every(({ source }) => source.includes("Account at commit 444444444444 ")));
});

test("a reading token round-trips and anything else is no reading", () => {
  const reading = { commit: "5".repeat(40), holds: false };
  assert.deepEqual(parseReadingToken(readingToken(reading)), reading);
  for (const bad of [undefined, "", "holds", `${"5".repeat(12)} holds`, `${"5".repeat(40)} maybe`]) assert.equal(parseReadingToken(bad), null);
});

const git = (dir: string, ...args: string[]) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8" }).trim();

test("the reading holds only while every file read is unchanged and no other file fetches and names a declaration", () => {
  const dir = mkdtempSync(join(tmpdir(), "account-reading-"));
  git(dir, "init", "-q");
  const consent = join(dir, "apps/account/src/lib/pdpp-consent");
  mkdirSync(consent, { recursive: true });
  writeFileSync(join(consent, "owner.ts"), "await fetch(url, { method: 'HEAD' });\n");
  writeFileSync(join(consent, "plain.ts"), "export const x = 1;\n");
  git(dir, "add", "-A");
  git(dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "read");
  const read = { "apps/account/src/lib/pdpp-consent/owner.ts": [git(dir, "rev-parse", "HEAD:apps/account/src/lib/pdpp-consent/owner.ts")] };
  const first = readAccount(dir, { read });
  assert.deepEqual([first.holds, first.problems], [true, []]);
  assert.equal(first.commit, git(dir, "rev-parse", "HEAD"));
  // An uncommitted edit voids it.
  writeFileSync(join(consent, "plain.ts"), "export const x = 2;\n");
  assert.match(readAccount(dir, { read }).problems.join(), /uncommitted/);
  git(dir, "checkout", "-q", "--", ".");
  // A file read that changed.
  writeFileSync(join(consent, "owner.ts"), "await fetch(url, { method: 'GET' });\n");
  git(dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qam", "edit");
  assert.match(readAccount(dir, { read }).problems.join(), /owner\.ts changed since it was read/);
  // ...unless that version was read too.
  const edited = git(dir, "rev-parse", "HEAD:apps/account/src/lib/pdpp-consent/owner.ts");
  const bothRead = { "apps/account/src/lib/pdpp-consent/owner.ts": [...(read["apps/account/src/lib/pdpp-consent/owner.ts"] ?? []), edited] };
  assert.deepEqual(readAccount(dir, { read: bothRead }).problems, []);
  // A new file in the consent code that can fetch.
  writeFileSync(join(consent, "owner.ts"), "await fetch(url, { method: 'HEAD' });\n");
  writeFileSync(join(consent, "new.ts"), "await fetch(other);\n");
  git(dir, "add", "-A");
  git(dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "new");
  assert.match(readAccount(dir, { read }).problems.join(), /new\.ts makes or names a fetch and was not read/);
  // Outside the consent code, a file that both fetches and names a declaration.
  git(dir, "rm", "-q", "apps/account/src/lib/pdpp-consent/new.ts");
  mkdirSync(join(dir, "packages/x"), { recursive: true });
  writeFileSync(join(dir, "packages/x/pull.ts"), "// load the declaration\nawait fetch(declarationUrl);\n");
  git(dir, "add", "-A");
  git(dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "outside");
  assert.match(readAccount(dir, { read }).problems.join(), /packages\/x\/pull\.ts makes or names a fetch/);
});
