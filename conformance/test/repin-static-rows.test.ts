// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
// @ts-expect-error The script is plain JavaScript.
import { citedFiles, judgeRows } from "../scripts/repin-static-rows.mjs";
import { INAPPLICABILITY_EVIDENCE_PACKAGES_TREE, STATIC_ROW_ABSENCES, vanaInapplicable } from "../src/vana-ps-inapplicable.ts";

const script = join(dirname(fileURLToPath(import.meta.url)), "../scripts/repin-static-rows.mjs");

test("every declared static row cites a product file, so the pin can be checked", () => {
  for (const row of vanaInapplicable) {
    assert.ok(citedFiles(row).length > 0, `${row.recordId} cites no packages/ file`);
  }
  assert.deepEqual(
    citedFiles({ evidence: [{ source: "tree abc packages/core/src/a.ts:12-20; packages/b.json", observation: "x" }, { source: "PDPP Core spec-core.md:5", observation: "y" }] }),
    ["packages/core/src/a.ts", "packages/b.json"]
  );
  for (const absence of STATIC_ROW_ABSENCES) {
    for (const id of absence.rows) assert.ok(vanaInapplicable.some((row) => row.recordId === id), `${id} is not a declared row`);
  }
});

test("judgeRows names each row whose cited file changed or is gone, and a row that cites nothing", () => {
  const rows = [
    { recordId: "A", evidence: [{ source: "tree packages/x.ts:1", observation: "o" }] },
    { recordId: "B", evidence: [{ source: "tree packages/y.ts:1", observation: "o" }] },
    { recordId: "C", evidence: [{ source: "only Core", observation: "o" }] },
    { recordId: "D", evidence: [{ source: "tree packages/z.ts:1", observation: "o" }] },
  ];
  const blobs: Record<string, string | null> = { "old:packages/x.ts": "1", "new:packages/x.ts": "1", "old:packages/y.ts": "1", "new:packages/y.ts": "2", "old:packages/z.ts": "1", "new:packages/z.ts": null };
  const { stale } = judgeRows({ rows, absences: [], pinned: "old", current: "new", blob: (t: string, p: string) => blobs[`${t}:${p}`] ?? null, hits: () => [] });
  assert.deepEqual(stale.map(({ row, why }: { row: string; why: string }) => [row, why.split(" ").slice(0, 2).join(" ")]), [
    ["B", "packages/y.ts changed"],
    ["C", "cites no"],
    ["D", "packages/z.ts is"],
  ]);
});

test("a code hit for something a row says is absent makes the rows stale", () => {
  const rows = [{ recordId: "A", evidence: [{ source: "tree packages/x.ts:1", observation: "o" }] }];
  const absence = { rows: ["A"], claim: "nothing calls f", pattern: "f", paths: ["packages"] };
  const { stale } = judgeRows({ rows, absences: [absence], pinned: "old", current: "new", blob: () => "1", hits: () => ["packages/q.ts:3:f()"] });
  assert.equal(stale.length, 1);
  assert.match(stale[0].why, /nothing calls f, but packages\/q\.ts:3/);
});

/** A throwaway repository whose `packages/` tree is committed, and a rows module that cites one of its files. */
function fixture() {
  const repo = mkdtempSync(join(tmpdir(), "repin-"));
  const git = (...args: string[]) => execFileSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { encoding: "utf8" }).trim();
  git("init", "-q");
  mkdirSync(join(repo, "packages/core"), { recursive: true });
  writeFileSync(join(repo, "packages/core/cited.ts"), "export const a = 1;\n");
  writeFileSync(join(repo, "packages/core/other.ts"), "export const b = 1;\n");
  git("add", "-A");
  git("commit", "-q", "-m", "one");
  const pinned = git("rev-parse", "HEAD:packages");
  const module = join(repo, "rows.mjs");
  writeFileSync(
    module,
    `export const INAPPLICABILITY_EVIDENCE_PACKAGES_TREE = "${pinned}";
export const vanaInapplicable = [{ recordId: "R1", evidence: [{ source: "tree packages/core/cited.ts:1", observation: "o" }] }];
export const HELD_BACK_ROW_IDS = [];
export const STATIC_ROW_ABSENCES = [{ rows: ["R1"], claim: "nothing calls forbidden", pattern: "forbidden\\\\(", paths: ["packages"] }];
`
  );
  const run = (...extra: string[]) => spawnSync("node", [script, "--repo", repo, "--module", module, ...extra], { encoding: "utf8" });
  const commit = (message: string) => {
    git("add", "-A");
    git("commit", "-q", "-m", message);
    return git("rev-parse", "HEAD:packages");
  };
  return { repo, module, pinned, run, commit };
}

test("the script moves the pin when only files no row cites have changed", () => {
  const { repo, module, pinned, run, commit } = fixture();
  writeFileSync(join(repo, "packages/core/other.ts"), "export const b = 2;\n");
  const next = commit("two");
  assert.notEqual(next, pinned);
  const result = run();
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, new RegExp(`pin moved ${pinned} -> ${next}`));
  assert.match(readFileSync(module, "utf8"), new RegExp(`PACKAGES_TREE = "${next}"`));
  assert.match(run().stdout, /pin already current/);
});

test("a row whose cited file changed is held back and the pin still moves for the others", () => {
  const { repo, module, pinned, run, commit } = fixture();
  writeFileSync(
    module,
    readFileSync(module, "utf8").replace(
      "];\nexport const HELD",
      `, { recordId: "R2", evidence: [{ source: "tree packages/core/other.ts:1", observation: "o" }] }];\nexport const HELD`
    ).replace('rows: ["R1"]', 'rows: ["R1", "R2"]')
  );
  writeFileSync(join(repo, "packages/core/cited.ts"), "export const a = 2;\n");
  const next = commit("two");
  const result = run();
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /static row R1: packages\/core\/cited\.ts changed/);
  assert.match(result.stdout, /STATIC ROWS HELD BACK: R1/);
  const written = readFileSync(module, "utf8");
  assert.match(written, new RegExp(`PACKAGES_TREE = "${next}"`));
  assert.notEqual(next, pinned);
  assert.match(written, /HELD_BACK_ROW_IDS = \["R1"\]/);
  // A held-back row is not judged again, and the rows that hold stay quiet.
  assert.match(run().stdout, /pin already current/);
});

test("code the evidence says is absent holds the row back, and under --check edits nothing", () => {
  const { repo, module, pinned, run, commit } = fixture();
  writeFileSync(join(repo, "packages/core/other.ts"), "forbidden();\n");
  commit("two");
  const check = run("--check");
  assert.equal(check.status, 0);
  assert.match(check.stdout, /nothing calls forbidden, but HEAD:packages\/core\/other\.ts:1/);
  assert.match(check.stdout, /STATIC ROWS HELD BACK: R1/);
  assert.match(readFileSync(module, "utf8"), new RegExp(`PACKAGES_TREE = "${pinned}"`));
});

test("--check reports the move without editing the pin", () => {
  const { repo, module, pinned, run, commit } = fixture();
  writeFileSync(join(repo, "packages/core/other.ts"), "export const b = 3;\n");
  commit("two");
  const result = run("--check");
  assert.equal(result.status, 0);
  assert.match(result.stdout, /pin would move/);
  assert.match(readFileSync(module, "utf8"), new RegExp(`PACKAGES_TREE = "${pinned}"`));
});

test("a pin that is not in the repository is stale, not moved", () => {
  const { module, run } = fixture();
  writeFileSync(module, readFileSync(module, "utf8").replace(/"[0-9a-f]{40}"/, `"${"a".repeat(40)}"`));
  const result = run();
  assert.equal(result.status, 2);
  assert.match(result.stdout, /pinned tree .* is not in this repository/);
  assert.match(result.stdout, /STATIC ROWS STALE: R1/);
});

test("the checked-in pin is a tree object name", () => {
  assert.match(INAPPLICABILITY_EVIDENCE_PACKAGES_TREE, /^[0-9a-f]{40}$/);
});
