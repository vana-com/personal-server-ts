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
import { citedFiles, citedSpans, judgeRows } from "../scripts/repin-static-rows.mjs";
import { INAPPLICABILITY_EVIDENCE_PACKAGES_TREE, STATIC_ROW_ABSENCES, vanaInapplicable, vanaStaticRows } from "../src/vana-ps-inapplicable.ts";

const script = join(dirname(fileURLToPath(import.meta.url)), "../scripts/repin-static-rows.mjs");

test("every declared static row cites a product file, so the pin can be checked", () => {
  // Every static row the kit declares goes through the check. Slice f32 and packet P3 keep none: each rule they excused now
  // ends in a reply the suite read, a signed declaration or "not run".
  assert.deepEqual(vanaStaticRows, vanaInapplicable);
  for (const row of vanaStaticRows) {
    assert.ok(citedFiles(row).length > 0, `${row.recordId} cites no packages/ file`);
  }
  assert.deepEqual(
    citedFiles({ evidence: [{ source: "tree abc packages/core/src/a.ts:12-20; packages/b.json", observation: "x" }, { source: "PDPP Core spec-core.md:5", observation: "y" }] }),
    ["packages/core/src/a.ts", "packages/b.json"]
  );
  for (const absence of STATIC_ROW_ABSENCES) {
    for (const id of absence.rows) assert.ok(vanaStaticRows.some((row) => row.recordId === id), `${id} is not a declared row`);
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

test("citedSpans reads each file's cited line spans, and a citation without lines means the whole file", () => {
  const spans = citedSpans({
    evidence: [
      { source: "tree packages/a.ts:23-26,65-68", observation: "o" },
      { source: "tree packages/b.ts:7; packages/c.ts", observation: "o" },
      { source: "tree packages/c.ts:3-4", observation: "o" },
    ],
  });
  assert.deepEqual([...spans], [
    ["packages/a.ts", [[23, 26], [65, 68]]],
    ["packages/b.ts", [[7, 7]]],
    ["packages/c.ts", null],
  ]);
});

test("judgeRows keeps a row whose cited lines are unchanged, in place or moved by lines above them, and holds it when they changed", () => {
  const files: Record<string, string[]> = {
    "old:packages/x.ts": ["a", "b", "c", "d"],
    "new:packages/x.ts": ["a", "b", "c", "d", "added below the span"],
    "old:packages/y.ts": ["a", "b", "c"],
    "new:packages/y.ts": ["a", "B", "c"],
    "old:packages/z.ts": ["a", "b"],
    "new:packages/z.ts": ["inserted above", "a", "b"],
    "old:packages/w.ts": ["a", "b"],
    "new:packages/w.ts": ["x", "a", "B"],
    "old:packages/v.ts": ["p", "q"],
    "new:packages/v.ts": ["new", "p", "q", "p", "q"],
  };
  const rows = [
    { recordId: "OUTSIDE", evidence: [{ source: "tree packages/x.ts:2-3", observation: "o" }] },
    { recordId: "INSIDE", evidence: [{ source: "tree packages/y.ts:1-3", observation: "o" }] },
    { recordId: "SHIFTED", evidence: [{ source: "tree packages/z.ts:1-2", observation: "o" }] },
    { recordId: "MOVED-AND-CHANGED", evidence: [{ source: "tree packages/w.ts:1-2", observation: "o" }] },
    { recordId: "AMBIGUOUS", evidence: [{ source: "tree packages/v.ts:1-2", observation: "o" }] },
    { recordId: "WHOLE", evidence: [{ source: "tree packages/x.ts", observation: "o" }] },
  ];
  const { stale, kept } = judgeRows({
    rows,
    absences: [],
    pinned: "old",
    current: "new",
    blob: (t: string, p: string) => (files[`${t}:${p}`] ? `${t}-${p}` : null),
    lines: (t: string, p: string) => files[`${t}:${p}`] ?? null,
    hits: () => [],
  });
  assert.deepEqual(kept.map(({ row, why }: { row: string; why: string }) => [row, why.split(" ").slice(0, 2).join(" ")]), [
    ["OUTSIDE", "packages/x.ts:2-3 unchanged"],
    ["SHIFTED", "packages/z.ts:1-2 unchanged"],
  ]);
  // A pure line shift (lines added above the cited span) holds on the cited text and names where it now reads.
  assert.match(kept[1].why, /now at packages\/z\.ts:2-3/);
  assert.doesNotMatch(kept[0].why, /now at/);
  assert.deepEqual(stale.map(({ row, why }: { row: string; why: string }) => [row, why]), [
    ["INSIDE", "packages/y.ts:1-3 changed"],
    // The cited text is gone, or reads in two places so the citation no longer names one.
    ["MOVED-AND-CHANGED", "packages/w.ts:1-2 changed"],
    ["AMBIGUOUS", "packages/v.ts:1-2 changed"],
    ["WHOLE", "packages/x.ts changed"],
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
  assert.match(result.stdout, /static row R1: packages\/core\/cited\.ts:1 changed/);
  assert.match(result.stdout, /STATIC ROWS HELD BACK: R1/);
  const written = readFileSync(module, "utf8");
  assert.match(written, new RegExp(`PACKAGES_TREE = "${next}"`));
  assert.notEqual(next, pinned);
  assert.match(written, /HELD_BACK_ROW_IDS = \["R1"\]/);
  // A held-back row is not judged again, and the rows that hold stay quiet.
  assert.match(run().stdout, /pin already current/);
});

test("the script keeps a row whose cited lines are unchanged when its file changed elsewhere, and holds one whose lines changed", () => {
  const { repo, module, pinned, run, commit } = fixture();
  writeFileSync(join(repo, "packages/core/cited.ts"), "export const a = 1;\nexport const kept = 1;\n");
  writeFileSync(module, readFileSync(module, "utf8").replace("packages/core/cited.ts:1", "packages/core/cited.ts:1-1"));
  const next = commit("outside the span");
  const outside = run();
  assert.equal(outside.status, 0, outside.stdout + outside.stderr);
  assert.match(outside.stdout, new RegExp(`static row R1 holds: packages/core/cited\\.ts:1 unchanged between ${pinned} and ${next}`));
  assert.doesNotMatch(outside.stdout, /HELD BACK/);
  assert.match(readFileSync(module, "utf8"), /HELD_BACK_ROW_IDS = \[\]/);
  writeFileSync(join(repo, "packages/core/cited.ts"), "export const a = 2;\nexport const kept = 1;\n");
  commit("inside the span");
  const inside = run();
  assert.equal(inside.status, 0, inside.stdout + inside.stderr);
  assert.match(inside.stdout, /static row R1: packages\/core\/cited\.ts:1 changed/);
  assert.match(readFileSync(module, "utf8"), /HELD_BACK_ROW_IDS = \["R1"\]/);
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

test("--holding lists the rows that still read true on the build, and edits nothing", () => {
  const { repo, module, pinned, run, commit } = fixture();
  assert.match(run("--holding").stdout, new RegExp(`^HOLDING ${pinned} R1$`, "m"));
  writeFileSync(join(repo, "packages/core/other.ts"), "export const b = 2;\n");
  const next = commit("two");
  assert.match(run("--holding").stdout.trim().split("\n").at(-1) ?? "", new RegExp(`^HOLDING ${next} R1$`));
  assert.match(readFileSync(module, "utf8"), new RegExp(`PACKAGES_TREE = "${pinned}"`));
  writeFileSync(join(repo, "packages/core/other.ts"), "forbidden();\n");
  const third = commit("three");
  assert.equal(run("--holding").stdout.trim().split("\n").at(-1), `HOLDING ${third}`, "a reappeared absence holds the row back");
  assert.equal(run("--holding", "--tree", next).stdout.trim().split("\n").at(-1), `HOLDING ${next}`, "the repo must be the build of the tree");
});
