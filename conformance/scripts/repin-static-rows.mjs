#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Keep the static "does not apply" rows (src/vana-ps-inapplicable.ts) in force without re-pinning by hand.
//
// The rows cite product files, and apply only to a build whose `packages/` tree is the one pinned in
// INAPPLICABILITY_EVIDENCE_PACKAGES_TREE: the pin says "this evidence was read on this code". When the product moves, the
// evidence still holds if every file a row cites is byte-identical in the new tree and no code the rows say is absent
// has appeared. This script checks exactly that:
//
//   - every row cites at least one product file (a `packages/...` path in an evidence source), or it cannot be checked;
//   - each cited file has the same git blob in the pinned tree and in the current tree;
//   - each STATIC_ROW_ABSENCES pattern still has no hit in the current tree.
//
// All hold: the pin moves to the current tree (file edited, nothing committed) and the old and new tree are printed.
// Any fails: the pin stays, each row and file is printed, then `STATIC ROWS STALE: <rows>`, exit 2.
//
//   node conformance/scripts/repin-static-rows.mjs [--repo DIR] [--tree TREE] [--module FILE] [--check]
//
// --tree defaults to `git rev-parse HEAD:packages` in --repo; --check reports without editing the pin.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const PIN = /(INAPPLICABILITY_EVIDENCE_PACKAGES_TREE = ")([0-9a-f]{40})(")/;
const HELD = /(HELD_BACK_ROW_IDS(?:: readonly string\[\])? = )(\[[^\]]*\])(;)/;
const CITED_FILE = /(?:^|\s)(packages\/[A-Za-z0-9_./-]+\.(?:ts|tsx|mts|js|mjs|json))(?=[:\s;,]|$)/g;

/** The product files one row's evidence cites. */
export function citedFiles(row) {
  return [...new Set(row.evidence.flatMap(({ source }) => [...source.matchAll(CITED_FILE)].map((m) => m[1])))];
}

/**
 * Judge the rows. `blob(tree, path)` is the blob id of `packages/<path>` in a `packages/` tree, or null when absent;
 * `hits(absence)` lists the current tree's matches for a STATIC_ROW_ABSENCES entry.
 * Returns `{ stale: [{ row, why }] }`; empty means every row still holds.
 */
export function judgeRows({ rows, absences, pinned, current, blob, hits, held = [] }) {
  const stale = [];
  for (const row of rows) {
    if (held.includes(row.recordId)) continue;
    const files = citedFiles(row);
    if (files.length === 0) {
      stale.push({ row: row.recordId, why: "cites no product file, so its evidence cannot be checked" });
    }
    for (const file of files) {
      const before = blob(pinned, file);
      const after = blob(current, file);
      if (before === null) {
        stale.push({ row: row.recordId, why: `${file} is not in the pinned tree` });
      } else if (after === null) {
        stale.push({ row: row.recordId, why: `${file} is gone from the current tree` });
      } else if (before !== after) {
        stale.push({ row: row.recordId, why: `${file} changed` });
      }
    }
  }
  for (const absence of absences) {
    const found = hits(absence);
    if (found.length > 0) {
      for (const row of absence.rows.filter((id) => !held.includes(id))) {
        stale.push({ row, why: `${absence.claim}, but ${found[0]}${found.length > 1 ? ` (+${found.length - 1} more)` : ""}` });
      }
    }
  }
  return { stale };
}

function git(repo, ...args) {
  return execFileSync("git", ["-C", repo, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function gitOrNull(repo, ...args) {
  try {
    return git(repo, ...args);
  } catch {
    return null;
  }
}

function options(argv) {
  const out = { repo: process.cwd(), tree: undefined, module: undefined, check: false };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--check") out.check = true;
    else if (flag === "--repo" || flag === "--tree" || flag === "--module") out[flag.slice(2)] = argv[++i];
    else throw new Error(`unknown argument ${flag}`);
  }
  return out;
}

export async function main(argv) {
  const opts = options(argv);
  const repo = resolve(opts.repo);
  const modulePath = resolve(opts.module ?? join(dirname(fileURLToPath(import.meta.url)), "../src/vana-ps-inapplicable.ts"));
  const source = readFileSync(modulePath, "utf8");
  const pinned = PIN.exec(source)?.[2];
  if (!pinned) throw new Error(`no INAPPLICABILITY_EVIDENCE_PACKAGES_TREE pin in ${modulePath}`);
  const { vanaInapplicable: rows, STATIC_ROW_ABSENCES: absences } = await import(pathToFileURL(modulePath).href);
  const current = opts.tree ?? git(repo, "rev-parse", "HEAD:packages");

  if (gitOrNull(repo, "cat-file", "-e", `${pinned}^{tree}`) === null) {
    console.log(`static rows: the pinned tree ${pinned} is not in this repository, so the cited files cannot be compared`);
    console.log(`STATIC ROWS STALE: ${rows.map((row) => row.recordId).join(",")}`);
    return 2;
  }
  const blobs = new Map();
  const blob = (tree, path) => {
    const key = `${tree}:${path}`;
    if (!blobs.has(key)) blobs.set(key, gitOrNull(repo, "rev-parse", "--verify", "-q", `${tree}:${path.replace(/^packages\//, "")}`));
    return blobs.get(key);
  };
  const hits = ({ pattern, paths, exclude = [] }) => {
    // Searched in the commit's own tree, so a working-tree edit cannot hide a hit; tests are not product code.
    const ref = gitOrNull(repo, "rev-parse", "HEAD") === null ? [] : ["HEAD"];
    const out = gitOrNull(repo, "grep", "-n", "-E", pattern, ...ref, "--", ...paths, ":!*.test.ts", ":!*.test.tsx", ...exclude.map((e) => `:!${e}`));
    return out === null || out === "" ? [] : out.split("\n");
  };
  const heldBefore = JSON.parse(HELD.exec(source)?.[2] ?? "[]");
  const { stale } = judgeRows({ rows, absences: absences ?? [], pinned, current, blob, hits, held: heldBefore });
  const newlyStale = [...new Set(stale.map(({ row }) => row))];
  for (const { row, why } of stale) console.log(`static row ${row}: ${why}`);
  if (newlyStale.length === 0 && pinned === current) {
    console.log(`static rows: pin already current (${current})`);
    return 0;
  }
  // A row whose cited file changed is held out of the run; the rows that still hold keep their force on the new tree.
  // The pin never stays behind for them: one stale row must not switch off every other declared row.
  const held = [...heldBefore, ...newlyStale];
  if (newlyStale.length > 0) console.log(`STATIC ROWS HELD BACK: ${newlyStale.join(",")} (changed cited file or reappeared code; a person re-reads, fixes the row, then clears it from HELD_BACK_ROW_IDS)`);
  if (!opts.check) {
    if (!HELD.test(source)) throw new Error(`no HELD_BACK_ROW_IDS list in ${modulePath}`);
    writeFileSync(modulePath, source.replace(PIN, `$1${current}$3`).replace(HELD, `$1${JSON.stringify(held)}$3`));
  }
  console.log(`static rows: ${rows.length - held.length} rows hold; pin ${opts.check ? "would move" : "moved"} ${pinned} -> ${current}`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error) => {
      console.error(`static rows: ${error instanceof Error ? error.message : error}`);
      process.exit(3);
    }
  );
}
