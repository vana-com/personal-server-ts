#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Keep the static "does not apply" rows (src/vana-ps-inapplicable.ts) in force without re-pinning by hand.
//
// The rows cite product files, and apply only to a build whose `packages/` tree is the one pinned in
// INAPPLICABILITY_EVIDENCE_PACKAGES_TREE: the pin says "this evidence was read on this code". When the product moves, the
// evidence still holds if every line a row cites reads the same in the new tree and no code the rows say is absent has
// appeared. This script checks exactly that:
//
//   - every row cites at least one product file (a `packages/...` path in an evidence source), or it cannot be checked;
//   - each cited file has the same git blob in both trees, or, when it changed, each span the row cites
//     (`file:start-end[,start-end]`) has the same bytes, at the same line numbers or, when lines above it moved it, at
//     the one place in the new file with exactly those bytes (a row citing a file without lines needs the whole file
//     unchanged); each such span-level read is printed as "static row <id> holds: ... unchanged", with "now at" when
//     the span moved;
//   - each STATIC_ROW_ABSENCES pattern still has no hit in the current tree.
//
// The pin moves to the current tree (file edited, nothing committed). A row that fails a check is added to
// HELD_BACK_ROW_IDS with the file or span that changed and stays out of the run until a person re-reads and clears it.
//
//   node conformance/scripts/repin-static-rows.mjs [--repo DIR] [--tree TREE] [--module FILE] [--check | --holding]
//
// --tree defaults to `git rev-parse HEAD:packages` in --repo; --check reports without editing the pin. --holding edits
// nothing and prints one last line, `HOLDING <tree> <id,id,...>`: the rows that hold on that tree. The launcher
// (vana-target.sh env) runs it on the built tree, so a product change that leaves every cited line and absence as it was
// keeps the rows in force without a hand re-pin. It needs --repo to be the build itself (HEAD:packages is the tree),
// because the absences are searched in HEAD; otherwise no row holds.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const PIN = /(INAPPLICABILITY_EVIDENCE_PACKAGES_TREE = ")([0-9a-f]{40})(")/;
const HELD = /(HELD_BACK_ROW_IDS(?:: readonly string\[\])? = )(\[[^\]]*\])(;)/;
const CITED_FILE =
  /(?:^|\s)(packages\/[A-Za-z0-9_./-]+\.(?:ts|tsx|mts|js|mjs|json))(?::(\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*))?(?=[:\s;,]|$)/g;

/** The product files one row's evidence cites. */
export function citedFiles(row) {
  return [...citedSpans(row).keys()];
}

/**
 * The line spans one row's evidence cites, per product file: `[[start, end], ...]`, or null when some citation of that
 * file names no lines (then the whole file is the evidence). `a.ts:23-26,65-68` gives `[[23, 26], [65, 68]]`.
 */
export function citedSpans(row) {
  const out = new Map();
  for (const { source } of row.evidence) {
    for (const m of source.matchAll(CITED_FILE)) {
      const spans = m[2]
        ? m[2].split(",").map((part) => {
            const [a, b = a] = part.split("-").map(Number);
            return [a, b];
          })
        : null;
      const before = out.get(m[1]);
      out.set(m[1], spans === null || before === null ? null : [...(before ?? []), ...spans]);
    }
  }
  return out;
}

/**
 * Judge the rows. `blob(tree, path)` is the blob id of `packages/<path>` in a `packages/` tree, or null when absent;
 * `lines(tree, path)` (optional) is that file's lines; `hits(absence)` lists the current tree's matches for a
 * STATIC_ROW_ABSENCES entry.
 *
 * A row's evidence is the lines it cites. When a cited file changed but every span the row cites (`file:start-end`) has
 * the same bytes in both trees, at the same line numbers or at the one place in the new file that holds exactly those
 * bytes, the evidence still reads true and the row holds; that read is returned in `kept`. A row that cites a file
 * without lines, or whose span changed, is gone or is no longer unique, is stale. Without `lines`
 * any changed file is stale.
 * Returns `{ stale: [{ row, why }], kept: [{ row, why }] }`; an empty `stale` means every row still holds.
 */
export function judgeRows({ rows, absences, pinned, current, blob, lines, hits, held = [] }) {
  const stale = [];
  const kept = [];
  // Where the cited lines read now: the same line numbers when they are unchanged there, else the one place in the
  // current file with exactly the cited bytes (lines added or removed above them only move them). Null when the text
  // is gone, or appears more than once, so the citation no longer names one place.
  const spanNow = (file, [a, b]) => {
    const before = lines(pinned, file);
    const after = lines(current, file);
    if (before === null || after === null || b > before.length) return null;
    const cited = before.slice(a - 1, b);
    const at = (start) => cited.every((line, i) => after[start + i] === line);
    if (b <= after.length && at(a - 1)) return [a, b];
    const found = [];
    for (let start = 0; start + cited.length <= after.length && found.length < 2; start++) {
      if (at(start)) found.push([start + 1, start + cited.length]);
    }
    return found.length === 1 ? found[0] : null;
  };
  for (const row of rows) {
    if (held.includes(row.recordId)) continue;
    const spans = citedSpans(row);
    if (spans.size === 0) {
      stale.push({ row: row.recordId, why: "cites no product file, so its evidence cannot be checked" });
    }
    for (const [file, fileSpans] of spans) {
      const before = blob(pinned, file);
      const after = blob(current, file);
      if (before === null) {
        stale.push({ row: row.recordId, why: `${file} is not in the pinned tree` });
      } else if (after === null) {
        stale.push({ row: row.recordId, why: `${file} is gone from the current tree` });
      } else if (before !== after) {
        if (!lines || fileSpans === null) {
          stale.push({ row: row.recordId, why: `${file} changed` });
          continue;
        }
        const now = fileSpans.map((span) => spanNow(file, span));
        const changed = fileSpans.filter((_, i) => now[i] === null);
        const label = (list) => `${file}:${list.map(([a, b]) => (a === b ? `${a}` : `${a}-${b}`)).join(",")}`;
        if (changed.length > 0) {
          stale.push({ row: row.recordId, why: `${label(changed)} changed` });
        } else if (now.some(([a], i) => a !== fileSpans[i][0])) {
          kept.push({ row: row.recordId, why: `${label(fileSpans)} unchanged between ${pinned} and ${current}, now at ${label(now)} (re-cite it there)` });
        } else {
          kept.push({ row: row.recordId, why: `${label(fileSpans)} unchanged between ${pinned} and ${current} (the file changed outside the cited lines)` });
        }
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
  return { stale, kept };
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
  const out = { repo: process.cwd(), tree: undefined, module: undefined, check: false, holding: false };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--check") out.check = true;
    else if (flag === "--holding") out.holding = true;
    else if (flag === "--repo" || flag === "--tree" || flag === "--module") {
      const value = argv[++i];
      if (value === undefined || value.startsWith("--")) throw new Error(`${flag} needs a value`);
      out[flag.slice(2)] = value;
    }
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
  const rowsModule = await import(pathToFileURL(modulePath).href);
  // Every static row the kit declares (vanaStaticRows), or this module's own when it lists no others.
  const rows = rowsModule.vanaStaticRows ?? rowsModule.vanaInapplicable;
  const absences = rowsModule.STATIC_ROW_ABSENCES;
  const current = opts.tree ?? git(repo, "rev-parse", "HEAD:packages");

  const heldBefore = JSON.parse(HELD.exec(source)?.[2] ?? "[]");
  if (opts.holding) {
    if (pinned === current) {
      console.log(`HOLDING ${current} ${rows.map((row) => row.recordId).filter((id) => !heldBefore.includes(id)).join(",")}`);
      return 0;
    }
    const head = gitOrNull(repo, "rev-parse", "--verify", "-q", "HEAD:packages");
    if (head !== current) {
      console.log(`static rows: ${repo} is not the build of ${current} (HEAD:packages ${head}), so its absences cannot be searched`);
      console.log(`HOLDING ${current} `);
      return 0;
    }
  }
  if (gitOrNull(repo, "cat-file", "-e", `${pinned}^{tree}`) === null) {
    console.log(`static rows: the pinned tree ${pinned} is not in this repository, so the cited files cannot be compared`);
    if (opts.holding) {
      console.log(`HOLDING ${current} `);
      return 0;
    }
    console.log(`STATIC ROWS STALE: ${rows.map((row) => row.recordId).join(",")}`);
    return 2;
  }
  const blobs = new Map();
  const blob = (tree, path) => {
    const key = `${tree}:${path}`;
    if (!blobs.has(key)) blobs.set(key, gitOrNull(repo, "rev-parse", "--verify", "-q", `${tree}:${path.replace(/^packages\//, "")}`));
    return blobs.get(key);
  };
  const lines = (tree, path) => {
    const id = blob(tree, path);
    if (id === null) return null;
    return execFileSync("git", ["-C", repo, "cat-file", "blob", id], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\n");
  };
  const hits = ({ pattern, paths, exclude = [] }) => {
    // Searched in the commit's own tree, so a working-tree edit cannot hide a hit; tests are not product code.
    const ref = gitOrNull(repo, "rev-parse", "HEAD") === null ? [] : ["HEAD"];
    const out = gitOrNull(repo, "grep", "-n", "-E", pattern, ...ref, "--", ...paths, ":!*.test.ts", ":!*.test.tsx", ...exclude.map((e) => `:!${e}`));
    return out === null || out === "" ? [] : out.split("\n");
  };
  const { stale, kept } = judgeRows({ rows, absences: absences ?? [], pinned, current, blob, lines, hits, held: heldBefore });
  const newlyStale = [...new Set(stale.map(({ row }) => row))];
  for (const { row, why } of kept) console.log(`static row ${row} holds: ${why}`);
  for (const { row, why } of stale) console.log(`static row ${row}: ${why}`);
  if (opts.holding) {
    const out = new Set([...heldBefore, ...stale.map(({ row }) => row)]);
    console.log(`HOLDING ${current} ${rows.map((row) => row.recordId).filter((id) => !out.has(id)).join(",")}`);
    return 0;
  }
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
