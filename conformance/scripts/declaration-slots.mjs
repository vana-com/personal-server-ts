// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Write one declaration slot per "Not offered" row of the declaration table, so sign-statements.mjs can show each one to the
// signer and sign it. Run it again whenever the table changes: it rewrites every slot it makes and removes the ones whose row
// is gone or no longer "Not offered".
//
//   node conformance/scripts/declaration-slots.mjs --table DECLARATION-FOR-TIM.md [--out DIR]
//
// The table is the Markdown table with columns: # | Feature | What it is | Answer | Evidence (product code) | Core | Tests this
// row closes. Rows answered "Offered" or "Unanswered" make no slot. A "Not offered" row that closes no test is listed on stderr
// and makes no slot: a signature on it would close nothing.
//
// Slot (DIR/<feature>.json, default conformance/statements/declarations): feature, whatItIs, answer ("Vana's Personal Server
// does not offer <feature> on this deployment"), evidence, core, tests (the exact ids the row closes), evidenceMethod
// "declaration", status "ready". Nothing here signs anything.

import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const TEST_ID = /`((?:legacy|family):[^`\s]+)`/gu;
const FEATURE = /^[a-z][a-z0-9-]*$/u;

const clean = (cell) => cell.replace(/\s+/gu, " ").trim();
const unticked = (cell) => clean(cell).replace(/^`([^`]*)`$/u, "$1");

export const answerSentence = (feature) => `Vana's Personal Server does not offer ${feature} on this deployment`;

/** Every table row as the seven cells, or throws on a row that is not seven cells wide. */
function tableRows(markdown) {
  const rows = [];
  for (const line of markdown.split("\n")) {
    if (!/^\|\s*\d+\s*\|/u.test(line)) continue;
    const cells = line.trim().replace(/^\||\|$/gu, "").split("|");
    if (cells.length !== 7) throw new Error(`Table row is not 7 cells wide (${cells.length}): ${line.slice(0, 80)}`);
    rows.push(cells);
  }
  return rows;
}

/** The slots a table makes, and the "Not offered" rows that closed no test. */
export function slotsFromTable(markdown) {
  const slots = [];
  const empty = [];
  const seen = new Set();
  for (const cells of tableRows(markdown)) {
    const [, featureCell, whatItIs, answerCell, evidence, core, closes] = cells;
    const feature = unticked(featureCell);
    if (!FEATURE.test(feature)) throw new Error(`Feature key is not a plain key: ${feature}`);
    if (seen.has(feature)) throw new Error(`Feature ${feature} appears twice.`);
    seen.add(feature);
    if (clean(answerCell) !== "Not offered") continue;
    const tests = [...closes.matchAll(TEST_ID)].map((match) => match[1]);
    if (new Set(tests).size !== tests.length) throw new Error(`${feature} lists a test twice.`);
    const stated = /^\s*(\d+)\b/u.exec(closes);
    if (stated && Number(stated[1]) !== tests.length) {
      throw new Error(`${feature}: the row says ${stated[1]} tests but lists ${tests.length}.`);
    }
    if (tests.length === 0) {
      empty.push(feature);
      continue;
    }
    slots.push({
      feature,
      whatItIs: clean(whatItIs),
      answer: answerSentence(feature),
      evidence: clean(evidence),
      core: clean(core),
      tests,
      evidenceMethod: "declaration",
      status: "ready",
    });
  }
  return { slots, empty };
}

/** Write the slots into `outDir` and remove stale slot files. Returns the written feature keys. */
export function writeSlots(markdown, outDir) {
  const { slots, empty } = slotsFromTable(markdown);
  mkdirSync(outDir, { recursive: true });
  const keep = new Set(slots.map(({ feature }) => `${feature}.json`));
  for (const name of readdirSync(outDir)) if (name.endsWith(".json") && !keep.has(name)) rmSync(join(outDir, name));
  for (const slot of slots) writeFileSync(join(outDir, `${slot.feature}.json`), `${JSON.stringify(slot, null, 2)}\n`);
  return { written: slots.map(({ feature }) => feature), empty };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    const { values } = parseArgs({ args: process.argv.slice(2), options: { table: { type: "string" }, out: { type: "string" } } });
    if (!values.table || !existsSync(values.table)) throw new Error("Need --table FILE (the declaration table, Markdown).");
    const outDir = resolve(values.out ?? join(dirname(fileURLToPath(import.meta.url)), "..", "statements", "declarations"));
    const { written, empty } = writeSlots(readFileSync(values.table, "utf8"), outDir);
    process.stdout.write(`Wrote ${written.length} declaration slot(s) to ${outDir}: ${written.join(", ")}\n`);
    if (empty.length > 0) process.stderr.write(`No slot (not offered, but the row closes no test): ${empty.join(", ")}\n`);
  } catch (error) {
    process.stderr.write(`declaration-slots failed: ${error?.message ?? error}\n`);
    process.exit(64);
  }
}
