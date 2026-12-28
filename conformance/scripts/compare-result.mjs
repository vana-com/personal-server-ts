#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const token = /^[A-Za-z0-9][A-Za-z0-9._:~-]*$/u;
const verdicts = new Set(["pass", "fail", "warning", "error", "inconclusive", "not-run"]);
const measuredPass = (row) => row?.state === "selected" && row.verdict === "pass" && row.evidenceMode !== "attested";
const failed = (row) => row?.state === "selected" && row.verdict === "fail";

function readJson(file) {
  return JSON.parse(readFileSync(file, "utf8"));
}

function rows(value, label) {
  if (!Array.isArray(value?.records) || value.records.length === 0) throw new Error(`${label}: no assessment records`);
  const map = new Map();
  for (const row of value.records) {
    const { id, role = "" } = row?.record ?? {};
    if (
      typeof id !== "string" || !token.test(id) || typeof role !== "string" || (role && !token.test(role)) ||
      !["selected", "not-applicable", "uncovered"].includes(row.state) ||
      (row.state === "selected" && (!verdicts.has(row.verdict) || !["observed", "judged:maker", "judged:programme", "attested"].includes(row.evidenceMode)))
    ) {
      throw new Error(`${label}: invalid assessment row`);
    }
    const key = `${role}\0${id}`;
    if (map.has(key)) throw new Error(`${label}: duplicate record ` + id);
    map.set(key, row);
  }
  return map;
}

export function compareResults(base, current, retry) {
  const before = rows(base, "base");
  const after = rows(current, "new");
  const repeated = retry === undefined ? new Map() : rows(retry, "retry");
  const same = (a, b) => typeof a === "string" && a.length > 0 && a === b;
  // Another suite revision or Core text can ask for more. The table then shows what changed, and the comparison stays
  // red until a person has read it and recorded a new baseline with the pin change.
  for (const { suite, spec } of [base, current]) {
    if (!same(suite?.revision, suite?.revision) || !same(spec?.sha256, spec?.sha256)) throw new Error("an assessment names no suite revision or Core text");
  }
  const moved = base.suite.revision !== current.suite.revision || base.spec.sha256 !== current.spec.sha256;
  if (retry !== undefined) {
    // An unsigned CI assessment has no subjectPinDigest (signing adds it); the subject's id and version name the same pins.
    const pairs = [[current.suite?.revision, retry.suite?.revision], [current.spec?.sha256, retry.spec?.sha256], [current.subject?.id, retry.subject?.id], [current.subject?.version, retry.subject?.version]];
    if (current.subjectPinDigest !== undefined || retry.subjectPinDigest !== undefined) pairs.push([current.subjectPinDigest, retry.subjectPinDigest]);
    for (const [a, b] of pairs) {
      if (!same(a, b)) throw new Error("retry assessment identity differs");
    }
  }
  const findings = [];
  const retryIds = new Set();
  const retryCases = new Set();
  for (const key of [...new Set([...before.keys(), ...after.keys()])].sort()) {
    const a = before.get(key);
    const b = after.get(key);
    const record = (a ?? b).record;
    const prior = a?.verdict ?? a?.state ?? "missing";
    const now = b?.verdict ?? b?.state ?? "missing";
    let status;
    if (!a) status = failed(b) ? "NEW FAIL" : "NEW ONLY";
    else if (!b) status = measuredPass(a) ? "LOST" : "BASE ONLY";
    else if (measuredPass(a) && failed(b)) status = "REGRESSED";
    else if (measuredPass(a) && !measuredPass(b)) status = "LOST";
    else if (!measuredPass(a) && !failed(a) && failed(b)) status = "NEW FAIL";
    else if (!measuredPass(a) && measuredPass(b)) status = "IMPROVED";
    if (!status) continue;
    if (["REGRESSED", "LOST", "NEW FAIL"].includes(status)) {
      retryIds.add(record.id);
      // A receipt names its test, then `@record` when one test produces several records.
      for (const row of [a, b]) if (Array.isArray(row?.caseIds)) for (const id of row.caseIds) if (typeof id === "string") retryCases.add(id.split("@")[0]);
      if (measuredPass(repeated.get(key))) status = "FLAKY";
    }
    findings.push({ id: record.id, role: record.role ?? "", prior, now, status });
  }
  const exit = moved || findings.some(({ status }) => ["REGRESSED", "LOST", "NEW FAIL"].includes(status)) ? 1 : 0;
  return { findings, retryIds: [...retryIds].sort(), retryCases: [...retryCases].sort(), moved, exit };
}

/**
 * The planned tests to run again. The run command selects tests by their planned id (`family:` or `legacy:` then the
 * test), not by record id: a record id there is refused as unknown.
 */
export function retryTests(retryCases, planned) {
  const wanted = new Set(retryCases);
  const tests = [...new Set(planned.filter((id) => wanted.has(id.slice(id.indexOf(":") + 1))))].sort();
  const names = tests.map((id) => id.slice(id.indexOf(":") + 1));
  // A family and a legacy test with one name would both run for one record, in one Account: refuse rather than guess.
  if (new Set(names).size !== names.length) throw new Error("two planned tests share one name");
  return tests;
}

function render({ findings, moved }) {
  return [
    "\n### Regression comparison\n",
    ...(moved ? ["The suite or the Core text changed since the baseline. A rule below can be new or stricter, so a failure can be a true gap. Read the table, then record a new baseline in this pull request.\n"] : []),
    "| Record | Role | Baseline | New | Status |",
    "| --- | --- | --- | --- | --- |",
    ...findings.map(({ id, role, prior, now, status }) => `| ${id} | ${role || "-"} | ${prior} | ${now} | ${status} |`),
    ...(findings.length ? [] : ["| — | — | — | — | No changed verdicts |"]),
    "",
  ].join("\n");
}

// Narrow the report artifacts at the boundary. The suite generates a public assessment projection, but its
// human-readable provenance can still name the short-lived document host. Keep that locator out of CI artifacts.
const tunnel = /(?:https?:\/\/)?(?:[a-z0-9-]+\.)+trycloudflare\.com(?::\d+)?(?:\/[^\s"<>'\\\u0060]*)?/giu;
const redact = (value) =>
  typeof value === "string"
    ? value.replace(tunnel, "[temporary document host withheld]")
    : Array.isArray(value)
      ? value.map(redact)
      : value && typeof value === "object"
        ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, redact(item)]))
        : value;
const put = (dir, name, value) => writeFileSync(join(dir, name), `${JSON.stringify(redact(value), null, 2)}\n`);

export function stagePart(source, target, plannedFile) {
  const run = readJson(join(source, "run.json"));
  const assessment = readJson(join(source, "executor", "assessment.json"));
  const records = readJson(join(source, "records.json"));
  rows(assessment, "shard");
  const planned = readFileSync(plannedFile, "utf8").trim().split(/\r?\n/u);
  if (
    run.format !== "pdpp-run/1" || run.executor !== "suite" || run.status !== "complete" ||
    ![0, 1, 2].includes(run.exit) || run.cleanup?.ok !== true ||
    !Array.isArray(run.select) ||
    JSON.stringify([...run.select].sort()) !== JSON.stringify([...planned].sort()) ||
    typeof run.suite?.revision !== "string" || !run.suite.revision || run.suite.revision !== assessment.suite?.revision ||
    records.format !== "pdpp-run-records/1"
  ) {
    throw new Error("shard did not give a complete receipt for its planned selection");
  }
  mkdirSync(join(target, "executor"), { recursive: true });
  const { format, status, suite, subject, digests, executor, select, partial, started, finished, exit, counts, coverage } = run;
  put(target, "run.json", { format, status, suite, subject, digests, executor, select, partial, started, finished, exit, counts, coverage, cleanup: { ok: true } });
  put(target, "records.json", records);
  put(join(target, "executor"), "assessment.json", assessment);
}

export function stageJoined(source, target) {
  mkdirSync(target, { recursive: true });
  for (const name of ["run.json", "records.json", "assessment.json"]) put(target, name, readJson(join(source, name)));
  writeFileSync(join(target, "assessment.md"), redact(readFileSync(join(source, "assessment.md"), "utf8")));
}

export function main(args) {
  try {
    const { values } = parseArgs({
      args,
      options: {
        base: { type: "string" },
        new: { type: "string" },
        retry: { type: "string" },
        summary: { type: "string" },
        "retry-ids": { type: "string" },
        tests: { type: "string" },
      },
    });
    if (!values.base || !values.new) throw new Error("--base and --new are required");
    const result = compareResults(readJson(values.base), readJson(values.new), values.retry ? readJson(values.retry) : undefined);
    if (values["retry-ids"]) {
      if (!values.tests) throw new Error("--retry-ids needs --tests, the planned test ids");
      const planned = readFileSync(values.tests, "utf8").split(/\r?\n/u).map((id) => id.trim()).filter(Boolean);
      writeFileSync(values["retry-ids"], `${retryTests(result.retryCases, planned).join(",")}\n`);
    }
    const report = render(result);
    if (values.summary) appendFileSync(values.summary, report);
    else process.stdout.write(report);
    return result.exit;
  } catch (error) {
    console.error(`${error instanceof Error ? error.message : String(error)}`);
    console.error("Invalid conformance assessment or arguments; expected --base FILE --new FILE [--retry FILE] [--summary FILE] [--retry-ids FILE --tests FILE].");
    return 2;
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = main(process.argv.slice(2));
