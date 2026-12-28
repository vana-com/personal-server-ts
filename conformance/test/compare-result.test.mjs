// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { compareResults, main, retryTests, stagePart } from "../scripts/compare-result.mjs";

const row = (id, verdict, evidenceMode = "observed") => ({
  record: { id, role: "resource-server" },
  state: "selected",
  verdict,
  evidenceMode,
});
const identity = { suite: { revision: "r1" }, spec: { sha256: "s1" }, subject: { id: "i1", version: "v1" }, subjectPinDigest: "p1" };
const assessment = (...records) => ({ ...identity, records });
const result = (base, next, retry) => compareResults(assessment(...base), assessment(...next), retry && assessment(...retry));
const byId = (findings) => Object.fromEntries(findings.map(({ id, status }) => [id, status]));

test("the regression gate separates known failures, losses, new failures and improvements", () => {
  const before = [row("a", "pass"), row("b", "pass"), row("c", "not-run"), row("d", "fail"), row("e", "fail"), row("f", "not-run"), row("g", "pass")];
  const after = [row("a", "fail"), row("b", "inconclusive"), row("c", "fail"), row("d", "fail"), row("e", "pass"), row("h", "fail")];
  const comparison = result(before, after);
  assert.equal(comparison.exit, 1);
  assert.deepEqual(comparison.retryIds, ["a", "b", "c", "g", "h"]);
  assert.deepEqual(byId(comparison.findings), {
    a: "REGRESSED",
    b: "LOST",
    c: "NEW FAIL",
    e: "IMPROVED",
    f: "BASE ONLY",
    g: "LOST",
    h: "NEW FAIL",
  });
  assert.equal(byId(result([row("a", "pass")], [row("a", "pass"), row("i", "not-run")]).findings).i, "NEW ONLY");
  assert.equal(result([row("a", "pass")], [row("a", "pass"), row("i", "not-run")]).exit, 0);
});

test("a retry selects the planned tests that produce the changed records, never bare record ids", () => {
  const withCases = (r, ...caseIds) => ({ ...r, caseIds });
  const comparison = compareResults(
    assessment(withCases(row("AS-50b", "pass"), "AS-50a/hosted-identity@AS-50b"), withCases(row("7.23-14b", "pass"), "7.23-14b/restore"), withCases(row("k", "pass"), "k/kept")),
    assessment(withCases(row("AS-50b", "inconclusive"), "AS-50a/hosted-identity@AS-50b"), withCases(row("7.23-14b", "error"), "7.23-14b/restore"), withCases(row("k", "pass"), "k/kept")),
  );
  assert.deepEqual(comparison.retryIds, ["7.23-14b", "AS-50b"]);
  const planned = ["family:AS-50a/hosted-identity", "legacy:7.23-14b/restore", "family:k/kept", "family:AS-50a/other"];
  assert.deepEqual(retryTests(comparison.retryCases, planned), ["family:AS-50a/hosted-identity", "legacy:7.23-14b/restore"]);
  assert.deepEqual(retryTests(comparison.retryCases, ["family:unrelated"]), []);
  assert.throws(() => retryTests(["k/kept"], ["family:k/kept", "legacy:k/kept"]), /share one name/u);
});

test("a captured retry pass can clear a regression, an attestation cannot", () => {
  const base = [row("a", "pass"), row("b", "pass")];
  const after = [row("a", "fail"), row("b", "pass", "attested")];
  const partial = result(base, after, [row("a", "pass"), row("b", "pass", "attested")]);
  assert.deepEqual(byId(partial.findings), { a: "FLAKY", b: "LOST" });
  assert.equal(partial.exit, 1);
  assert.equal(result(base, after, base).exit, 0);
  assert.equal(result([row("a", "pass", "attested")], [row("a", "not-run")]).exit, 0);
});

test("an unsigned CI assessment and its retry match by subject id and version", () => {
  const { subjectPinDigest, ...unsigned } = identity;
  const of = (...records) => ({ ...unsigned, records });
  assert.equal(compareResults(of(row("a", "pass")), of(row("a", "fail")), of(row("a", "pass"))).exit, 0);
  assert.throws(() => compareResults(of(row("a", "pass")), of(row("a", "fail")), { ...of(row("a", "pass")), subject: { id: "i1", version: "v2" } }), /retry assessment identity/u);
  assert.throws(() => compareResults(of(row("a", "pass")), of(row("a", "fail")), { ...of(row("a", "pass")), subjectPinDigest }), /retry assessment identity/u);
});

test("invalid assessments fail rather than silently supplying an empty baseline", () => {
  assert.throws(() => compareResults(assessment(), assessment(row("a", "fail"))), /no assessment records/u);
  assert.throws(() => compareResults(assessment(row("a", "pass"), row("a", "pass")), assessment(row("a", "pass"))), /duplicate/u);
  assert.equal(main(["--base", "no-such-fixture"]), 2);
  assert.throws(
    () => compareResults(assessment(row("a", "pass")), { ...assessment(row("a", "fail")), subjectPinDigest: "one" }, { ...assessment(row("a", "pass")), subjectPinDigest: "two" }),
    /retry assessment identity/u,
  );
  assert.throws(() => compareResults({ records: [row("a", "pass")] }, { records: [row("a", "pass")] }), /names no suite revision/u);
});

test("another suite revision shows the changes and stays red until a new baseline", () => {
  const next = (...rows) => ({ ...assessment(...rows), suite: { revision: "r2" } });
  const result = compareResults(assessment(row("a", "pass")), next(row("a", "fail"), row("b", "pass")));
  assert.equal(result.moved, true);
  assert.deepEqual(result.findings.map(({ id, status }) => [id, status]), [["a", "REGRESSED"], ["b", "NEW ONLY"]]);
  assert.equal(compareResults(assessment(row("a", "pass")), next(row("a", "pass"))).exit, 1);
});

test("a finished shard must match the plan; staging omits private files and transient origins", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pdpp-ci-stage-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const source = join(dir, "raw");
  const target = join(dir, "artifact");
  mkdirSync(join(source, "executor"), { recursive: true });
  const plan = join(dir, "plan.txt");
  writeFileSync(plan, "family:a\n");
  const put = (file, value) => writeFileSync(join(source, file), JSON.stringify(value));
  const suite = { revision: "fixture" };
  const run = { format: "pdpp-run/1", status: "complete", executor: "suite", exit: 1, select: ["family:a"], cleanup: { ok: true, privateLog: "not for upload" }, suite };
  put("run.json", run);
  put("records.json", { format: "pdpp-run-records/1" });
  put("executor/assessment.json", { ...assessment(row("a", "fail")), suite, source: "https://synthetic-fixture.trycloudflare.com/ready", nested: "https://synthetic-fixture.z1.trycloudflare.com/ready" });
  put("executor/private.json", { privateLog: "not for upload" });
  stagePart(source, target, plan);
  assert.equal(JSON.parse(readFileSync(join(target, "run.json"))).cleanup.privateLog, undefined);
  assert.equal(JSON.parse(readFileSync(join(target, "executor", "assessment.json"))).source, "[temporary document host withheld]");
  assert.equal(JSON.parse(readFileSync(join(target, "executor", "assessment.json"))).nested, "[temporary document host withheld]");
  assert.throws(() => readFileSync(join(target, "executor", "private.json")), /ENOENT/u);
  put("run.json", { ...run, status: "interrupted" });
  assert.throws(() => stagePart(source, target, plan), /complete receipt/u);
  put("run.json", { ...run, select: ["family:b"] });
  assert.throws(() => stagePart(source, target, plan), /planned selection/u);
});
