// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk: a signed "not offered" declaration makes a duty Not applicable in a run when the tally would refuse it, or
// overrides what the run observed. The adapter takes the declarations only through checkDeclarations (the tally's own check),
// only when run.sh matched the signed subject (PDPP_VANA_SUBJECT and PDPP_VANA_SUBJECT_PINS), and the suite never lets a
// declaration decide a record whose case observed a pass or a fail. Every key here is generated in the test.

import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { assessPlan, buildAssessmentPlan, CORE_RECORDS } from "@pdpp/conformance-suite";
import { declarationPayload, subjectDigest } from "../scripts/sign-statements.mjs";
import { vanaStaticRows } from "../src/vana-ps-inapplicable.ts";
import { signedDeclarationsFrom } from "../src/vana-ps-signed-declarations.ts";

const hex = (seed: string) => createHash("sha256").update(seed).digest("hex");
const PARTY = "Vana Foundation";
const SIGNER = "Jane Doe, Head of Engineering, Vana Foundation";
const PINS = { version: 1, artifactSha256: [hex("ps"), hex("account")], configSha256: hex("config") };
const SUBJECT = { party: { id: PARTY }, artifactSha256: PINS.artifactSha256, configSha256: PINS.configSha256 };
const ELECTION = [
  "family:7.4-4/authorization-family-chosen-identifier-binding",
  "family:7.4-5/authorization-family-stable-identifier-election",
];
const key = generateKeyPairSync("ed25519");
const stranger = generateKeyPairSync("ed25519");
const pem = (pair: typeof key) => pair.publicKey.export({ type: "spki", format: "pem" }).toString();
const NOW = new Date("2026-12-12T05:00:00Z");
const roots: string[] = [];
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true });
});

function declaration(overrides: Record<string, unknown> = {}, signWith = key, signedFields: Record<string, unknown> = {}) {
  const fields = {
    kind: "declaration",
    feature: "identifier-election",
    answer: "Vana's Personal Server does not offer identifier election on this deployment",
    evidence: "`packages/core/src/pdpp/grants.ts:1-2` names no election.",
    core: "1433: only when the owner explicitly chooses to disclose it to that client",
    testIds: ELECTION,
    signer: SIGNER,
    issuedAt: "2026-12-12T04:00:00Z",
    expiresAt: "2027-03-12T04:00:00Z",
    subjectSha256: subjectDigest(SUBJECT),
    ...signedFields,
  };
  const signature = sign(null, Buffer.from(declarationPayload(fields)), signWith.privateKey).toString("base64");
  return { ...fields, signature, ...overrides };
}

/** A signed dir and a run's pins file, and the env run.sh sets after its --same-subject check. */
function run(items: unknown[], pins: object = PINS) {
  const root = mkdtempSync(path.join(tmpdir(), "signed-decl-"));
  roots.push(root);
  const dir = path.join(root, "signed");
  writeFileSync(path.join(root, "subject-pins.json"), JSON.stringify(pins));
  const files: Record<string, unknown> = {
    "subject.json": SUBJECT,
    "trust-root.json": { signers: { [SIGNER]: pem(key) }, principals: { [SIGNER]: PARTY } },
    "declarations.json": items,
  };
  mkdirSync(dir);
  for (const [name, value] of Object.entries(files)) writeFileSync(path.join(dir, name), JSON.stringify(value));
  return { PDPP_VANA_SUBJECT: path.join(dir, "subject.json"), PDPP_VANA_SUBJECT_PINS: path.join(root, "subject-pins.json") };
}
const ids = (rows: { recordId: string }[]) => rows.map(({ recordId }) => recordId).sort();

describe("signed declarations in a run", () => {
  it("become declared inapplicabilities with the record's own Core condition when the tally's check accepts them", () => {
    const rows = signedDeclarationsFrom(run([declaration()]), undefined, NOW);
    assert.deepEqual(ids(rows), ["7.4-4", "7.4-5"]);
    for (const row of rows) {
      const record = CORE_RECORDS.find(({ id }) => id === row.recordId);
      assert.ok(record && record.trigger.kind !== "unconditional");
      assert.deepEqual(row.condition, { coreLine: record.trigger.coreLine, condition: record.trigger.condition });
      assert.match(row.evidence[0]?.source ?? "", /signed declaration "identifier-election" by Jane Doe/u);
    }
  });

  it("close all ten declaration-retrieval duties through the one case that cites them, and replace the kit's static rows", () => {
    const retrieval = declaration({}, key, {
      feature: "declaration-retrieval",
      core: "934, 942, 944",
      testIds: ["family:AS-48a/authorization-family-retrieval-policy-audit"],
    });
    const rows = signedDeclarationsFrom(run([retrieval]), undefined, NOW);
    assert.deepEqual(ids(rows), ["5.R942-1", "5.R942-2", "5.R942-3a", "5.R942-3b", "5.R944-1", "5.R944-2", "AS-48a", "AS-48b", "AS-48c", "AS-48d"]);
    for (const row of rows) {
      const record = CORE_RECORDS.find(({ id }) => id === row.recordId);
      assert.ok(record && record.trigger.kind !== "unconditional");
      assert.deepEqual(row.condition, { coreLine: record.trigger.coreLine, condition: record.trigger.condition });
      assert.match(row.evidence[0]?.source ?? "", /^signed declaration "declaration-retrieval" by Jane Doe/u);
    }
    // No unsigned kit row speaks for any of them.
    const staticIds = new Set(vanaStaticRows.map(({ recordId }) => recordId));
    assert.deepEqual(ids(rows).filter((id) => staticIds.has(id)), []);
  });

  it("are not read when the run has no signed subject (no statements dir, or the same-subject check failed)", () => {
    const env = run([declaration()]);
    assert.deepEqual(signedDeclarationsFrom({ PDPP_VANA_SUBJECT_PINS: env.PDPP_VANA_SUBJECT_PINS }, undefined, NOW), []);
    assert.deepEqual(signedDeclarationsFrom({}, undefined, NOW), []);
  });

  it("do nothing when the item was changed after signing", () => {
    assert.deepEqual(signedDeclarationsFrom(run([declaration({ evidence: "edited after signing" })]), undefined, NOW), []);
  });

  it("do nothing when unsigned, or signed by a key the trust root does not name", () => {
    assert.deepEqual(signedDeclarationsFrom(run([declaration({ signature: "" })]), undefined, NOW), []);
    assert.deepEqual(signedDeclarationsFrom(run([declaration({}, stranger)]), undefined, NOW), []);
  });

  it("do nothing when signed for another build (void) or expired", () => {
    const other = { ...PINS, configSha256: hex("other config") };
    assert.deepEqual(signedDeclarationsFrom(run([declaration()], other), undefined, NOW), []);
    assert.deepEqual(signedDeclarationsFrom(run([declaration()]), undefined, new Date("2027-04-01T00:00:00Z")), []);
  });

  it("close only tests the suite ties to the feature", () => {
    const rows = signedDeclarationsFrom(
      run([declaration({ testIds: [...ELECTION, "legacy:RS-1/get-blob-bytes"] })]),
      undefined,
      NOW,
    );
    // A test list with an untied test is refused whole, as the tally refuses it.
    assert.deepEqual(rows, []);
  });

  it("never make a record Not applicable when its case observed a pass or a fail", () => {
    const [row] = signedDeclarationsFrom(run([declaration()]), undefined, NOW).filter(({ recordId }) => recordId === "7.4-4");
    const record = CORE_RECORDS.find(({ id }) => id === "7.4-4");
    assert.ok(row && record);
    const stateWith = (outcome: "pass" | "fail" | "not-run") => {
      const plan = buildAssessmentPlan({
        roles: [record.role],
        cases: [{ caseId: "election", requirement: record }],
        records: [record],
        declarations: { inapplicable: [row] },
      });
      const result =
        outcome === "not-run"
          ? { caseId: "election", outcome, reason: { code: "control:controls.setIdentifierElection", message: "No control." } }
          : outcome === "pass"
            ? { caseId: "election", outcome, evidence: [{ source: "case", observation: "Observed." }] }
            : { caseId: "election", outcome, detail: "Broke it.", evidence: [{ source: "case", observation: "Observed." }] };
      const report = assessPlan({
        subject: { id: PARTY, version: "1", limits: [] },
        plan,
        results: [result as never],
        suite: { name: "fixture", version: "1", dirty: false, revision: "a".repeat(40) },
      });
      const found = report.records.find(({ record: planned }) => planned.id === "7.4-4");
      return found?.state === "selected" ? `selected:${found.verdict}` : found?.state;
    };
    assert.equal(stateWith("not-run"), "not-applicable");
    assert.equal(stateWith("pass"), "selected:pass");
    assert.equal(stateWith("fail"), "selected:fail");
  });
});
