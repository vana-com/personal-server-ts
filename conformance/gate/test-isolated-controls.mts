// Unit tests of isolated-controls.mts (n-controls2 12-12, lead item 7). Fixtures only; no real run is read.
// Run: node --import tsx --test conformance/gate/test-isolated-controls.mts   (tsx from a pdpp checkout; fixtures go under TMPDIR)
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { countedRunPins, isolatedControls, judgeControl, parseControls } from "./isolated-controls.mts";

const H = (c: string) => c.repeat(64);
const PINS = [H("a"), H("b")];
const RULE = "7.14-1";
const RUN = "20261212T050702-814967-b1b50270";

function fixture(opts: { record?: object; controlPins?: string[]; runId?: string; countedPins?: string[][] } = {}) {
  const t = mkdtempSync(join(tmpdir(), "isotest-"));
  const w = (rel: string, body: unknown) => {
    mkdirSync(join(t, rel, ".."), { recursive: true });
    writeFileSync(join(t, rel), typeof body === "string" ? body : JSON.stringify(body));
  };
  w("control/run/assessment.json", {
    records: [
      { record: { id: "7.14-2" }, state: "selected", verdict: "fail", evidenceMode: "observed" },
      { record: { id: RULE }, state: "selected", verdict: "pass", evidenceMode: "observed", ...opts.record },
    ],
  });
  w("control/run/subject-pins.json", { version: 1, artifactSha256: opts.controlPins ?? PINS, configSha256: H("c") });
  w("control/remote.log", `reports in /home/pdpp/runs/${opts.runId ?? RUN}/out/run (exit 2)\n`);
  (opts.countedPins ?? [PINS, PINS]).forEach((pins, i) =>
    w(`counted-s${i}/run/subject-pins.json`, { version: 1, artifactSha256: pins, configSha256: H("e") })
  );
  w("counted-s0/run/evidence/private/results.json", {});
  w("controls.tsv", `# rule\tassessment\trun id\n${RULE}\t${join(t, "control/run/assessment.json")}\t${RUN}\n`);
  return { t, sr: join(t, "counted-s0/run/evidence/private/results.json"), tsv: join(t, "controls.tsv") };
}

const counted = (outcome = "not-run") => ({
  required: [{ caseId: `AS-42/x@${RULE}`, requirement: { id: RULE }, outcome }],
  should: [],
  may: [],
});

test("a control that passed observed, on the counted pins, with no counted fail or error, is admitted", () => {
  const f = fixture();
  const [v] = isolatedControls(f.sr, counted(), new Set([RULE]), f.tsv);
  assert.equal(v?.admitted, true, v?.reason);
});

test("a pin mismatch keeps the rule missing, with the reason", () => {
  const f = fixture({ controlPins: [H("a"), H("f")] });
  const [v] = isolatedControls(f.sr, counted(), new Set([RULE]), f.tsv);
  assert.equal(v?.admitted, false);
  assert.match(v?.reason ?? "", /product pins differ/u);
});

test("a control that did not pass observed keeps the rule missing", () => {
  for (const record of [{ verdict: "not-run" }, { verdict: "fail" }, { evidenceMode: "attested" }, { state: "not-applicable" }]) {
    const f = fixture({ record });
    const [v] = isolatedControls(f.sr, counted(), new Set([RULE]), f.tsv);
    assert.equal(v?.admitted, false, JSON.stringify(record));
    assert.match(v?.reason ?? "", /not selected\/pass\/observed/u);
  }
});

test("a counted case that failed or errored keeps the rule missing, naming the case", () => {
  for (const outcome of ["fail", "error"]) {
    const f = fixture();
    const [v] = isolatedControls(f.sr, counted(outcome), new Set([RULE]), f.tsv);
    assert.equal(v?.admitted, false);
    assert.match(v?.reason ?? "", new RegExp(`case AS-42/x@${RULE} of the counted run observed ${outcome}`, "u"));
  }
});

test("a row whose run id is not the control's run is refused", () => {
  const f = fixture({ runId: "20261212T000000-000000-00000000" });
  const [v] = isolatedControls(f.sr, counted(), new Set([RULE]), f.tsv);
  assert.equal(v?.admitted, false);
  assert.match(v?.reason ?? "", /does not report into runs/u);
});

test("counted shards that disagree on product pins admit nothing", () => {
  const f = fixture({ countedPins: [PINS, [H("a"), H("d")]] });
  assert.equal(countedRunPins(f.sr, (p) => require_(p)), undefined);
  const [v] = isolatedControls(f.sr, counted(), new Set([RULE]), f.tsv);
  assert.equal(v?.admitted, false);
});

test("a rule the counted run does not list as missing is left alone, and no tsv means no controls", () => {
  const f = fixture();
  assert.equal(isolatedControls(f.sr, counted(), new Set(), f.tsv)[0]?.admitted, false);
  assert.deepEqual(isolatedControls(f.sr, counted(), new Set([RULE]), join(f.t, "absent.tsv")), []);
});

test("a malformed row is an error, not a silent skip", () => {
  assert.throws(() => parseControls(`${RULE}\tonly-two-cells\n`), /exactly rule, assessment path and run id/u);
  assert.equal(judgeControl({ rule: RULE, assessment: "/nonexistent", runId: RUN }, {
    missing: new Set([RULE]), countedReport: counted(), countedPins: PINS, readText: () => undefined,
  }).admitted, false);
});

import { readFileSync } from "node:fs";
function require_(p: string) {
  try {
    return readFileSync(p, "utf8");
  } catch {
    return undefined;
  }
}
