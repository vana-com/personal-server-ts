// Unit tests of isolated-controls.mts (n-controls2 12-12, lead item 7). Fixtures only; no real run is read.
// Run: node --import tsx --test conformance/gate/test-isolated-controls.mts   (tsx from a pdpp checkout; fixtures go under TMPDIR)
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { type ControlBound, controlBound, controlInputs, countedRunPins, isolatedControls, judgeControl, parseControls, parseShardList, stampSeconds } from "./isolated-controls.mts";

const H = (c: string) => c.repeat(64);
const PINS = [H("a"), H("b")];
const RULE = "7.14-1";
const RUN = "20261212T050702-814967-b1b50270";
const COMMIT = `b1b50270${"0".repeat(32)}`; // the control run id ends with its first 8 hex

const SUITE = "a".repeat(40); // the suite head the fixture's control ran at
const BEGAN = Date.UTC(2026, 11, 12, 6, 0, 0) / 1000; // the counted run started an hour after the control (run id stamp 05:07:02)
// the counted run is at the control's heads, so nothing needs the carry rule unless a test moves a head
const BOUND: ControlBound = { began: BEGAN, windowSeconds: 72 * 3600, suite: SUITE, kit: COMMIT, carries: () => false };

function fixture(opts: { record?: object; controlPins?: string[]; runId?: string; rowRunId?: string; countedPins?: string[][]; revision?: string } = {}) {
  const t = mkdtempSync(join(tmpdir(), "isotest-"));
  const w = (rel: string, body: unknown) => {
    mkdirSync(join(t, rel, ".."), { recursive: true });
    writeFileSync(join(t, rel), typeof body === "string" ? body : JSON.stringify(body));
  };
  w("control/run/assessment.json", {
    suite: { revision: opts.revision ?? SUITE },
    subject: { version: `sha256:${createHash("sha256").update(`personal-server-ts@${COMMIT} ${COMMIT.slice(0, 8)}`).digest("hex")}` },
    records: [
      { record: { id: "7.14-2" }, state: "selected", verdict: "fail", evidenceMode: "observed" },
      { record: { id: RULE }, state: "selected", verdict: "pass", evidenceMode: "observed", ...opts.record },
    ],
  });
  w("control/run/subject-pins.json", { version: 1, artifactSha256: opts.controlPins ?? PINS, configSha256: H("c"), components: { personalServer: { commit: COMMIT } } });
  w("control/remote.log", `subject pins: PS ${(opts.controlPins ?? PINS)[0]?.slice(0, 12)} Account ${(opts.controlPins ?? PINS)[1]?.slice(0, 12)} config ${H("c").slice(0, 12)}\nSuite ${SUITE}; Personal Server ${COMMIT}; Account ${"e".repeat(40)}; reports in /home/pdpp/runs/${opts.runId ?? RUN}/out/run (exit 2)\n`);
  (opts.countedPins ?? [PINS, PINS]).forEach((pins, i) =>
    w(`counted-s${i}/run/subject-pins.json`, { version: 1, artifactSha256: pins, configSha256: H("e") })
  );
  // the row binds its three files by sha256, as the operator's controls file does: assessment, remote.log, subject-pins.json
  const sha = (rel: string) => createHash("sha256").update(readFileSync(join(t, rel))).digest("hex");
  const cells = [RULE, join(t, "control/run/assessment.json"), opts.rowRunId ?? RUN, sha("control/run/assessment.json"), sha("control/remote.log"), sha("control/run/subject-pins.json")];
  w("controls.tsv", `# rule\tassessment\trun id\tdigests\n${cells.join("\t")}\n`);
  // the counted shards are the list gate.py accepted (every one, in order)
  const shards = (opts.countedPins ?? [PINS, PINS]).map((_, i) => join(t, `counted-s${i}`));
  return { t, shards, tsv: join(t, "controls.tsv") };
}

const counted = (outcome = "not-run") => ({
  required: [{ caseId: `AS-42/x@${RULE}`, requirement: { id: RULE }, outcome }],
  should: [],
  may: [],
});

test("a control that passed observed, on the counted pins, with no counted fail or error, is admitted", () => {
  const f = fixture();
  const [v] = isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, BOUND);
  assert.equal(v?.admitted, true, v?.reason);
});

test("a control more than the carry window from the counted run's start, before or after it, is not admitted (P1-4 age)", () => {
  const f = fixture();
  for (const began of [BEGAN + 10 * 24 * 3600, BEGAN - 10 * 24 * 3600]) {
    const [a] = isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, { ...BOUND, began });
    assert.equal(a?.admitted, false);
    assert.match(a?.reason ?? "", /did not start within 72 h of the counted run's start/u);
  }
  // recorded after the counted run started (a control is recorded after a run as often as before it): admitted
  assert.equal(isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, { ...BOUND, began: BEGAN - 3 * 3600 })[0]?.admitted, true);
});

test("a control run at other heads is admitted only when the carry rule lets those heads carry (P1-4 instrument)", () => {
  const f = fixture();
  for (const moved of [{ suite: "c".repeat(40) }, { kit: "d".repeat(40) }]) {
    const seen: string[] = [];
    const no = { ...BOUND, ...moved, carries: (kind: string) => (seen.push(kind), false) };
    const [v] = isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, no);
    assert.equal(v?.admitted, false);
    assert.match(v?.reason ?? "", /a file the control case loads changed/u);
    assert.deepEqual(seen, [Object.keys(moved)[0]]);
    assert.equal(isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, { ...no, carries: () => true })[0]?.admitted, true);
  }
});

test("without the counted run's start and heads no control is admitted; the gate's variables make the bound", () => {
  const f = fixture();
  assert.match(isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv)[0]?.reason ?? "", /start and heads are not known/u);
  assert.equal(controlBound({}), undefined);
  assert.equal(controlBound({ ADMIT_BEGAN: "1", ADMIT_SUITE_HEAD: "a", ADMIT_KIT_HEAD: "b", ADMIT_CARRY_WINDOW: "x", ADMIT_CARRIES: "/g.json" }), undefined);
  // round 10: the carry answers come from a file run.sh wrote (this process starts no child); a file that does not name this run's heads, or is missing, gives no bound
  const dir = mkdtempSync(join(tmpdir(), "controls-bound-"));
  const [t, n] = ["1", "2"].map((x) => x.repeat(40));
  const key = `kit ${t} ${n}`;
  const write = (doc: unknown) => writeFileSync(join(dir, "carries.json"), JSON.stringify(doc));
  const env = { ADMIT_BEGAN: "100", ADMIT_SUITE_HEAD: "a", ADMIT_KIT_HEAD: "b", ADMIT_CARRY_WINDOW: "259200", ADMIT_CARRIES: join(dir, "carries.json"), ADMIT_CARRY_NEEDS: join(dir, "needs.txt") };
  assert.equal(controlBound(env), undefined, "no answers file: no bound");
  write({ suite: "a", kit: "other", answers: {} });
  assert.equal(controlBound(env), undefined, "an answers file for other heads: no bound");
  write({ suite: "a", kit: "b", answers: { [key]: "yes" } });
  assert.equal(controlBound(env), undefined, "an answer that is not a boolean: no bound");
  write({ suite: "a", kit: "b", answers: { [key]: true, [`suite ${t} ${n}`]: false } });
  const b = controlBound(env);
  assert.deepEqual([b?.began, b?.windowSeconds, b?.suite, b?.kit], [100, 259200, "a", "b"]);
  assert.deepEqual([b?.carries("kit", t, n), b?.carries("suite", t, n)], [true, false], "an answered question is the file's answer");
  assert.equal(b?.carries("kit", n, t), false, "an unanswered question is false");
  assert.equal(b?.carries("suite", "x", "y"), false, "a malformed question is false and is not listed");
  assert.equal(b?.carries("kit", t, n), true, "asked again: the same answer");
  assert.equal(
    readFileSync(join(dir, "needs.txt"), "utf8"),
    `kit ${t} ${n}\nsuite ${t} ${n}\nkit ${n} ${t}\n`,
    "every well-formed question asked, answered or not, is listed once, in the order first asked (run.sh's python answers exactly this list from scratch)"
  );
});

test("a control whose log and assessment name different suite heads is refused", () => {
  const f = fixture({ revision: "e".repeat(40) });
  const [v] = isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, BOUND);
  assert.equal(v?.admitted, false);
  assert.match(v?.reason ?? "", /do not name one suite head/u);
});

test("a pin mismatch keeps the rule missing, with the reason", () => {
  const f = fixture({ controlPins: [H("a"), H("f")] });
  const [v] = isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, BOUND);
  assert.equal(v?.admitted, false);
  assert.match(v?.reason ?? "", /product pins differ/u);
});

test("a control that did not pass observed keeps the rule missing", () => {
  for (const record of [{ verdict: "not-run" }, { verdict: "fail" }, { evidenceMode: "attested" }, { state: "not-applicable" }]) {
    const f = fixture({ record });
    const [v] = isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, BOUND);
    assert.equal(v?.admitted, false, JSON.stringify(record));
    assert.match(v?.reason ?? "", /not selected\/pass\/observed/u);
  }
});

test("a counted case that failed or errored keeps the rule missing, naming the case", () => {
  for (const outcome of ["fail", "error"]) {
    const f = fixture();
    const [v] = isolatedControls(f.shards, counted(outcome), new Set([RULE]), f.tsv, BOUND);
    assert.equal(v?.admitted, false);
    assert.match(v?.reason ?? "", new RegExp(`case AS-42/x@${RULE} of the counted run observed ${outcome}`, "u"));
  }
});

test("a row whose run id is not the control's run is refused", () => {
  const f = fixture({ runId: "20261212T000000-000000-00000000" });
  const [v] = isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, BOUND);
  assert.equal(v?.admitted, false);
  assert.match(v?.reason ?? "", /does not report into runs/u);
});

test("a run id stamp that is not a real date is refused, though Date.UTC would roll it into the window (hour 25 of 11 December is 01:07 on 12 December)", () => {
  const impossible = "20261211T250702-814967-b1b50270";
  assert.ok(Number.isNaN(stampSeconds([2026, 12, 11, 25, 7, 2])));
  assert.ok(Number.isNaN(stampSeconds([2026, 2, 30, 0, 0, 0])));
  assert.ok(Number.isNaN(stampSeconds([2026, 13, 1, 0, 0, 0])));
  assert.equal(stampSeconds([2026, 12, 12, 5, 7, 2]), Date.UTC(2026, 11, 12, 5, 7, 2) / 1000);
  const f = fixture({ runId: impossible, rowRunId: impossible });
  const [v] = isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, BOUND);
  assert.equal(v?.admitted, false);
  assert.match(v?.reason ?? "", /not a real date and time/u);
});

test("counted shards that disagree on product pins admit nothing", () => {
  const f = fixture({ countedPins: [PINS, [H("a"), H("d")]] });
  assert.equal(countedRunPins(f.shards, (p) => require_(p)), undefined);
  const [v] = isolatedControls(f.shards, counted(), new Set([RULE]), f.tsv, BOUND);
  assert.equal(v?.admitted, false);
});

test("a rule the counted run does not list as missing is left alone, and no tsv means no controls", () => {
  const f = fixture();
  assert.equal(isolatedControls(f.shards, counted(), new Set(), f.tsv, BOUND)[0]?.admitted, false);
  assert.deepEqual(isolatedControls(f.shards, counted(), new Set([RULE]), join(f.t, "absent.tsv")), []);
});

test("a malformed, unbound or duplicate row is refused with its reason, never skipped and never admitted", () => {
  const readText = () => undefined;
  const inputs = { missing: new Set([RULE]), countedReport: counted(), countedPins: PINS, readText };
  const cases: [string, RegExp][] = [
    [`${RULE}\tonly-two-cells\n`, /needs rule, assessment path, run id and three sha256/u],
    [`${RULE}\t/a/assessment.json\t${RUN}\n`, /unbound/u],
    [`${RULE}\t/a/assessment.json\t${RUN}\t${H("1")}\t${H("2")}\t${H("3")}\n`.repeat(2), /one control per rule/u],
  ];
  for (const [tsv, why] of cases) {
    const rows = parseControls(tsv);
    assert.ok(rows.length >= 1);
    for (const row of rows) {
      const v = judgeControl(row, inputs);
      assert.equal(v.admitted, false);
      assert.match(v.reason, why);
    }
  }
});

test("the counted shard list is JSON strings; a space-split or malformed list counts no shard", () => {
  assert.deepEqual(parseShardList('["/v/run-s0","/v/run name-s1"]'), ["/v/run-s0", "/v/run name-s1"]);
  assert.deepEqual(parseShardList("/v/run-s0 /v/run-s1"), []);
  assert.deepEqual(parseShardList('["/v/run-s0",1]'), []);
  assert.deepEqual(parseShardList('{"a":1}'), []);
  assert.deepEqual(parseShardList(undefined), []);
});

test("every file the control judge read is recorded with its hash, for the tally's header", () => {
  const dir = mkdtempSync(join(tmpdir(), "controls-inputs-"));
  const tsv = join(dir, "controls.tsv");
  writeFileSync(tsv, "# no rows\n");
  isolatedControls([], { records: [] } as never, new Set(), tsv);
  assert.deepEqual(controlInputs, [[tsv, createHash("sha256").update("# no rows\n").digest("hex")]]);
});

test("a rows file that is a link counts as absent: no control is admitted, and the read is recorded as absent", () => {
  const dir = mkdtempSync(join(tmpdir(), "controls-link-"));
  const real = join(dir, "real.tsv");
  const link = join(dir, "link.tsv");
  writeFileSync(real, "# no rows\n");
  symlinkSync(real, link);
  assert.deepEqual(isolatedControls([], { records: [] } as never, new Set(), link), []);
  assert.deepEqual(controlInputs, [[link, null]]);
});

import { readFileSync } from "node:fs";
function require_(p: string) {
  try {
    return readFileSync(p, "utf8");
  } catch {
    return undefined;
  }
}
