// read-only: judge the real isolated-controls.tsv rows with the counted pins set to each control's own pins; the counted run's start
// and heads come from ADMIT_BEGAN, ADMIT_SUITE_HEAD, ADMIT_KIT_HEAD, ADMIT_CARRY_WINDOW and ADMIT_GATE (without them every row refuses)
import { readFileSync } from "node:fs";
import { CONTROLS_TSV, controlBound, judgeControl, parseControls } from "./isolated-controls.mts";
const rows = parseControls(readFileSync(CONTROLS_TSV, "utf8"));
const readText = (p: string) => { try { return readFileSync(p, "utf8"); } catch { return undefined; } };
for (const row of rows) {
  const pins = JSON.parse(readText(row.assessment.replace(/assessment\.json$/u, "subject-pins.json")) ?? "{}").artifactSha256;
  const v = judgeControl(row, { missing: new Set([row.rule]), countedReport: {}, countedPins: pins, readText, bound: controlBound() });
  console.log(JSON.stringify(v));
}
