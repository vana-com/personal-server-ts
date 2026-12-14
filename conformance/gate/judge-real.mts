// read-only: judge the real isolated-controls.tsv rows with the counted pins set to each control's own pins
import { readFileSync } from "node:fs";
import { judgeControl, parseControls } from "/home/tnunamak/.tmp/endgame/admit/isolated-controls.mts";
const rows = parseControls(readFileSync("/home/tnunamak/.local/state/pdpp-conformance/lead/isolated-controls.tsv", "utf8"));
const readText = (p: string) => { try { return readFileSync(p, "utf8"); } catch { return undefined; } };
for (const row of rows) {
  const pins = JSON.parse(readText(row.assessment.replace(/assessment\.json$/u, "subject-pins.json")) ?? "{}").artifactSha256;
  const v = judgeControl(row, { missing: new Set([row.rule]), countedReport: {}, countedPins: pins, readText });
  console.log(JSON.stringify(v));
}
