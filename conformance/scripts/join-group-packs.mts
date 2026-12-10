// Join disjoint group-run packs of one configuration into one assessment, using only the suite's own code:
// readPackResults (pack reader), createVanaTarget (the kit's adapter, for declarations/families/limits/identity),
// assessFamiliesObserved (the suite's assessment assembly; with rerun.previous it starts no case and carries each
// family case's recorded results), publicAssessmentReport (what --assessment-public applies).
// usage: node --import tsx join.ts SUITE_SRC KIT_TARGET_TS OUT.json [--group-check] PACKDIR...
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [suiteSrc, kitTarget, out, ...rest] = process.argv.slice(2);
const groupCheck = rest[0] === "--group-check";
const dirs = groupCheck ? rest.slice(1) : rest;
const imp = (p: string) => import(pathToFileURL(p).href);
const { readPackResults } = await imp(`${suiteSrc}/report/rerun-pack.ts`);
const { registeredFamilyCaseList } = await imp(`${suiteSrc}/tests/family-registry.ts`);
const { assessFamiliesObserved } = await imp(`${suiteSrc}/suite.ts`);
const { publicAssessmentReport } = await imp(`${suiteSrc}/report/publish.ts`);
const { createVanaTarget } = await imp(kitTarget);

const packs = dirs.map((d) => readPackResults(JSON.parse(readFileSync(`${d}/run/evidence/private/results.json`, "utf8"))));
const first = packs[0];
for (const p of packs) {
  // targetVersion is "personal-server-ts@<full sha> <short sha>"; the short form's length follows each host's git.
  if (p.identity.targetVersion.split(" ")[0] !== first.identity.targetVersion.split(" ")[0]) throw new Error("targetVersion differs");
  for (const k of ["suiteSha256", "specSha256", "targetId"]) {
    if (p.identity[k] !== first.identity[k]) throw new Error(`identity ${k} differs across packs`);
  }
  if (JSON.stringify(p.identity.capabilityAnswers) !== JSON.stringify(first.identity.capabilityAnswers)) {
    throw new Error("capability answers differ across packs");
  }
}
const legacy = new Map<string, unknown>();
const family = new Map<string, any>();
for (const p of packs) {
  for (const row of p.legacy) {
    if (legacy.has(row.caseId)) throw new Error(`legacy case in two packs: ${row.caseId}`);
    legacy.set(row.caseId, row);
  }
  for (const row of p.family) {
    if (family.has(row.caseId)) throw new Error(`family case in two packs: ${row.caseId}`);
    family.set(row.caseId, row);
  }
}
// A family case no pack ran is carried with no results, so the suite's own rule for a planned case without a result
// applies (buildAssessmentReport: Error, "Result for <case>"); nothing is invented for it.
const unrun: string[] = [];
if (!groupCheck) {
  for (const c of registeredFamilyCaseList()) {
    if (!family.has(c.caseId)) { family.set(c.caseId, { caseId: c.caseId, results: [] }); unrun.push(c.caseId); }
  }
}
const adapter = createVanaTarget(process.env.PDPP_VANA_CONFIG as string);
const roles = first.identity.roles;
const group = groupCheck
  ? {
      legacy: new Set(packs.flatMap((p: any) => p.group.filter((g: string) => g.startsWith("legacy:")).map((g: string) => g.slice(7)))),
      family: new Set(packs.flatMap((p: any) => p.group.filter((g: string) => g.startsWith("family:")).map((g: string) => g.slice(7)))),
    }
  : undefined;
const { assessment: assessed } = await assessFamiliesObserved(adapter, roles, {
  legacyResults: [...legacy.values()],
  capabilityAnswers: first.identity.capabilityAnswers,
  rerun: { caseIds: new Set(), previous: [...family.values()] },
  ...(group && { group }),
});
// The one descriptive (non-verdict) line the adapter computes from its own page ledger: summed over the packs.
let onPage = 0, fallback = 0;
// Each pack's own adapter-written count line (from that run's assessment), summed.
for (const d of dirs) {
  const own = JSON.parse(readFileSync(`${d}/run/assessment.json`, "utf8")).subject.limits as string[];
  const m = own.map((l) => /^Owner reviews so far: (\d+) on the page, (\d+) on the JSON route/.exec(l)).find(Boolean);
  if (m) { onPage += Number(m[1]); fallback += Number(m[2]); }
}
const COUNT = /^Owner reviews so far: \d+ on the page, \d+ on the JSON route/;
const assessment = {
  ...assessed,
  subject: {
    ...assessed.subject,
    limits: assessed.subject.limits.map((l: string) => COUNT.test(l) ? l.replace(/^Owner reviews so far: \d+ on the page, \d+ on the JSON route/, `Owner reviews so far: ${onPage} on the page, ${fallback} on the JSON route`) : l),
  },
};
writeFileSync(out, `${JSON.stringify(publicAssessmentReport(assessment), null, 2)}\n`);
writeFileSync(`${out}.private.json`, `${JSON.stringify(assessment, null, 2)}\n`);
writeFileSync(`${out}.unrun-family.json`, `${JSON.stringify(unrun, null, 2)}\n`);
process.stderr.write(`packs ${packs.length}, legacy ${legacy.size}, family ${family.size}, records ${assessment.records.length}\n`);
process.stderr.write(`${JSON.stringify(assessment.counts)}\n`);
process.exit(0);
