// Join disjoint group-run packs of one configuration into one assessment, using only the suite's own code:
// readPackResults (pack reader), createVanaTarget (the kit's adapter, for declarations/families/limits/identity),
// assessFamiliesObserved (the suite's assessment assembly; with rerun.previous it starts no case and carries each
// family case's recorded results), publicAssessmentReport (what --assessment-public applies).
// usage: node --import tsx join.ts SUITE_SRC KIT_TARGET_TS OUT.json [--group-check] PACKDIR...
// Environment (all optional; unset means the join does exactly what it did before):
//   JOIN_SUITE_REVISION / JOIN_SUITE_DIRTY  the suite commit the shards ran and whether a suite patch was applied;
//                                           written to suite.revision / suite.dirty (a git export has no .git to read).
//   JOIN_STATEMENTS_DIR  a dir with statements.json, trust-root.json, subject.json (and revocations.json): the suite's
//                        own screening (publish.ts screenAssessment, the code `--statements --trust-root --subject` runs)
//                        is applied to the joined assessment before the public view is made. A statement changes no outcome.
// The joined assessment also carries `registeredCheck`: what the suite's own admissions check (report/admissions.ts
// assessAdmissions, Registered, intake items aside) lists per role as missing and as waiting for a signed statement, so a
// reader of the page lists exactly those rules and cannot disagree with the check. A suite checkout without the check
// writes no `registeredCheck` and prints why.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [suiteSrc, kitTarget, out, ...rest] = process.argv.slice(2);
const groupCheck = rest[0] === "--group-check";
const dirs = groupCheck ? rest.slice(1) : rest;
const rd2 = (f: string) => (existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : undefined);
const imp = (p: string) => import(pathToFileURL(p).href);
const { readPackResults } = await imp(`${suiteSrc}/report/rerun-pack.ts`);
const { registeredFamilyCaseList } = await imp(`${suiteSrc}/tests/family-registry.ts`);
const { assessFamiliesObserved } = await imp(`${suiteSrc}/suite.ts`);
const { publicAssessmentReport, buildAttestationContext, readStatements, screenAssessment } = await imp(`${suiteSrc}/report/publish.ts`);
const { subjectSha256 } = await imp(`${suiteSrc}/report/attestation.ts`);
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
const joined = {
  ...assessed,
  ...(process.env.JOIN_SUITE_REVISION && {
    suite: { ...assessed.suite, revision: process.env.JOIN_SUITE_REVISION, dirty: process.env.JOIN_SUITE_DIRTY === "true" },
  }),
  subject: {
    ...assessed.subject,
    limits: assessed.subject.limits.map((l: string) => COUNT.test(l) ? l.replace(/^Owner reviews so far: \d+ on the page, \d+ on the JSON route/, `Owner reviews so far: ${onPage} on the page, ${fallback} on the JSON route`) : l),
  },
};

// Signed statements, the way the suite's run applies them: the run records its subject pins (here: the pins every joined
// shard recorded, when they all agree), then screenAssessment checks each statement and attaches the accepted ones.
let assessment = joined;
const statementsDir = process.env.JOIN_STATEMENTS_DIR;
if (statementsDir) {
  const rd = (f: string) => JSON.parse(readFileSync(`${statementsDir}/${f}`, "utf8"));
  const subject = rd("subject.json");
  const pins = dirs.map((d) => rd2(`${d}/run/subject-pins.json`));
  const key = (p: any) => (p ? JSON.stringify([[...p.artifactSha256].sort(), p.configSha256]) : "none");
  const agreed = new Set(pins.map(key));
  const runSubject = agreed.size === 1 && pins[0] ? { party: subject.party, artifactSha256: pins[0].artifactSha256, configSha256: pins[0].configSha256 } : undefined;
  if (!runSubject) {
    process.stderr.write(`statements: the ${dirs.length} shards recorded ${agreed.size} different subject pins (or none): no pins are recorded and every statement is refused as wrong-subject\n`);
  }
  const context = buildAttestationContext({
    now: new Date(),
    subject,
    trustRoot: rd("trust-root.json"),
    ...(existsSync(`${statementsDir}/revocations.json`) && { revocations: rd("revocations.json") }),
  });
  assessment = screenAssessment(
    { ...joined, ...(runSubject && { subjectPinDigest: subjectSha256(runSubject) }) },
    readStatements(rd("statements.json")),
    context,
  );
  process.stderr.write(`statements: accepted ${assessment.signedStatements.length}, refused ${assessment.refused?.length ?? 0}, slots closed ${assessment.slots?.length ?? 0}\n`);
}
// The suite's own admissions check over the joined assessment (the call admissions.ts's CLI makes; the plan is built as the
// assessment's own: this adapter's roles, source artifact and declarations). The intake facts are not asked here, so only
// the per-role record lists are kept. `missing` and `pendingStatements` are the check's own requirementIds.
try {
  const { assessAdmissions } = await imp(`${suiteSrc}/report/admissions.ts`);
  const { buildAssessmentPlan } = await imp(`${suiteSrc}/report/plan.ts`);
  const artifacts = adapter.families?.sourceArtifacts ? ["source-declaration"] : [];
  const plan = buildAssessmentPlan({ roles: [...roles, ...artifacts], artifacts, declarations: adapter.declarations });
  const admRoles = roles.filter((r: string) => ["client", "authorization-server", "resource-server", "source-declaration"].includes(r));
  const intake: Record<string, unknown> = { roles: admRoles, reportSubjectId: assessment.subject.id, reportSubjectVersion: assessment.subject.version };
  const options: Record<string, unknown> = { plan };
  if (statementsDir) {
    const rd = (f: string) => JSON.parse(readFileSync(`${statementsDir}/${f}`, "utf8"));
    const subject = rd("subject.json");
    options.context = buildAttestationContext({ now: new Date(), subject, trustRoot: rd("trust-root.json"), ...(existsSync(`${statementsDir}/revocations.json`) && { revocations: rd("revocations.json") }) });
    options.statements = readStatements(rd("statements.json"));
    intake.reportSubjectSha256 = subjectSha256(subject);
  }
  const decision = assessAdmissions(assessment, intake, options);
  const isRequired = (level: string) => !["should", "should-not", "may"].includes(level);
  const has = (prefix: string, blockers: { reason: string; requirementIds: string[] }[]) =>
    blockers.filter((b) => b.reason.startsWith(prefix)).flatMap((b) => b.requirementIds);
  (assessment as any).registeredCheck = {
    basis: "assessAdmissions (report/admissions.ts), Registered, intake items aside",
    attested: (decision.attestedSlots ?? []).map((a: any) => ({ requirementId: a.requirementId, label: a.label })),
    roles: (decision.roles ?? []).map((r: any) => ({
      role: r.role,
      required: plan.entries.filter((e: any) => e.record.role === r.role && isRequired(e.record.level)).length,
      missing: has("Required executable", r.registered.blockers),
      pendingStatements: has("Pending, not failed", r.registered.blockers),
      otherParty: r.otherPartyRecords ?? [],
    })),
  };
  const rc = (assessment as any).registeredCheck;
  process.stderr.write(`registeredCheck: ${rc.roles.map((r: any) => `${r.role} required ${r.required} missing ${r.missing.length} pending ${r.pendingStatements.length}`).join("; ")}\n`);
  if (statementsDir && assessment.signedStatements.length > rc.attested.length) {
    process.stderr.write(`registeredCheck: the screening accepted ${assessment.signedStatements.length} statements but the admissions check covers ${rc.attested.length} slots (it needs the statements' subject party to equal the report's subject id and the same subject digest)\n`);
  }
} catch (cause) {
  // an official page always carries the suite's own admissions check: a join that cannot write it fails
  throw new Error(`registeredCheck could not be written: ${cause}`);
}
// n-controls2 12-12 (page-builder job): carry what the run recorded for Core 2658/2660 and each case's entry route onto
// the page (page-observations.mts). Verdicts, counts and registeredCheck are not changed. The held-data reading is the
// suite's own buildSection9ScenarioEvidence over this run's legacy case results and its registered cases' kinds.
{
  const { withPageObservations, observationProblems } = await import(new URL("./page-observations.mts", import.meta.url).href);
  const { buildSection9ScenarioEvidence, section9ScenarioId } = await imp(`${suiteSrc}/report/section9-scenarios.ts`);
  const { ALL_CASES } = await imp(`${suiteSrc}/suite.ts`);
  const declaredKinds = new Map<string, any>(ALL_CASES.map((c: any) => [c.caseId, c.observation?.kind ?? "protocol-visible"]));
  const legacyRows = [...legacy.values()] as any[];
  const planned = ALL_CASES.filter((c: any) => section9ScenarioId(c.caseId)).map((c: any) => ({ caseId: c.caseId, kind: declaredKinds.get(c.caseId) }));
  const heldData = buildSection9ScenarioEvidence(legacyRows, new Set(roles), adapter.processingSupport, planned);
  const results = [...legacyRows, ...[...family.values()].flatMap((unit: any) => unit.results ?? [])];
  assessment = withPageObservations({ assessment, results, declaredKinds, heldData });
  const problems = observationProblems(assessment);
  if (problems.length) throw new Error(`page observations: ${problems.join("; ")}`);
  const a = assessment as any;
  process.stderr.write(`page observations: held-data scenarios ${a.heldDataCases.scenarios.length}, storage failure domains ${a.storageFailureDomains.length}, entry personal-server-direct ${a.entry.personalServerDirect} account ${a.entry.throughAccount}, entry sentences ${a.entry.sentences.length}\n`);
}
writeFileSync(out, `${JSON.stringify(publicAssessmentReport(assessment), null, 2)}\n`);
writeFileSync(`${out}.private.json`, `${JSON.stringify(assessment, null, 2)}\n`);
writeFileSync(`${out}.unrun-family.json`, `${JSON.stringify(unrun, null, 2)}\n`);
process.stderr.write(`packs ${packs.length}, legacy ${legacy.size}, family ${family.size}, records ${assessment.records.length}\n`);
process.stderr.write(`${JSON.stringify(assessment.counts)}\n`);
process.exit(0);
