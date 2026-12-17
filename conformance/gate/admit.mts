// Local, submit-nothing run of the suite's own admissions check (admissions.ts assessAdmissions) over a joined report.
// usage: node --import tsx admit.mts SUITE_SRC KIT_TARGET_TS SHARD_RESULTS_JSON REPORT_JSON
import { existsSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [suiteSrc, kitTarget, shardResults, reportPath] = process.argv.slice(2);
const imp = (p: string) => import(pathToFileURL(p).href);
const { assessAdmissions } = await imp(`${suiteSrc}/report/admissions.ts`);
const { buildAssessmentPlan } = await imp(`${suiteSrc}/report/plan.ts`);
const { readPackResults } = await imp(`${suiteSrc}/report/rerun-pack.ts`);
const { buildAttestationContext, readStatements } = await imp(`${suiteSrc}/report/publish.ts`);
const { subjectSha256 } = await imp(`${suiteSrc}/report/attestation.ts`);
const { createVanaTarget } = await imp(kitTarget);
const pack = readPackResults(JSON.parse(readFileSync(shardResults, "utf8")));
const roles: string[] = pack.identity.roles;
const adapter = createVanaTarget(process.env.PDPP_VANA_CONFIG as string);
const artifacts = adapter.families?.sourceArtifacts ? ["source-declaration"] : [];
const plan = buildAssessmentPlan({ roles: [...roles, ...artifacts], artifacts, declarations: adapter.declarations });
const report = JSON.parse(readFileSync(reportPath, "utf8"));
const admRoles = roles.filter((r) => ["client", "authorization-server", "resource-server", "source-declaration"].includes(r));
const intake = { roles: admRoles, reportSubjectId: report.subject.id, reportSubjectVersion: report.subject.version };
// ADMIT_STATEMENTS_DIR: statements.json, trust-root.json, subject.json (as sign-statements writes them); screened by admissions itself.
const sd = process.env.ADMIT_STATEMENTS_DIR;
const opts: any = { plan };
if (sd) {
  const rd = (f: string) => JSON.parse(readFileSync(`${sd}/${f}`, "utf8"));
  const subject = rd("subject.json");
  opts.context = buildAttestationContext({ now: new Date(), subject, trustRoot: rd("trust-root.json"), ...(existsSync(`${sd}/revocations.json`) && { revocations: rd("revocations.json") }) });
  opts.statements = readStatements(rd("statements.json"));
  (intake as any).reportSubjectSha256 = subjectSha256(subject);
  const { screenAttestations } = await imp(`${suiteSrc}/report/attestation.ts`);
  try {
    const c = screenAttestations(report, opts.statements, { ...opts.context, maxAgeDays: 365 });
    console.log(`SCREEN accepted ${c.accepted.length} refused ${c.refused.length} closes ${c.accepted.flatMap((a: any) => a.closes).length} refusedSlots ${c.accepted.flatMap((a: any) => a.refusedSlots).length}; subjectParty ${opts.context.subject.party.id} vs report ${report.subject.id}; pinDigest report ${report.subjectPinDigest} vs subject ${subjectSha256(subject)}`);
    const why: Record<string, number> = {};
    for (const r of c.refused) { const k = JSON.stringify(r.reason ?? r.code ?? r).slice(0, 160); why[k] = (why[k] ?? 0) + 1; }
    for (const a of c.accepted) for (const r of a.refusedSlots) { const k = "slot: " + JSON.stringify(r).slice(0, 160); why[k] = (why[k] ?? 0) + 1; }
    for (const [k, n] of Object.entries(why)) console.log(`  SCREEN ${n}x ${k}`);
  } catch (e) { console.log(`SCREEN threw ${e}`); }
}
const out = assessAdmissions(report, intake, opts);
const byId = new Map(report.records.map((r: any) => [r.record.id, r]));
console.log(`report ${reportPath}: exitCode ${report.exitCode}; roles ${admRoles.join(",")}; signedStatements ${report.signedStatements.length}`);
for (const b of out.inputBlockers ?? []) console.log(`INPUT BLOCKER ${b.item}: ${b.reason}`);
for (const r of out.roles ?? []) {
  console.log(`== ${r.role}: registered eligible=${r.registered.eligible}; other-party ${r.otherPartyRecords.length}`);
  for (const b of r.registered.blockers) {
    const kinds: Record<string, number> = {};
    for (const id of b.requirementIds) {
      const row: any = byId.get(id);
      const k = !row ? "no row" : row.state === "selected" ? `${row.verdict}${row.evidenceMode === "attested" ? " (attested slot)" : ""}` : `${row.state}${row.basis?.shownBy ? "/" + row.basis.shownBy : ""}`;
      kinds[k] = (kinds[k] ?? 0) + 1;
    }
    console.log(`  blocker ${b.item}: ${b.reason} [${b.requirementIds.length}] ${JSON.stringify(kinds)}`);
  }
}

// ADMIT_DEBUG: why each blocked required record is missing (mirrors admissions.ts standing(); diagnostic only)
if (process.env.ADMIT_DEBUG) {
  const byCase = new Map<string, any[]>();
  for (const b of ["required", "should", "may"]) for (const a of report[b] ?? []) {
    const k = `${a.requirementId ?? a.requirement?.id}/${a.caseId}`; byCase.set(k, [...(byCase.get(k) ?? []), a]);
  }
  const tally: Record<string, number> = {}; const ex: Record<string, string> = {};
  for (const r of out.roles ?? []) for (const b of r.registered.blockers) {
    if (!b.reason.startsWith("Required executable")) continue;
    for (const id of b.requirementIds) {
      const row: any = byId.get(id); const e: any = plan.entries.find((x: any) => x.record.id === id);
      let why = "";
      if (!row) why = "no row";
      else if (row.state === "not-applicable" && row.basis?.shownBy === "declaration") {
        const cases = e?.kind === "declared" && e.underlying?.kind === "cases" ? e.underlying.cases : [];
        const contra = cases.filter((c: any) => (byCase.get(`${id}/${c.caseId}`) ?? []).some((a: any) => a.outcome === "pass" || a.outcome === "fail"));
        const same = e?.kind === "declared" && JSON.stringify({ c: row.basis.condition, e: row.basis.evidence }) === JSON.stringify({ c: e.declaration?.condition, e: e.declaration?.evidence });
        why = `NA-decl plan=${e?.kind}/${e?.declaration?.kind} sameDecl=${same} contradicted=${contra.length}`;
      } else {
        const cases = e?.kind === "declared" ? e.underlying?.cases : e?.cases;
        const bad = (cases ?? []).filter((c: any) => { const h = byCase.get(`${id}/${c.caseId}`); return !h || h[0].outcome !== "pass"; });
        const wi = (row.reasons ?? []).some((x: any) => x.code === "what-if:would-close");
        why = `${row.state}/${row.verdict ?? row.basis?.shownBy} plan=${e?.kind} whatif=${wi} casesNotPass=${bad.length}/${(cases ?? []).length} ${bad[0] ? bad[0].caseId + ":" + (byCase.get(`${id}/${bad[0].caseId}`)?.[0]?.outcome ?? "absent") : ""}`;
      }
      const k = why.replace(/ \S+:\S+$/, "").replace(/casesNotPass=\d+\/\d+/, "casesNotPass>0");
      tally[k] = (tally[k] ?? 0) + 1; ex[k] ??= `${id} ${why}`;
    }
  }
  if (process.env.ADMIT_DEBUG === "2") for (const r of out.roles ?? []) for (const b of r.registered.blockers) for (const id of b.requirementIds) { const row: any = byId.get(id); if (row?.state === "not-applicable" || row?.state === "uncovered") console.log(`  LIST ${r.role} ${id} ${row.state} ${row.basis?.shownBy ?? ""} ${row.basis?.code ?? ""}`); }
  for (const [k, n] of Object.entries(tally).sort((a, b) => b[1] - a[1])) console.log(`  DEBUG ${n}x ${k}  e.g. ${ex[k]}`);
}
// ADMIT_SUMMARY: the fixed-label lines for lead/admit.txt (driver 23:31Z). Counts are per (role, record) over the admission roles.
if (process.env.ADMIT_SUMMARY) {
  const isReq = (l: string) => !["should", "should-not", "may"].includes(l);
  const reqEntries = plan.entries.filter((e: any) => admRoles.includes(e.record.role) && isReq(e.record.level));
  const required = new Set(reqEntries.map((e: any) => e.record.id)).size;
  const pairsTotal = reqEntries.length;
  const miss: string[] = []; const pend: string[] = [];
  for (const r of out.roles ?? []) for (const b of r.registered.blockers) {
    if (b.reason.startsWith("Required executable")) miss.push(...b.requirementIds);
    if (b.reason.startsWith("Pending, not failed")) pend.push(...b.requirementIds);
  }
  const missPairs = miss.length, pendPairs = pend.length;
  { const m = new Set(miss); const p = new Set([...pend].filter((x) => !m.has(x))); miss.length = 0; miss.push(...m); pend.length = 0; pend.push(...p); }
  // n-controls2 12-12 (lead item 7): a rule an isolated control passed, on the counted run's product pins and with no
  // observed fail or error here, leaves the missing list (isolated-controls.mts; rows only from lead/isolated-controls.tsv).
  const { isolatedControls, parseShardList, controlInputs, controlBound } = await import(new URL("./isolated-controls.mts", import.meta.url).href);
  // gate method 06:01Z (H7a): the counted shards are exactly the list gate.py accepted (admit-gate.sh exports ADMIT_SHARDS);
  // without it no control is admitted.
  const shardDirs = parseShardList(process.env.ADMIT_SHARDS);
  const controls = isolatedControls(shardDirs, report, new Set(miss), undefined, controlBound());
  for (const c of controls) console.log(`ISOLATED ${c.rule} ${c.admitted ? "admitted" : "refused"}: ${c.reason}`);
  const isolated = controls.filter((c) => c.admitted).map((c) => c.rule);
  { const kept = miss.filter((id) => !isolated.includes(id)); miss.length = 0; miss.push(...kept); }
  const split: Record<string, number> = { "not run": 0, error: 0, inconclusive: 0, fail: 0, uncovered: 0, "declared twice": 0, other: 0 };
  const other: string[] = [];
  for (const id of miss) {
    const row: any = byId.get(id); const e: any = plan.entries.find((x: any) => x.record.id === id);
    let k = "other";
    if (row?.state === "selected" && ["not-run", "error", "inconclusive", "fail"].includes(row.verdict)) k = row.verdict === "not-run" ? "not run" : row.verdict;
    else if (row?.state === "uncovered") k = "uncovered";
    else if (row?.state === "not-applicable" && row.basis?.shownBy === "observation" && e?.kind === "declared") k = "declared twice";
    split[k]++; if (k === "other") other.push(id);
  }
  const lines = [`required rules: ${required}`, `satisfied: ${required - miss.length - pend.length}`, `missing: ${miss.length + pend.length}`,
    ...Object.entries(split).map(([k, n]) => `${k}: ${n}`), `statement pending: ${pend.length}`];
  if (other.length) lines.push(`# other: ${other.join(" ")}`);
  { const { createHash } = await import("node:crypto"); lines.push(`# control inputs: ${controlInputs.length} files, sha256 ${createHash("sha256").update(JSON.stringify(controlInputs)).digest("hex")}`); }
  if (isolated.length) lines.push(`# isolated controls admitted: ${isolated.length} (${isolated.join(" ")})`);
  // n-keeper 12-12 (lead 04:4xZ final one-hour trigger): ADMIT_MISSIDS=1 also prints every missing rule id (missing + pending).
  if (process.env.ADMIT_MISSIDS) lines.push(`# missing ids: ${[...miss, ...pend].sort().join(" ")}`);
  lines.push(`# pairs (record, role blocker entries): required ${pairsTotal}, missing ${missPairs}, statement pending ${pendPairs}`);
  console.log("SUMMARY-BEGIN\n" + lines.join("\n") + "\nSUMMARY-END");
}
