// page-observations.mts (n-controls2 12-12, lead 05:41Z/05:42Z page-builder job): what the page join must carry so the
// page says what Core 2658 and 2660 ask a report to say, and how each case entered authorization.
//
// Core 2658: "A conformance report MUST classify each assertion as protocol-visible or adapter-observed. Client use,
// retention, erasure, lineage, and backup assertions require a declared deployment adapter identifying the tested
// operation and storage surfaces. Without the required observation, the report MUST mark the assertion UNVERIFIED,
// never passed." Core 2660: "The report MUST identify the exercised storage failure domains."
//
// Nothing here judges anything. It carries what the run recorded:
//   - each case result's `observation` (kind and deployment: operation surfaces, storage surfaces, failure domains);
//   - the held-data cases as the suite's own `buildSection9ScenarioEvidence` reads them (section9-scenarios.ts: a pass
//     without the observation its kind needs is not a pass). Anything but pass, fail or not-applicable reads UNVERIFIED;
//   - the entry route each case's own evidence names (the kit labels the step it played: "Owner-session authorize
//     route (POST /pdpp/v1/authorize ...)" when the client started at the Personal Server, "Account POST /api/pdpp/par" or
//     "Account GET /pdpp/authorize" when it went through Account).
// A field the run did not record is written as not recorded; nothing is defaulted from a guess.

export type Kind = "protocol-visible" | "adapter-observed";
export type Classification = Kind | "not recorded";
export type Entry = "personal-server-direct" | "account";

export interface Deployment {
  readonly adapterId: string;
  readonly operationSurfaces: readonly string[];
  readonly storageSurfaces: readonly string[];
  readonly failureDomains: readonly string[];
  readonly unverified?: readonly string[];
}

interface ResultRow {
  readonly caseId: string;
  readonly outcome?: string;
  readonly observation?: { readonly kind?: string; readonly deployment?: Deployment };
  readonly evidence?: readonly { readonly source?: string }[];
  readonly applicability?: { readonly evidence?: readonly { readonly source?: string }[] };
}

/** The suite's section-9 reading, as buildSection9ScenarioEvidence returns it (only the fields read here). */
export interface HeldDataScenario {
  readonly id: string;
  readonly title: string;
  readonly assertions: readonly {
    readonly id: string;
    readonly kind: Kind;
    readonly verdict: string;
    readonly reasons: readonly { readonly code: string; readonly text: string }[];
    readonly observation?: { readonly kind?: string; readonly deployment?: Deployment };
  }[];
}

// The two page sentences the driver approved (lead 05:56Z). Nothing else is written about entry until the driver
// approves new wording; the per-record `entry` label is the run's own record.
export const ENTRY_SENTENCES = [
  "The Personal Server as released advertises its own authorization endpoint, which serves no app request (404 by GET, 401 by POST without the owner's credential); this is reported as a product finding under AS-1. Results labelled 'Account entry' were measured with the fix this programme built: the Personal Server advertises Account's pushed-request and authorize endpoints.",
  "In the Account setup, the owner's sign-in was replaced by a test session and Account's own test signer; Privy sign-in was not measured (owner authentication is outside Core, line 2841).",
] as const;

const PS_DIRECT = "Owner-session authorize route";
const ACCOUNT = ["Account POST /api/pdpp/par", "Account GET /pdpp/authorize"];

const isKind = (kind: unknown): kind is Kind => kind === "protocol-visible" || kind === "adapter-observed";

/** The entry routes one result's own evidence names. */
export function entriesOf(row: ResultRow): Set<Entry> {
  const sources = [...(row.evidence ?? []), ...(row.applicability?.evidence ?? [])].map(({ source }) => source ?? "");
  const found = new Set<Entry>();
  for (const source of sources) {
    if (source.startsWith(PS_DIRECT)) found.add("personal-server-direct");
    if (ACCOUNT.some((prefix) => source.startsWith(prefix))) found.add("account");
  }
  return found;
}

const entryLabel = (entries: ReadonlySet<Entry>): Entry | "personal-server-direct and account" | undefined =>
  entries.size === 2 ? "personal-server-direct and account" : [...entries][0];

const deploymentOf = (observation: ResultRow["observation"]): Deployment | undefined => {
  const d = observation?.deployment;
  return d && typeof d.adapterId === "string"
    ? {
        adapterId: d.adapterId,
        operationSurfaces: [...(d.operationSurfaces ?? [])],
        storageSurfaces: [...(d.storageSurfaces ?? [])],
        failureDomains: [...(d.failureDomains ?? [])],
        ...(d.unverified?.length ? { unverified: [...d.unverified] } : {}),
      }
    : undefined;
};

/** Plain status of one held-data assertion: never "passed" unless the suite's reading is a pass. */
export function heldDataStatus(verdict: string): "passed" | "failed" | "not applicable" | "UNVERIFIED" {
  return verdict === "pass" ? "passed" : verdict === "fail" ? "failed" : verdict === "not-applicable" ? "not applicable" : "UNVERIFIED";
}

export interface PageObservationInput {
  /** The joined assessment (v3): required, should, may, records. */
  readonly assessment: any;
  /** Every case result the joined packs recorded: legacy case results and each family case's assertion results. */
  readonly results: readonly ResultRow[];
  /** The kind a registered legacy case declares (the suite's own rule: no `observation` is protocol-visible). */
  readonly declaredKinds: ReadonlyMap<string, Kind>;
  /** The suite's own section-9 reading of the run (buildSection9ScenarioEvidence). */
  readonly heldData: readonly HeldDataScenario[];
}

/** What a page lacks of the above (empty when it carries it all). The page join refuses to write a page with problems. */
export function observationProblems(page: any): string[] {
  const problems: string[] = [];
  const assertions = [...(page.required ?? []), ...(page.should ?? []), ...(page.may ?? [])];
  const unclassified = assertions.filter((a: any) => !(isKind(a.classification) || a.classification === "not recorded"));
  if (unclassified.length) problems.push(`${unclassified.length} assertions carry no classification (e.g. ${unclassified[0].caseId})`);
  if (!Array.isArray(page.storageFailureDomains)) problems.push("no storageFailureDomains (Core 2660)");
  if (!Array.isArray(page.heldDataCases?.scenarios)) problems.push("no heldDataCases (Core 2658)");
  const passedWithout = (page.heldDataCases?.scenarios ?? [])
    .flatMap((s: any) => s.assertions)
    .filter((a: any) => a.status === "passed" && a.verdict !== "pass");
  if (passedWithout.length) problems.push(`${passedWithout.length} held-data assertions read passed without the suite's pass`);
  if (typeof page.entry?.personalServerDirect !== "number") problems.push("no entry counts");
  if (JSON.stringify(page.entry?.sentences) !== JSON.stringify(ENTRY_SENTENCES)) problems.push("the entry sentences are not the two the driver approved");
  return problems;
}

/** The assessment with the observations the run recorded carried onto the page. Verdicts and counts are unchanged. */
export function withPageObservations({ assessment, results, declaredKinds, heldData }: PageObservationInput): any {
  const byCase = new Map<string, ResultRow[]>();
  for (const row of results) byCase.set(row.caseId, [...(byCase.get(row.caseId) ?? []), row]);
  const caseEntries = new Map<string, Set<Entry>>();

  const annotate = (assertion: any) => {
    // A legacy case result is keyed by its case id; the page lists one assertion per record it judges (`case@record`).
    const legacyId = String(assertion.caseId).split("@")[0];
    const rows = byCase.get(assertion.caseId) ?? byCase.get(legacyId) ?? [];
    const recorded = rows.map(({ observation }) => observation?.kind).find(isKind);
    const classification: Classification = recorded ?? declaredKinds.get(assertion.caseId) ?? declaredKinds.get(legacyId) ?? "not recorded";
    const deployment = rows.map(({ observation }) => deploymentOf(observation)).find(Boolean);
    const entries = new Set(rows.flatMap((row) => [...entriesOf(row)]));
    caseEntries.set(assertion.caseId, entries);
    const entry = entryLabel(entries);
    return {
      ...assertion,
      classification,
      ...(deployment && { deployment }),
      ...(entry && { entry }),
    };
  };
  const required = (assessment.required ?? []).map(annotate);
  const should = (assessment.should ?? []).map(annotate);
  const may = (assessment.may ?? []).map(annotate);

  const records = (assessment.records ?? []).map((row: any) => {
    const entries = new Set<Entry>((row.caseIds ?? []).flatMap((caseId: string) => [...(caseEntries.get(caseId) ?? [])]));
    const entry = entryLabel(entries);
    return entry ? { ...row, entry } : row;
  });

  // Core 2660: the storage failure domains the run exercised, each with the cases that exercised it. A case that did not
  // run exercised nothing.
  const domains = new Map<string, Set<string>>();
  for (const row of results) {
    if (!row.outcome || row.outcome === "not-run") continue;
    for (const domain of deploymentOf(row.observation)?.failureDomains ?? []) {
      domains.set(domain, (domains.get(domain) ?? new Set()).add(row.caseId));
    }
  }
  const storageFailureDomains = [...domains]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([domain, cases]) => ({ domain, caseIds: [...cases].sort() }));

  const heldDataCases = {
    basis: "buildSection9ScenarioEvidence (report/section9-scenarios.ts) over this run's case results; status UNVERIFIED unless the suite reads pass, fail or not applicable (Core 2658)",
    scenarios: heldData.map(({ id, title, assertions }) => ({
      id,
      title,
      assertions: assertions.map((a) => {
        const deployment = deploymentOf(a.observation);
        return {
          caseId: a.id,
          classification: a.kind,
          status: heldDataStatus(a.verdict),
          verdict: a.verdict,
          reasons: a.reasons.map(({ code, text }) => ({ code, text })),
          ...(deployment && { deployment }),
        };
      }),
    })),
  };

  const counted = records.filter((row: any) => row.entry);
  const viaAccount = counted.filter((row: any) => String(row.entry).includes("account")).length;
  const entry = {
    basis: "the entry route each case's own evidence names (kit step labels); a record with no such evidence carries no entry label",
    personalServerDirect: counted.filter((row: any) => row.entry === "personal-server-direct").length,
    throughAccount: viaAccount,
    sentences: [...ENTRY_SENTENCES],
  };

  return { ...assessment, required, should, may, records, heldDataCases, storageFailureDomains, entry };
}
