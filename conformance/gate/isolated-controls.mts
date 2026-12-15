// isolated-controls.mts (n-controls2 12-12, lead item 7; gate method 06:01Z, H7a/H7b): the join of an isolated control
// into the official admission. A rule a separate assessment observed passing in isolation (for example a clocked lifecycle
// process the main run cannot host) is admitted for the counted run only when ALL hold; otherwise it stays missing, with
// the reason printed:
//   1. the tsv row names a rule the counted run's admission lists as missing, and it is the only row for that rule;
//   2. the row binds one control run by digest (H7b): the sha256 of <assessment>, of <assessment dir>/../remote.log and of
//      <assessment dir>/subject-pins.json equal the three digests the row records, so a rerun into the same dir, or a file
//      from another run, refuses;
//   3. the control's assessment has exactly one record for the rule, and it reads selected, pass, observed;
//   4. the log is that run's: it reports into runs/<run id>/ exactly once, and the "subject pins: PS <12> Account <12>"
//      line it printed equals the first 12 hex of the artifactSha256 in subject-pins.json;
//   4b. (lead 06:5xZ) the assessment and the pins are the named run's, by their content, not only by the row's digests:
//      the run id ends in -<first 8 hex of the Personal Server commit>; subject-pins.json components.personalServer.commit
//      is that commit; the log's report line names "Personal Server <that commit>"; and the assessment's subject.version is
//      the digest the suite publishes for the Vana target version of that commit (sha256 of
//      "personal-server-ts@<commit> <first 8>", report/shareable.ts digest). Kit and suite are not compared: the control
//      records its own instrument.
//   5. the control's product pins equal the counted run's: subject-pins.json artifactSha256 ([Personal Server, Account])
//      equals the one artifactSha256 that EVERY counted shard recorded (H7a: the counted shards are the exact list gate.py
//      accepted, ADMIT_SHARDS; a shard with no readable run/subject-pins.json refuses, it is never dropped);
//   6. no case of the rule in the counted report observed a fail or an error.
//   7. (age and instrument, the carried one-hour pack's rule) the control run started within the carry window of the counted run's
//      start, before or after it (the run id's stamp, bound by the log digest; a control is recorded after a run as often as before); and the suite and kit it ran at (the
//      log's "Suite <40 hex>; Personal Server <40 hex>" line, and the assessment's suite.revision, which must agree) are the
//      counted run's, or the carry rule says no frozen file changed between them (the answers file, gate.py --carries).
// What cannot be bound: the control run writes no authenticated receipt, and neither the assessment nor the pins carry the
// run id. Check 4b binds them to the run's Personal Server commit; two control runs of the same commit are told apart only
// by the row's digests.
// Nothing here edits a verdict: the counted report and the control's assessment are read as the suite wrote them.
// Rows: lead/isolated-controls.tsv, tab-separated
//   rule<TAB>assessment path<TAB>run id<TAB>assessment sha256<TAB>remote.log sha256<TAB>subject-pins.json sha256
// blank and # lines are skipped; a row without the three digests is refused ("unbound").
import { createHash } from "node:crypto";
import { appendFileSync, lstatSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";

// The control rows file is a parameter: PDPP_GATE_CONTROLS_TSV, default the operator's lead state folder.
export const CONTROLS_TSV = process.env.PDPP_GATE_CONTROLS_TSV
  ?? `${process.env.HOME ?? ""}/.local/state/pdpp-conformance/lead/isolated-controls.tsv`;

export interface ControlRow {
  readonly rule: string;
  readonly assessment: string;
  readonly runId: string;
  /** sha256 of the assessment, remote.log and subject-pins.json, or undefined when the row does not record all three. */
  readonly digests?: readonly [string, string, string];
  /** Why the row cannot be judged (malformed), if so. */
  readonly malformed?: string;
}

export interface ControlVerdict {
  readonly rule: string;
  readonly admitted: boolean;
  readonly reason: string;
}

/** What a judgement reads. Injected so the unit test runs on fixtures. */
export interface ControlInputs {
  /** Rules the counted run's admission lists as missing. */
  readonly missing: ReadonlySet<string>;
  /** The counted run's joined report (its required, should and may assertions are read). */
  readonly countedReport: { readonly [bucket: string]: unknown };
  /** The one artifactSha256 every counted shard recorded, or undefined when any is absent, unreadable or different. */
  readonly countedPins: readonly string[] | undefined;
  readonly readText: (path: string) => string | undefined;
  /** The counted run's start and heads, from the gate; without it no control is admitted. */
  readonly bound?: ControlBound;
}

export interface ControlBound {
  /** Epoch seconds of the counted run's start minute. */
  readonly began: number;
  readonly windowSeconds: number;
  readonly suite: string;
  readonly kit: string;
  /** The suite's carry rule between two heads, as gate.py answered it (the answers file; no child process is started here). */
  readonly carries: (kind: "suite" | "kit", then: string, now: string) => boolean;
}

/**
 * What the gate handed over (ADMIT_BEGAN, ADMIT_SUITE_HEAD, ADMIT_KIT_HEAD, ADMIT_CARRY_WINDOW, ADMIT_CARRIES); undefined when any is
 * missing. This process starts no child process (round 10): the carry rule (gate.py --carries) is answered outside it. ADMIT_CARRIES
 * is a JSON file {suite, kit, qhash, answers: {"<kind> <then> <now>": boolean}}, written by run.sh's python in a folder this process
 * can only read; it must name this run's two heads. Every question asked is appended to ADMIT_CARRY_NEEDS (a folder this process may
 * write, holding nothing else) once; a question the file does not answer is false, and run.sh answers the whole list before its next pass.
 */
export function controlBound(env: NodeJS.ProcessEnv = process.env): ControlBound | undefined {
  const { ADMIT_BEGAN: began, ADMIT_SUITE_HEAD: suite, ADMIT_KIT_HEAD: kit, ADMIT_CARRY_WINDOW: window, ADMIT_CARRIES: file, ADMIT_CARRY_NEEDS: needs } = env;
  if (!(began && /^\d+$/u.test(began) && window && /^\d+$/u.test(window) && suite && kit && file)) {
    return undefined;
  }
  let answers: Record<string, boolean> | undefined;
  try {
    const doc = JSON.parse(readFileSync(file, "utf8")) as { suite?: unknown; kit?: unknown; answers?: unknown };
    const a = doc.answers;
    if (doc.suite === suite && doc.kit === kit && typeof a === "object" && a !== null && !Array.isArray(a) && Object.values(a).every((v) => typeof v === "boolean")) {
      answers = a as Record<string, boolean>;
    }
  } catch {
    answers = undefined;
  }
  if (answers === undefined) {
    return undefined;
  }
  // every well-formed question is written to ADMIT_CARRY_NEEDS once, in the order it is first asked, answered or not (round 11: the
  // wrapper's python answers exactly this list from scratch, and a pass is final only when the answers it read cover exactly it)
  const asked = new Set<string>();
  const carries = (kind: "suite" | "kit", then: string, now: string) => {
    const key = `${kind} ${then} ${now}`;
    if (needs && !asked.has(key) && /^(suite|kit) [0-9a-f]{40} [0-9a-f]{40}$/u.test(key)) {
      asked.add(key);
      appendFileSync(needs, `${key}\n`);
    }
    return Object.hasOwn(answers, key) && answers[key] === true;
  };
  return { began: Number(began), windowSeconds: Number(window), suite, kit, carries };
}

const HEX64 = /^[0-9a-f]{64}$/u;
const sha256 = (text: string) => createHash("sha256").update(text, "utf8").digest("hex");

export function parseControls(tsv: string): ControlRow[] {
  const rows = tsv
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line): ControlRow => {
      const cells = line.split("\t").map((cell) => cell.trim());
      const [rule = "", assessment = "", runId = "", a = "", l = "", p = ""] = cells;
      if (!(rule && assessment && runId) || cells.length > 6) {
        return { rule: rule || line, assessment, runId, malformed: "a row needs rule, assessment path, run id and three sha256" };
      }
      if (cells.length !== 6 || ![a, l, p].every((d) => HEX64.test(d))) {
        return { rule, assessment, runId, malformed: "unbound: the row records no sha256 of the assessment, remote.log and subject-pins.json" };
      }
      return { rule, assessment, runId, digests: [a, l, p] };
    });
  const count = new Map<string, number>();
  for (const { rule } of rows) count.set(rule, (count.get(rule) ?? 0) + 1);
  return rows.map((row) =>
    (count.get(row.rule) ?? 0) > 1 ? { ...row, malformed: `${count.get(row.rule)} rows name ${row.rule}; one control per rule` } : row
  );
}

const pinsOf = (text: string | undefined): readonly string[] | undefined => {
  try {
    const pins = text === undefined ? undefined : JSON.parse(text)?.artifactSha256;
    return Array.isArray(pins) && pins.length === 2 && pins.every((p) => typeof p === "string" && HEX64.test(p))
      ? pins
      : undefined;
  } catch {
    return undefined;
  }
};

/** The one artifactSha256 that every counted shard recorded; undefined when the list is empty or any shard has none. */
export function countedRunPins(shardDirs: readonly string[], readText: ControlInputs["readText"]): readonly string[] | undefined {
  if (!shardDirs.length) {
    return undefined;
  }
  const all = shardDirs.map((dir) => pinsOf(readText(join(dir, "run", "subject-pins.json"))));
  const [first] = all;
  return first && all.every((pins) => pins !== undefined && isDeepStrictEqual(pins, first)) ? first : undefined;
}

/** Unix seconds of a run id stamp [Y, M, D, h, m, s], or NaN when the stamp is not a real UTC date and time (Date.UTC rolls 13/45 over into the next month). */
export function stampSeconds([y, mo, d, h, mi, sec]: number[]): number {
  const t = Date.UTC(y!, mo! - 1, d!, h!, mi!, sec!);
  const u = new Date(t);
  const ok = u.getUTCFullYear() === y && u.getUTCMonth() === mo! - 1 && u.getUTCDate() === d && u.getUTCHours() === h && u.getUTCMinutes() === mi && u.getUTCSeconds() === sec;
  return ok ? t / 1000 : Number.NaN;
}

export function judgeControl(row: ControlRow, inputs: ControlInputs): ControlVerdict {
  const refuse = (reason: string): ControlVerdict => ({ rule: row.rule, admitted: false, reason });
  if (row.malformed || !row.digests) {
    return refuse(row.malformed ?? "unbound row");
  }
  if (!inputs.missing.has(row.rule)) {
    return refuse("the counted run does not list this rule as missing");
  }
  const runDir = dirname(row.assessment);
  const paths = [row.assessment, join(runDir, "..", "remote.log"), join(runDir, "subject-pins.json")] as const;
  const texts = paths.map((path) => inputs.readText(path));
  for (const [i, path] of paths.entries()) {
    const text = texts[i];
    if (text === undefined) {
      return refuse(`${path} is missing`);
    }
    if (sha256(text) !== row.digests[i]) {
      return refuse(`${path} is not the file the row bound (sha256 ${sha256(text).slice(0, 12)}, row ${row.digests[i]!.slice(0, 12)})`);
    }
  }
  const [assessmentText, log, pinsText] = texts as [string, string, string];
  let assessment: {
    subject?: { version?: string };
    records?: { record?: { id?: string }; state?: string; verdict?: string; evidenceMode?: string }[];
  };
  try {
    assessment = JSON.parse(assessmentText);
  } catch {
    return refuse(`${row.assessment} is not JSON`);
  }
  const records = (assessment.records ?? []).filter(({ record }) => record?.id === row.rule);
  const [record] = records;
  if (records.length !== 1 || !record) {
    return refuse(`${row.assessment} has ${records.length} records for ${row.rule}, not one`);
  }
  if (!(record.state === "selected" && record.verdict === "pass" && record.evidenceMode === "observed")) {
    return refuse(
      `the control reads ${record.state}/${record.verdict ?? "-"}/${record.evidenceMode ?? "-"}, not selected/pass/observed`
    );
  }
  const reports = [...log.matchAll(/reports in \S*\/runs\/([^/\s]+)\//gu)].map((m) => m[1]);
  if (reports.length !== 1 || reports[0] !== row.runId) {
    return refuse(`${paths[1]} does not report into runs/${row.runId}/ exactly once (${reports.join(", ") || "none"})`);
  }
  const controlPins = pinsOf(pinsText);
  if (!controlPins) {
    return refuse(`${paths[2]} has no [Personal Server, Account] artifactSha256`);
  }
  const commit = (() => {
    try {
      return JSON.parse(pinsText)?.components?.personalServer?.commit;
    } catch {
      return undefined;
    }
  })();
  if (!(typeof commit === "string" && /^[0-9a-f]{40}$/u.test(commit) && row.runId.endsWith(`-${commit.slice(0, 8)}`))) {
    return refuse(`${paths[2]} names no Personal Server commit, or not the one run id ${row.runId} ends with`);
  }
  if (!new RegExp(`Personal Server ${commit};.*reports in \\S*/runs/${row.runId.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")}/`, "u").test(log)) {
    return refuse(`${paths[1]} does not report run ${row.runId} on Personal Server ${commit.slice(0, 12)}`);
  }
  const version = (assessment as { subject?: { version?: string } }).subject?.version;
  const want = `sha256:${sha256(`personal-server-ts@${commit} ${commit.slice(0, 8)}`)}`;
  if (version !== want) {
    return refuse(`${row.assessment} is not an assessment of Personal Server ${commit.slice(0, 12)} (subject.version ${String(version).slice(0, 19)})`);
  }
  // age and instrument (7): the control is not older than the carry window, and ran at the counted run's heads or heads that carry
  const { bound } = inputs;
  if (!bound) {
    return refuse("the counted run's start and heads are not known: no control is admitted");
  }
  const stamp = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)-/u.exec(row.runId);
  const started = stamp ? stampSeconds(stamp.slice(1).map(Number)) : Number.NaN;
  if (stamp && Number.isNaN(started)) {
    return refuse(`the control ${row.runId} has a run id stamp that is not a real date and time`);
  }
  if (!(Math.abs(started - bound.began) <= bound.windowSeconds)) {
    return refuse(`the control ${row.runId} did not start within ${Math.round(bound.windowSeconds / 3600)} h of the counted run's start: record it again`);
  }
  const suiteHead = new RegExp(`Suite ([0-9a-f]{40}); Personal Server ${commit};`, "u").exec(log)?.[1];
  const revision = (assessment as { suite?: { revision?: string } }).suite?.revision;
  if (!suiteHead || revision !== suiteHead) {
    return refuse(`${paths[1]} and ${row.assessment} do not name one suite head for the control (${suiteHead?.slice(0, 12) ?? "none"}, ${String(revision).slice(0, 12)})`);
  }
  for (const [kind, then, now] of [["suite", suiteHead, bound.suite], ["kit", commit, bound.kit]] as const) {
    if (then !== now && !bound.carries(kind, then, now)) {
      return refuse(`the control ran at ${kind} ${then.slice(0, 12)}, the counted run at ${now.slice(0, 12)}: a file the control case loads changed between them (or they cannot be compared)`);
    }
  }
  const printed = [...log.matchAll(/subject pins: PS ([0-9a-f]{12}) Account ([0-9a-f]{12})/gu)].map((m) => [m[1], m[2]]);
  if (printed.length !== 1 || !isDeepStrictEqual(printed[0], controlPins.map((p) => p.slice(0, 12)))) {
    return refuse(`${paths[1]} did not print this run's subject pins once (${printed.map((p) => p.join(",")).join("; ") || "none"})`);
  }
  if (!inputs.countedPins) {
    return refuse("the counted run's shards do not all record one [Personal Server, Account] artifactSha256");
  }
  if (!isDeepStrictEqual(controlPins, inputs.countedPins)) {
    return refuse(
      `product pins differ: control ${controlPins.map((p) => p.slice(0, 12)).join(",")} vs counted ${inputs.countedPins.map((p) => p.slice(0, 12)).join(",")}`
    );
  }
  for (const bucket of ["required", "should", "may"]) {
    const list = inputs.countedReport[bucket];
    for (const a of Array.isArray(list) ? list : []) {
      const id = a?.requirement?.id ?? a?.requirementId;
      if (id === row.rule && (a.outcome === "fail" || a.outcome === "error")) {
        return refuse(`case ${a.caseId} of the counted run observed ${a.outcome}`);
      }
    }
  }
  return {
    rule: row.rule,
    admitted: true,
    reason: `isolated control ${row.runId} (${row.assessment}, bound by sha256) passed it observed, on the counted run's product pins`,
  };
}

/** What the last isolatedControls() call read: [path, sha256 or null when absent or not a regular file]. */
export const controlInputs: [string, string | null][] = [];

/** The counted shard list admit-gate.sh hands over (ADMIT_SHARDS): a JSON array of strings, else no shards (no control is admitted). */
export function parseShardList(raw: string | undefined): string[] {
  try {
    const list: unknown = JSON.parse(raw ?? "[]");
    return Array.isArray(list) && list.every((x) => typeof x === "string") ? (list as string[]) : [];
  } catch {
    return [];
  }
}

/** Every row's verdict; the file is optional (no file, no controls). shardDirs: the counted shards gate.py accepted. */
export function isolatedControls(
  shardDirs: readonly string[],
  countedReport: ControlInputs["countedReport"],
  missing: ReadonlySet<string>,
  tsvPath = CONTROLS_TSV,
  bound?: ControlBound
): ControlVerdict[] {
  // every file read here is a regular file (a link counts as absent) and is recorded with its hash: the tally names them
  const readText = (path: string) => {
    let text: string | undefined;
    try {
      text = lstatSync(path).isFile() ? readFileSync(path, "utf8") : undefined;
    } catch {
      text = undefined;
    }
    controlInputs.push([path, text === undefined ? null : createHash("sha256").update(text).digest("hex")]);
    return text;
  };
  controlInputs.length = 0;
  const tsv = readText(tsvPath);
  if (tsv === undefined) {
    return [];
  }
  const inputs = { missing, countedReport, countedPins: countedRunPins(shardDirs, readText), readText, bound };
  return parseControls(tsv).map((row) => judgeControl(row, inputs));
}
