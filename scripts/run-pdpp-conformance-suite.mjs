#!/usr/bin/env node
/**
 * Run the upstream PDPP Core conformance suite against this Personal Server on
 * a loopback socket, then write digest-bound, shareable evidence.
 *
 *   PDPP_CONFORMANCE_SUITE_DIR=<suite checkout>/packages/conformance-suite \
 *   node scripts/run-pdpp-conformance-suite.mjs --out <new empty dir> [--allow-dirty]
 *
 * Run it with Node 24 (the suite requires it). Everything the run touches is
 * synthetic and disposable. The suite's exit code is passed through: 0 means
 * its completeness conditions held, 1 a failure was observed, 2 evidence is
 * incomplete. A dirty tree or `--allow-dirty` leaves the deployment pin absent,
 * and the suite then records the run as unpinned diagnostics.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const allowDirty = args.includes("--allow-dirty");
const outIndex = args.indexOf("--out");
const suiteDir = process.env.PDPP_CONFORMANCE_SUITE_DIR;
if (!suiteDir || outIndex < 0 || !args[outIndex + 1]) {
  console.error(
    "Set PDPP_CONFORMANCE_SUITE_DIR and pass --out <new directory>.",
  );
  process.exit(64);
}
const out = resolve(args[outIndex + 1]);
mkdirSync(out, { recursive: true });
if (readdirSync(out).length > 0) {
  console.error("--out must be an empty directory.");
  process.exit(64);
}

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const git = (...a) =>
  spawnSync("git", a, { cwd: root, encoding: "utf8" }).stdout.trim();
const sorted = (value) =>
  Array.isArray(value)
    ? value.map(sorted)
    : value && typeof value === "object"
      ? Object.fromEntries(
          Object.keys(value)
            .sort()
            .map((k) => [k, sorted(value[k])]),
        )
      : value;
const canonical = (value) => `${JSON.stringify(sorted(value))}\n`;

const commit = git("rev-parse", "HEAD");
const dirty = git("status", "--porcelain", "--untracked-files=no") !== "";
const pinned = !dirty && !allowDirty;

const env = {
  ...process.env,
  PDPP_CONFORMANCE_SUITE_DIR: suiteDir,
  PDPP_TARGET_REVISION: pinned ? commit : `${commit}-unpinned`,
  PDPP_ADAPTER_MANIFEST_PATH: join(out, "adapter-fixture-manifest.json"),
};
if (pinned) {
  const deployment = canonical({
    commit,
    tree: git("rev-parse", "HEAD^{tree}"),
    lockfile_sha256: sha256(readFileSync(join(root, "package-lock.json"))),
    node: process.version,
    profile:
      "loopback listener, fresh SQLite store, account mode off, tunnel off",
  });
  writeFileSync(join(out, "deployment-manifest.json"), deployment);
  env.PDPP_TARGET_DEPLOYMENT_SHA256 = sha256(deployment);
}

const adapter = join(
  root,
  "packages/server/src/pdpp-conformance/vana-suite-adapter.harness.ts",
);
const cliArgs = [
  "--import",
  "tsx",
  "src/cli.ts",
  "--target",
  adapter,
  "--quiet",
  "--json",
  join(out, "report.json"),
  "--requirements-json",
  join(out, "requirements.json"),
  "--markdown",
  join(out, "report.md"),
  "--private-diagnostics",
  join(out, "private-diagnostics.json"),
];
const log = openSync(join(out, "run.log"), "w");
const run = spawnSync(process.execPath, cliArgs, {
  cwd: suiteDir,
  env,
  stdio: ["ignore", log, log],
});

const report = JSON.parse(readFileSync(join(out, "report.json"), "utf8"));
const privateReport = JSON.parse(
  readFileSync(join(out, "private-diagnostics.json"), "utf8"),
);
// A case appears either under a Section 9 requirement or, for clause-only
// cases, in `clauseCases`. Collect both, once per case id, or the totals
// understate the run.
const byId = new Map();
for (const entry of report.requirements) {
  for (const c of entry.cases) {
    byId.set(c.caseId, {
      requirement: entry.requirement.id,
      role: entry.requirement.role,
      case: c.caseId,
      outcome: c.outcome,
    });
  }
}
for (const c of report.clauseCases ?? []) {
  if (!byId.has(c.caseId)) {
    byId.set(c.caseId, {
      clause: c.clauseId,
      case: c.caseId,
      outcome: c.outcome,
    });
  }
}
const cases = [...byId.values()];
// Skip and failure reasons come from the private run, by case id. Only the
// suite's own wording and counts are kept.
const privateCases = new Map();
const walk = (node) => {
  if (Array.isArray(node)) node.forEach(walk);
  else if (node && typeof node === "object") {
    if (typeof node.caseId === "string" && "durationMs" in node) {
      privateCases.set(node.caseId, node);
    }
    Object.values(node).forEach(walk);
  }
};
walk(privateReport);
const reasons = {};
for (const c of privateCases.values()) {
  if (c.outcome === "pass") continue;
  const key = `${c.outcome}: ${String(c.detail ?? "")
    .replace(/\s+/g, " ")
    .slice(0, 120)}`;
  reasons[key] = (reasons[key] ?? 0) + 1;
}
const count = (list, key) =>
  list.reduce(
    (acc, item) => ({ ...acc, [item[key]]: (acc[item[key]] ?? 0) + 1 }),
    {},
  );
const evidence = {
  command:
    "PDPP_CONFORMANCE_SUITE_DIR=<suite>/packages/conformance-suite node scripts/run-pdpp-conformance-suite.mjs --out <dir>",
  suite_exit_code: run.status,
  suite_exit_meaning: {
    0: "complete, no blocking failure",
    1: "a failure was observed",
    2: "evidence incomplete",
  }[run.status],
  suite_commit: spawnSync("git", ["rev-parse", "HEAD"], {
    cwd: suiteDir,
    encoding: "utf8",
  }).stdout.trim(),
  suite_checkout_dirty:
    spawnSync("git", ["status", "--porcelain"], {
      cwd: suiteDir,
      encoding: "utf8",
    }).stdout.trim() !== "",
  target_commit: commit,
  pinned,
  report_sha256: sha256(readFileSync(join(out, "report.json"))),
  requirements_sha256: sha256(readFileSync(join(out, "requirements.json"))),
  deployment_manifest_sha256: env.PDPP_TARGET_DEPLOYMENT_SHA256 ?? null,
  adapter_fixture_manifest_sha256: sha256(
    readFileSync(join(out, "adapter-fixture-manifest.json")),
  ),
  suite: report.suite,
  spec_sha256: report.spec?.sha256 ?? null,
  roles_claimed: report.target.roles,
  coverage: report.coverage,
  private_case_count: privateCases.size,
  case_outcomes: count(cases, "outcome"),
  failed_requirements: report.summary.failedRequirements,
  failed_must_clauses: report.summary.failedMustClauses,
  incomplete_reasons: reasons,
  cases,
};
writeFileSync(
  join(out, "evidence.json"),
  `${JSON.stringify(evidence, null, 2)}\n`,
);
console.log(
  JSON.stringify({
    exit: run.status,
    outcomes: evidence.case_outcomes,
    failed: evidence.failed_requirements,
    out,
  }),
);
process.exit(run.status ?? 1);
