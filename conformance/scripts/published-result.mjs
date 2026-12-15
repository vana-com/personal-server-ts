#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Does the published conformance result still describe this code? Answers from files in this repository only:
//
//   node conformance/scripts/published-result.mjs [--strict] [--annotate] [--json] [--root DIR] [--head REV] [--now ISO]
//
// It reads
//   conformance/suite.env                 the suite, Personal Server and Account commits the next measurement is pinned to,
//   conformance/reports/provenance.json   the commits the published result was measured at,
//   conformance/reports/assessment.json   the suite revision it recorded and the signed statements it carries (with expiry),
// and asks git which files of the Personal Server's product changed between the published result's commit and --head
// (default HEAD). "The product" is the set of paths the signature covers, PRODUCT_PATHS of subject-pins.mjs: a change to
// any of them voids a signature made for the earlier build, so a change to any of them makes the result stale.
//
// The rule is the one the certification programmes use (OpenID, FIDO, CNCF Kubernetes): a result names the exact version
// that was tested and its date, and a change to the tested implementation voids it until it is measured again. The time
// limit is a backstop: signed statements last as long as sign-statements.sh made them (90 days by default).
//
// Verdicts, in the order they are reported when more than one applies (every problem is printed):
//   none            there is no published result in conformance/reports
//   unsigned        the published result carries no signed statement
//   expired         a signed statement of the published result has expired
//   unknown         the result does not name a commit, or git cannot find the Personal Server commit it names (shallow clone)
//   server-changed  the product paths differ between the published commit and --head
//   pins-moved      suite.env names a suite, Personal Server or Account commit other than the published result's
//   current         none of the above: "the published result describes this code"
//
// Exit code: 0, unless --strict and the verdict is not `current` (1). 64 is a usage error. A pull request check runs without
// --strict (a warning); a release job opts in with --strict.
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PRODUCT_PATHS } from "./subject-pins.mjs";

const HEX40 = /^[0-9a-f]{40}$/u;
const PIN_LABELS = [
  ["suite", "suite"],
  ["personalServer", "Personal Server"],
  ["account", "Account"],
];
const PRIORITY = ["none", "unsigned", "expired", "unknown", "server-changed", "pins-moved"];

/** `KEY=value` lines of suite.env, comments and blank lines ignored. */
export function parseSuiteEnv(text) {
  const values = {};
  for (const line of text.split("\n")) {
    const match = /^([A-Z][A-Z0-9_]*)=(.*)$/u.exec(line.trim());
    if (match?.[1] !== undefined && match[2] !== undefined) values[match[1]] = match[2];
  }
  return values;
}

function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return undefined;
  }
}

function git(root, args) {
  const run = spawnSync("git", ["-C", root, ...args], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return { ok: run.status === 0, out: run.stdout ?? "" };
}

/** The commits a published result names, from run.sh's provenance form or the page data's (`accountCommit`, no suite). */
export function publishedPins(provenance, assessment) {
  const pick = (value) => (typeof value === "string" && HEX40.test(value) ? value : undefined);
  return {
    suite: pick(provenance?.suite?.commit) ?? pick(assessment?.suite?.revision),
    personalServer: pick(provenance?.personalServer?.commit),
    account: pick(provenance?.account?.commit) ?? pick(provenance?.accountCommit),
  };
}

/** The earliest expiry among the signed statements, as milliseconds, or undefined when there is none. */
function earliestExpiry(statements) {
  const times = statements
    .map((statement) => Date.parse(String(statement?.expiresAt)))
    .filter((time) => !Number.isNaN(time));
  return times.length === 0 ? undefined : Math.min(...times);
}

/**
 * Decide whether the result published in `root`'s conformance/reports describes the code at `head`.
 * @param {{ root: string; head?: string; now?: Date }} input
 */
export function decide({ root, head = "HEAD", now = new Date() }) {
  const conformance = path.join(root, "conformance");
  const problems = [];
  const problem = (code, message, extra = {}) => problems.push({ code, message, ...extra });

  const pinned = parseSuiteEnv(
    existsSync(path.join(conformance, "suite.env")) ? readFileSync(path.join(conformance, "suite.env"), "utf8") : ""
  );
  const pins = {
    suite: pinned.PDPP_SUITE_COMMIT,
    personalServer: pinned.PERSONAL_SERVER_COMMIT,
    account: pinned.ACCOUNT_COMMIT,
  };

  const provenance = readJson(path.join(conformance, "reports", "provenance.json"));
  const assessment = readJson(path.join(conformance, "reports", "assessment.json"));
  const published = publishedPins(provenance, assessment);
  const statements = Array.isArray(assessment?.signedStatements) ? assessment.signedStatements : [];
  const signedUntil = earliestExpiry(statements);
  let changedFiles = [];

  if (provenance === undefined || assessment === undefined) {
    problem(
      "none",
      "there is no published result: conformance/reports has no readable provenance.json and assessment.json"
    );
  } else {
    if (statements.length === 0) {
      problem(
        "unsigned",
        "the published result is not signed: it carries no signed statement, so it is a measurement and not a claim a person stands behind"
      );
    } else if (signedUntil !== undefined && signedUntil <= now.getTime()) {
      problem(
        "expired",
        `the signed statements of the published result expired on ${new Date(signedUntil).toISOString().slice(0, 10)}; measure again and sign again`
      );
    }
    for (const [name, label] of PIN_LABELS) {
      if (published[name] === undefined) problem("unknown", `the published result does not name its ${label} commit`);
    }
    if (published.personalServer !== undefined) {
      const known = git(root, ["cat-file", "-e", `${published.personalServer}^{commit}`]).ok;
      if (!known) {
        problem(
          "unknown",
          `git has no commit ${published.personalServer.slice(0, 12)} (the Personal Server commit the published result describes); fetch the full history and run this again`
        );
      } else {
        const diff = git(root, ["diff", "--name-only", published.personalServer, head, "--", ...PRODUCT_PATHS]);
        if (!diff.ok) {
          problem("unknown", `git could not compare ${published.personalServer.slice(0, 12)} with ${head}`);
        } else {
          changedFiles = diff.out.split("\n").filter(Boolean);
          if (changedFiles.length > 0) {
            problem(
              "server-changed",
              `the server changed since the published result: ${changedFiles.length} file${changedFiles.length === 1 ? "" : "s"}; re-measure before saying the release conforms`,
              { files: changedFiles }
            );
          }
        }
      }
    }
    const moved = [];
    for (const [name, label] of PIN_LABELS) {
      const wanted = pins[name];
      const then = published[name];
      if (wanted !== undefined && then !== undefined && wanted !== then)
        moved.push(`${label} ${then.slice(0, 12)} -> ${wanted.slice(0, 12)}`);
    }
    if (moved.length > 0) {
      problem(
        "pins-moved",
        `suite.env pins other commits than the published result describes (${moved.join("; ")}); re-measure and publish the new result`
      );
    }
  }

  problems.sort((a, b) => PRIORITY.indexOf(a.code) - PRIORITY.indexOf(b.code));
  const verdict = problems[0]?.code ?? "current";
  const headline =
    verdict === "current"
      ? "the published result describes this code"
      : (problems[0]?.message ?? "the published result does not describe this code");
  return {
    verdict,
    headline,
    problems,
    published,
    pinned: pins,
    signedStatements: statements.length,
    signedUntil: signedUntil === undefined ? undefined : new Date(signedUntil).toISOString(),
    changedFiles,
    productPaths: [...PRODUCT_PATHS],
  };
}

const MAX_LISTED = 20;

/** The plain-text report: the verdict first, then every problem and the commits compared. */
export function render(result) {
  const lines = [result.headline];
  for (const item of result.problems.slice(result.verdict === "current" ? 0 : 1)) lines.push(`- ${item.message}`);
  const short = (commit) => (commit === undefined ? "(none)" : commit.slice(0, 12));
  lines.push("");
  lines.push(
    `published result: suite ${short(result.published.suite)}, Personal Server ${short(result.published.personalServer)}, Account ${short(result.published.account)}`
  );
  lines.push(
    `suite.env pins:   suite ${short(result.pinned.suite)}, Personal Server ${short(result.pinned.personalServer)}, Account ${short(result.pinned.account)}`
  );
  lines.push(
    `signed statements: ${result.signedStatements}${result.signedUntil === undefined ? "" : `, the earliest expires ${result.signedUntil.slice(0, 10)}`}`
  );
  if (result.changedFiles.length > 0) {
    lines.push(`product files changed (${result.productPaths.join(", ")}):`);
    for (const file of result.changedFiles.slice(0, MAX_LISTED)) lines.push(`  ${file}`);
    if (result.changedFiles.length > MAX_LISTED)
      lines.push(`  ... and ${result.changedFiles.length - MAX_LISTED} more`);
  }
  return `${lines.join("\n")}\n`;
}

function usage(message) {
  process.stderr.write(
    `${message}\nUsage: published-result.mjs [--strict] [--annotate] [--json] [--root DIR] [--head REV] [--now ISO]\n`
  );
  process.exit(64);
}

function main(argv) {
  const options = {
    strict: false,
    annotate: false,
    json: false,
    root: path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", ".."),
    head: "HEAD",
    now: new Date(),
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--strict") options.strict = true;
    else if (arg === "--annotate") options.annotate = true;
    else if (arg === "--json") options.json = true;
    else if (arg === "--root" || arg === "--head" || arg === "--now") {
      const value = argv[(i += 1)];
      if (value === undefined) usage(`${arg} needs a value.`);
      if (arg === "--root") options.root = path.resolve(value);
      else if (arg === "--head") options.head = value;
      else {
        options.now = new Date(value);
        if (Number.isNaN(options.now.getTime())) usage("--now needs an ISO date.");
      }
    } else usage(`Unsupported option: ${arg}`);
  }
  const result = decide(options);
  process.stdout.write(options.json ? `${JSON.stringify(result, null, 2)}\n` : render(result));
  if (options.annotate) {
    // GitHub Actions: an annotation on the run, and the report in the job summary.
    if (result.verdict !== "current") {
      const level = options.strict ? "error" : "warning";
      process.stdout.write(
        `::${level} title=Published conformance result::${result.headline.replace(/[\r\n%]/gu, " ")}\n`
      );
    }
    if (process.env.GITHUB_STEP_SUMMARY)
      appendFileSync(
        process.env.GITHUB_STEP_SUMMARY,
        `### Published conformance result\n\n\`\`\`\n${render(result)}\`\`\`\n`
      );
  }
  process.exit(options.strict && result.verdict !== "current" ? 1 : 0);
}

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  main(process.argv.slice(2));
