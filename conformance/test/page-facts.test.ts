// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk: the numbers the public report page shows about a run (what was measured, through which Account, how many
// required rules rest on a measurement, a signed statement or a declaration) drift from what the run recorded, or the page is
// written from a run that does not hold together. page-facts.py reads only the run's own files and stops when they disagree.
// These tests build a small run and check what it writes and what it refuses.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";

const SCRIPT = path.resolve(import.meta.dirname, "..", "scripts", "page-facts.py");
const SUITE = "1".repeat(40);
const ACCOUNT = "2".repeat(40);
const SERVER = "3".repeat(40);

let scratch: string;
before(() => {
  scratch = mkdtempSync(path.join(tmpdir(), "page-facts-test-"));
});
after(() => rmSync(scratch, { recursive: true, force: true }));

const write = (file: string, value: unknown) => {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, typeof value === "string" ? value : `${JSON.stringify(value, null, 2)}\n`);
};
const git = (dir: string, ...args: string[]): string => {
  const run = spawnSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t.invalid", ...args], {
    encoding: "utf8",
  });
  assert.equal(run.status, 0, run.stderr);
  return run.stdout.trim();
};

/** A repository holding conformance/DECLARATION.md, standing for the kit commit the run measured. */
function kitRepo(root: string): { dir: string; commit: string } {
  const dir = path.join(root, "kit");
  mkdirSync(dir, { recursive: true });
  git(dir, "init", "-q");
  write(
    path.join(dir, "conformance", "DECLARATION.md"),
    "# Declaration\n\n| `views` | Not offered; the product has no views | none |\n\n## Applicability of the open tests\n\n| `freshness` | Offered | x |\n"
  );
  git(dir, "add", ".");
  git(dir, "commit", "-qm", "kit");
  return { dir, commit: git(dir, "rev-parse", "HEAD") };
}

interface Run {
  root: string;
  prefix: string;
  page: string;
  headline: string;
  out: string;
  kit: { dir: string; commit: string };
  signedDir: string | undefined;
}

interface Options {
  signed?: boolean;
  shards?: { server?: string; dirty?: boolean; decision?: boolean }[];
  notProven?: number;
}

/** One run of two required rules measured, one waiting, and (signed) one closed by a signed statement. */
function run(options: Options = {}): Run {
  const root = mkdtempSync(path.join(scratch, "run-"));
  const kit = kitRepo(root);
  const signed = options.signed ?? false;
  const shards = options.shards ?? [{}, {}];
  shards.forEach((shard, index) => {
    const dir = path.join(root, `run-a-s${index}`);
    write(path.join(dir, "run", "subject-pins.json"), {
      components: {
        personalServer: { commit: shard.server ?? SERVER, dirty: shard.dirty ?? false },
        account: { commit: ACCOUNT, dirty: false },
      },
    });
    write(path.join(dir, "measure.json"), {
      suite: { ref: SUITE, patchSha256: null },
      kit: { head: kit.commit, patchSha256: null },
      startedAt: `2026-12-14T0${index}:00:00Z`,
    });
    if (shard.decision ?? true) {
      write(path.join(dir, "run", "pages", "q", "0001.decision-1.json"), {
        request: { url: "https://acct.example/api/pdpp-consent/review" },
        decision: "approve",
      });
    }
  });
  const record = (
    id: string,
    role: string,
    state: string,
    verdict: string | undefined,
    extra: Record<string, unknown> = {}
  ) => ({
    record: { id, role, level: "must", coreLine: Number(id.split("-")[1]) },
    state,
    basis: {},
    ...(verdict === undefined ? {} : { verdict }),
    ...extra,
  });
  const records = [
    record("4.1-1", "authorization-server", "selected", "pass"),
    record("4.1-2", "resource-server", "not-applicable", undefined),
    record("4.1-3", "authorization-server", "selected", "not-run", { evidenceMode: "observed" }),
    ...(signed ? [record("4.2-1", "resource-server", "selected", "not-run", { evidenceMode: "attested" })] : []),
  ];
  const page = path.join(root, "page.json");
  write(page, {
    suite: { version: "0.2.0", revision: SUITE },
    counts: { selected: { pass: 1 } },
    signedStatements: signed
      ? [{ requirementIds: ["4.2-1"], signer: "A. Person", statement: "text", expiresAt: "2027-03-14T00:00:00Z" }]
      : [],
    records,
  });
  const required = records.length;
  const headline = path.join(root, "headline.json");
  write(headline, {
    entry: "account",
    run: "run-a",
    signed,
    measuredAt: "2026-12-14T00:00:00Z",
    required,
    proven: required - (options.notProven ?? 1),
    notProven: options.notProven ?? 1,
    byCause: {
      missing: 1,
      "kit-unsigned-word": 0,
      "grant-skipped-account": 0,
      "statement-pending": 0,
      "audit-refused": 0,
    },
    rows: [{ rule: "4.1-3", role: "authorization-server", cause: "missing", sub: "not-run", detail: "" }],
    closedOutsidePage: signed ? [{ role: "resource-server", rule: "4.2-1" }] : [],
    inputs: { notes: [] },
  });
  return {
    root,
    prefix: path.join(root, "run-a"),
    page,
    headline,
    out: path.join(root, "out"),
    kit,
    signedDir: undefined,
  };
}

function pageFacts(r: Run, ...extra: string[]) {
  // The kit's shipped second-configurations file names real rules; this small run has none of them, so default to none.
  const none = path.join(r.root, "none.json");
  if (!extra.includes("--second")) write(none, []);
  return spawnSync(
    "python3",
    [
      "-I",
      SCRIPT,
      "run-a",
      r.page,
      r.headline,
      r.out,
      "--shards-glob",
      r.prefix,
      "--kit-repo",
      r.kit.dir,
      ...(extra.includes("--second") ? [] : ["--second", none]),
      ...extra,
    ],
    { encoding: "utf8" }
  );
}
const readOut = (r: Run, file: string) => JSON.parse(readFileSync(path.join(r.out, file), "utf8"));

describe("what page-facts writes", () => {
  it("writes the three files the page refresh reads, from the run's own records", () => {
    const r = run();
    const done = pageFacts(r);
    assert.equal(done.status, 0, done.stderr);
    const assessment = readOut(r, "assessment.json");
    const measurement = assessment.measurement;
    assert.equal(measurement.entry, "account");
    assert.equal(measurement.accountCommit, ACCOUNT);
    assert.equal(measurement.personalServerCommit, SERVER);
    assert.equal(measurement.kitCommit, r.kit.commit);
    assert.deepEqual(measurement.proof.byBasis, { measured: 1, "not-proven": 1, "other-role": 1 });
    assert.deepEqual(measurement.openRules, [{ rule: "4.1-3", role: "authorization-server", state: "not-run" }]);
    assert.equal(measurement.programme.required, 3);
    assert.equal(measurement.programme.notProven, 1);
    assert.equal(measurement.verdicts.total.pass, 1);
    assert.equal(measurement.verdicts.total.notApplicable, 1);
    assert.equal(measurement.verdicts.total.notRun, 1);
    assert.deepEqual(measurement.accountDecisions, { approve: 2, deny: 0 });
    assert.deepEqual(measurement.repeatRuns, []);
    assert.deepEqual(measurement.secondConfigurations, []);
    // The capability statement is the declaration file at the kit commit the run measured.
    assert.deepEqual(
      measurement.capabilityStatement.map((c: { id: string; answer: string; signed: boolean }) => [
        c.id,
        c.answer,
        c.signed,
      ]),
      [["views", "not-offered", false]]
    );
    const provenance = readOut(r, "provenance.json");
    assert.deepEqual(provenance.personalServer, { commit: SERVER });
    assert.deepEqual(provenance.kit, { commit: r.kit.commit });
    assert.equal(provenance.accountCommit, ACCOUNT);
    assert.equal(provenance.date, "2026-12-14");
    assert.match(provenance.deployment, /Account at commit 222222222222\)\. Measured 2026-12-14 in 2 groups of cases/u);
    assert.equal(readFileSync(path.join(r.out, "suite.env"), "utf8"), `PDPP_SUITE_COMMIT=${SUITE}\n`);
    // The old per-case `entry` object is removed.
    assert.equal("entry" in assessment, false);
  });

  it("counts a rule that rests on a signed statement, and agrees the statement counts with the records", () => {
    const r = run({ signed: true });
    const done = pageFacts(r);
    assert.equal(done.status, 0, done.stderr);
    const measurement = readOut(r, "assessment.json").measurement;
    assert.deepEqual(measurement.proof.byBasis, {
      measured: 1,
      "not-proven": 1,
      "other-role": 1,
      "signed-statement": 1,
    });
    assert.equal(measurement.statementCounts.requiredPairs.count, 1);
    assert.equal(measurement.verdicts.total.attested, 1);
    assert.equal(measurement.programme.signed, true);
  });

  it("is deterministic: the same inputs give the same bytes", () => {
    const r = run({ signed: true });
    assert.equal(pageFacts(r).status, 0);
    const first = readFileSync(path.join(r.out, "assessment.json"), "utf8");
    rmSync(r.out, { recursive: true });
    assert.equal(pageFacts(r).status, 0);
    assert.equal(readFileSync(path.join(r.out, "assessment.json"), "utf8"), first);
  });
});

describe("second configurations", () => {
  const entry = (kitCommit: string) => [
    { feature: "grant lifetime", description: "an app with a grant lifetime", requirementIds: ["4.1-1"], kitCommit },
  ];

  it("labels a result measured in a second configuration only when the run's kit holds the commit that added it", () => {
    const r = run();
    const second = path.join(r.root, "second.json");
    write(second, entry(r.kit.commit));
    const done = pageFacts(r, "--second", second);
    assert.equal(done.status, 0, done.stderr);
    assert.deepEqual(readOut(r, "assessment.json").measurement.secondConfigurations, [
      { feature: "grant lifetime", description: "an app with a grant lifetime", requirementIds: ["4.1-1"] },
    ]);
  });

  it("leaves the label off, and says why, when the kit does not hold that commit", () => {
    const r = run();
    const second = path.join(r.root, "second.json");
    write(second, entry("9".repeat(40)));
    const done = pageFacts(r, "--second", second);
    assert.equal(done.status, 0, done.stderr);
    assert.deepEqual(readOut(r, "assessment.json").measurement.secondConfigurations, []);
    assert.match(
      done.stdout,
      /WARNING second configuration not labelled: grant lifetime: 4\.1-1 \(this run's kit does not hold kit commit 9999999999\)/u
    );
  });

  it("refuses a label that names a rule the run does not have, or lacks its kit commit", () => {
    const r = run();
    const second = path.join(r.root, "second.json");
    write(second, [{ feature: "x", description: "y", requirementIds: ["no-such-rule"], kitCommit: r.kit.commit }]);
    assert.match(pageFacts(r, "--second", second).stderr, /unknown record no-such-rule/u);
    write(second, [{ feature: "x", description: "y", requirementIds: ["4.1-1"] }]);
    assert.match(
      pageFacts(r, "--second", second).stderr,
      /each entry needs feature, description, requirementIds and the 40-hex kitCommit/u
    );
  });

  it("reads the kit's own file by default, which names only full commits", () => {
    const shipped = JSON.parse(
      readFileSync(path.resolve(import.meta.dirname, "..", "second-configurations.json"), "utf8")
    );
    assert.ok(shipped.length > 0);
    for (const item of shipped) {
      assert.match(item.kitCommit, /^[0-9a-f]{40}$/u);
      assert.equal(typeof item.feature, "string");
      assert.ok(item.requirementIds.length > 0);
    }
  });
});

describe("repeat runs", () => {
  it("lists other signed runs measured at the same four commits, and no others", () => {
    const r = run({ signed: true });
    const other = (name: string, server: string) => {
      for (const shard of ["s0", "s1"]) {
        const dir = path.join(r.root, `${name}-${shard}`);
        write(path.join(dir, "run", "subject-pins.json"), {
          components: { personalServer: { commit: server, dirty: false }, account: { commit: ACCOUNT, dirty: false } },
        });
        write(path.join(dir, "measure.json"), {
          suite: { ref: SUITE, patchSha256: null },
          kit: { head: r.kit.commit, patchSha256: null },
          startedAt: "2026-12-13T00:00:00Z",
        });
      }
      write(path.join(r.root, "heads", name, "headline.json"), {
        run: name,
        signed: true,
        entry: "account",
        notProven: 5,
        required: 4,
        measuredAt: "2026-12-13T00:00:00Z",
      });
    };
    other("run-b", SERVER);
    other("run-c", "4".repeat(40));
    const done = pageFacts(r, "--repeat-headlines", path.join(r.root, "heads", "*", "headline.json"));
    assert.equal(done.status, 0, done.stderr);
    const repeats = readOut(r, "assessment.json").measurement.repeatRuns;
    assert.deepEqual(
      repeats.map((x: { run: string }) => x.run),
      ["run-b"]
    );
    assert.equal(repeats[0].notProven, 5);
  });
});

describe("what page-facts refuses", () => {
  const refuses = (r: Run, pattern: RegExp) => {
    const done = pageFacts(r);
    assert.equal(done.status, 1, done.stdout);
    assert.match(done.stderr, pattern);
  };

  it("refuses shards that measured different Personal Server commits", () => {
    refuses(run({ shards: [{}, { server: "4".repeat(40) }] }), /shards measured different commits/u);
  });

  it("refuses a measured tree that was dirty", () => {
    refuses(run({ shards: [{ dirty: true }] }), /a measured tree was dirty/u);
  });

  it("refuses a run with no owner decision made on Account's page", () => {
    refuses(run({ shards: [{ decision: false }] }), /no Account decision in any shard/u);
  });

  it("refuses a headline whose count differs from the records", () => {
    refuses(run({ notProven: 2 }), /the headline counts 2 not proven but lists 1 open rules/u);
  });

  it("refuses a headline for another run, and a wrong number of arguments", () => {
    const r = run();
    const other = JSON.parse(readFileSync(r.headline, "utf8"));
    write(r.headline, { ...other, run: "run-z" });
    refuses(r, /headline\.json is for run run-z, not run-a/u);
    const usage = spawnSync("python3", ["-I", SCRIPT, "run-a"], { encoding: "utf8" });
    assert.equal(usage.status, 1);
    assert.match(usage.stderr, /usage: page-facts\.py/u);
  });
});

describe("page-data.sh", () => {
  const SH = path.resolve(import.meta.dirname, "..", "page-data.sh");

  it("writes the report folder and prints the page refresh command that reads it", () => {
    const r = run();
    const none = path.join(r.root, "none.json");
    write(none, []);
    const done = spawnSync(
      "bash",
      [
        SH,
        "--run",
        "run-a",
        "--page",
        r.page,
        "--headline",
        r.headline,
        "--shards-glob",
        r.prefix,
        "--out",
        r.out,
        "--kit-repo",
        r.kit.dir,
        "--second",
        none,
      ],
      { encoding: "utf8" }
    );
    assert.equal(done.status, 0, done.stderr);
    assert.match(done.stdout, new RegExp(`pnpm pdpp:refresh --report-dir ${r.out} --version`, "u"));
    assert.match(done.stdout, new RegExp(`--product-commit ${SERVER}`, "u"));
    assert.equal(readOut(r, "provenance.json").accountCommit, ACCOUNT);
  });

  it("stops with a usage message when a required option or a file is missing", () => {
    const missing = spawnSync("bash", [SH, "--run", "run-a"], { encoding: "utf8" });
    assert.equal(missing.status, 64);
    assert.match(missing.stderr, /Usage:/u);
    const noFile = spawnSync(
      "bash",
      [
        SH,
        "--run",
        "run-a",
        "--page",
        "/no/such/page.json",
        "--headline",
        "/no/h.json",
        "--shards-glob",
        "/x/run-a",
        "--out",
        path.join(scratch, "never"),
      ],
      { encoding: "utf8" }
    );
    assert.equal(noFile.status, 64);
    assert.match(noFile.stderr, /No such file: \/no\/such\/page\.json/u);
  });
});
