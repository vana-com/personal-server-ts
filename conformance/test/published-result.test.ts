// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk: a release says "conforms" on the strength of a published result that describes other code. The check must
// say, from repository files alone, which commits the result describes, whether the product paths changed since, and
// whether the result is signed and still in date; and it must block only when asked to.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { decide, parseSuiteEnv, publishedPins, render } from "../scripts/published-result.mjs";
import { PRODUCT_PATHS } from "../scripts/subject-pins.mjs";

const SCRIPT = path.resolve(import.meta.dirname, "..", "scripts", "published-result.mjs");
const SUITE = "1".repeat(40);
const ACCOUNT = "2".repeat(40);
const NOW = new Date("2026-12-14T12:00:00Z");

let scratch: string;
before(() => {
  scratch = mkdtempSync(path.join(tmpdir(), "published-result-test-"));
});
after(() => rmSync(scratch, { recursive: true, force: true }));

const git = (dir: string, ...args: string[]): string => {
  const run = spawnSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t.invalid", ...args], {
    encoding: "utf8",
  });
  assert.equal(run.status, 0, run.stderr);
  return run.stdout.trim();
};
const write = (dir: string, file: string, text: string) => {
  mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  writeFileSync(path.join(dir, file), text);
};

interface Options {
  signedUntil?: string | null;
  provenance?: "run" | "page";
  suiteEnv?: { suite?: string; account?: string; server?: "published" | string };
  reports?: boolean;
}

/**
 * A repository with one commit of the product, a published result describing that commit, and suite.env pinning it. The
 * returned `server` is the commit the result describes; HEAD is the same commit.
 */
function repo(options: Options = {}): { dir: string; server: string } {
  const dir = mkdtempSync(path.join(scratch, "repo-"));
  git(dir, "init", "-q");
  write(dir, "packages/core/src/index.ts", "export const a = 1;\n");
  write(dir, "packages/core/src/index.test.ts", "// test\n");
  write(dir, "package.json", "{}\n");
  write(dir, "package-lock.json", "{}\n");
  write(dir, "docs/readme.md", "docs\n");
  git(dir, "add", ".");
  git(dir, "commit", "-qm", "product");
  const server = git(dir, "rev-parse", "HEAD");
  const env = options.suiteEnv ?? {};
  write(
    dir,
    "conformance/suite.env",
    `# pins\nPDPP_SUITE_COMMIT=${env.suite ?? SUITE}\nPERSONAL_SERVER_COMMIT=${env.server === undefined || env.server === "published" ? server : env.server}\nACCOUNT_COMMIT=${env.account ?? ACCOUNT}\n`
  );
  if (options.reports !== false) {
    const provenance =
      options.provenance === "page"
        ? { personalServer: { commit: server }, kit: { commit: server }, date: "2026-12-14", accountCommit: ACCOUNT }
        : { suite: { commit: SUITE }, personalServer: { commit: server }, account: { commit: ACCOUNT }, exitCode: 0 };
    write(dir, "conformance/reports/provenance.json", JSON.stringify(provenance));
    const signed =
      options.signedUntil === null
        ? []
        : [{ requirementIds: ["4.11-2"], expiresAt: options.signedUntil ?? "2027-03-14T21:59:19Z" }];
    write(
      dir,
      "conformance/reports/assessment.json",
      JSON.stringify({ suite: { revision: SUITE }, signedStatements: signed })
    );
  }
  git(dir, "add", ".");
  git(dir, "commit", "-qm", "kit");
  return { dir, server };
}

function cli(dir: string, ...args: string[]) {
  return spawnSync(process.execPath, [SCRIPT, "--root", dir, "--now", NOW.toISOString(), ...args], {
    encoding: "utf8",
  });
}

describe("the published result against the code", () => {
  it("says the result describes this code when the product paths are unchanged, whatever else changed", () => {
    const { dir } = repo();
    write(dir, "docs/readme.md", "changed docs\n");
    write(dir, "conformance/MAINTAINING.md", "runbook\n");
    git(dir, "add", ".");
    git(dir, "commit", "-qm", "docs only");
    const result = decide({ root: dir, now: NOW });
    assert.equal(result.verdict, "current");
    assert.equal(result.headline, "the published result describes this code");
    assert.deepEqual(result.problems, []);
    assert.deepEqual(result.changedFiles, []);
    assert.equal(result.signedStatements, 1);
  });

  it("names how many product files changed, and which, for every path the signature covers", () => {
    const { dir } = repo();
    write(dir, "packages/core/src/index.ts", "export const a = 2;\n");
    write(dir, "packages/core/src/index.test.ts", "// edited test\n");
    write(dir, "package-lock.json", '{"changed":true}\n');
    write(dir, "tsconfig.base.json", "{}\n");
    git(dir, "add", ".");
    git(dir, "commit", "-qm", "server change");
    const result = decide({ root: dir, now: NOW });
    assert.equal(result.verdict, "server-changed");
    assert.equal(
      result.headline,
      "the server changed since the published result: 4 files; re-measure before saying the release conforms"
    );
    assert.deepEqual([...result.changedFiles].sort(), [
      "package-lock.json",
      "packages/core/src/index.test.ts",
      "packages/core/src/index.ts",
      "tsconfig.base.json",
    ]);
    assert.match(render(result), /product files changed/u);
    // The paths compared are the ones the signature is made over.
    assert.deepEqual(result.productPaths, [...PRODUCT_PATHS]);
  });

  it("says one file, singular", () => {
    const { dir } = repo();
    write(dir, "packages/core/src/index.ts", "export const a = 3;\n");
    git(dir, "add", ".");
    git(dir, "commit", "-qm", "one file");
    assert.equal(
      decide({ root: dir, now: NOW }).headline,
      "the server changed since the published result: 1 file; re-measure before saying the release conforms"
    );
  });

  it("compares the checked-out head, not a branch name", () => {
    const { dir, server } = repo();
    write(dir, "packages/core/src/index.ts", "export const a = 4;\n");
    git(dir, "add", ".");
    git(dir, "commit", "-qm", "change");
    assert.equal(decide({ root: dir, head: server, now: NOW }).verdict, "current");
    assert.equal(decide({ root: dir, head: "HEAD", now: NOW }).verdict, "server-changed");
  });

  it("reads the page data's provenance form too, and takes the suite from the assessment", () => {
    const { dir, server } = repo({ provenance: "page" });
    const result = decide({ root: dir, now: NOW });
    assert.equal(result.verdict, "current");
    assert.deepEqual(result.published, { suite: SUITE, personalServer: server, account: ACCOUNT });
  });

  it("says unsigned when the published result carries no signed statement, and still reports changes", () => {
    const { dir } = repo({ signedUntil: null });
    write(dir, "packages/core/src/index.ts", "export const a = 5;\n");
    git(dir, "add", ".");
    git(dir, "commit", "-qm", "change");
    const result = decide({ root: dir, now: NOW });
    assert.equal(result.verdict, "unsigned");
    assert.deepEqual(
      result.problems.map((item) => item.code),
      ["unsigned", "server-changed"]
    );
    assert.match(render(result), /not signed/u);
    assert.match(render(result), /1 file/u);
  });

  it("says expired once the earliest signed statement is past its date", () => {
    const { dir } = repo({ signedUntil: "2026-12-14T11:59:59Z" });
    const result = decide({ root: dir, now: NOW });
    assert.equal(result.verdict, "expired");
    assert.match(result.headline, /expired on 2026-12-14/u);
    assert.equal(decide({ root: repo({ signedUntil: "2026-12-14T12:00:01Z" }).dir, now: NOW }).verdict, "current");
  });

  it("says unknown, not current, when git does not hold the commit the result describes", () => {
    const { dir } = repo();
    const provenance = {
      suite: { commit: SUITE },
      personalServer: { commit: "9".repeat(40) },
      account: { commit: ACCOUNT },
    };
    write(dir, "conformance/reports/provenance.json", JSON.stringify(provenance));
    const result = decide({ root: dir, now: NOW });
    assert.equal(result.verdict, "unknown");
    assert.match(result.headline, /git has no commit 999999999999/u);
  });

  it("says unknown when the result does not name its Account commit", () => {
    const { dir, server } = repo();
    write(
      dir,
      "conformance/reports/provenance.json",
      JSON.stringify({ suite: { commit: SUITE }, personalServer: { commit: server } })
    );
    const result = decide({ root: dir, now: NOW });
    assert.equal(result.verdict, "unknown");
    assert.match(result.headline, /does not name its Account commit/u);
  });

  it("says pins-moved when suite.env pins other commits than the result describes, and names each", () => {
    const { dir } = repo({ suiteEnv: { suite: "3".repeat(40), account: "4".repeat(40) } });
    const result = decide({ root: dir, now: NOW });
    assert.equal(result.verdict, "pins-moved");
    assert.match(result.headline, /suite 111111111111 -> 333333333333; Account 222222222222 -> 444444444444/u);
    assert.doesNotMatch(result.headline, /Personal Server/u);
  });

  it("says pins-moved when suite.env pins another Personal Server commit", () => {
    const { dir } = repo({ suiteEnv: { server: "5".repeat(40) } });
    assert.match(decide({ root: dir, now: NOW }).headline, /Personal Server [0-9a-f]{12} -> 555555555555/u);
  });

  it("says none when there is no published result", () => {
    const { dir } = repo({ reports: false });
    const result = decide({ root: dir, now: NOW });
    assert.equal(result.verdict, "none");
    assert.match(result.headline, /there is no published result/u);
  });

  it("reports the worst problem first when several apply", () => {
    const { dir } = repo({ signedUntil: "2026-01-01T00:00:00Z", suiteEnv: { suite: "3".repeat(40) } });
    write(dir, "packages/core/src/index.ts", "export const a = 6;\n");
    git(dir, "add", ".");
    git(dir, "commit", "-qm", "change");
    assert.deepEqual(
      decide({ root: dir, now: NOW }).problems.map((item) => item.code),
      ["expired", "server-changed", "pins-moved"]
    );
  });
});

describe("the command", () => {
  it("warns and exits 0 without --strict, and exits 1 with it, when the server changed", () => {
    const { dir } = repo();
    write(dir, "packages/core/src/index.ts", "export const a = 7;\n");
    git(dir, "add", ".");
    git(dir, "commit", "-qm", "change");
    const warned = cli(dir, "--annotate");
    assert.equal(warned.status, 0, warned.stderr);
    assert.match(
      warned.stdout,
      /^the server changed since the published result: 1 file; re-measure before saying the release conforms/u
    );
    assert.match(warned.stdout, /^::warning title=Published conformance result::the server changed/mu);
    const strict = cli(dir, "--strict", "--annotate");
    assert.equal(strict.status, 1);
    assert.match(strict.stdout, /^::error title=Published conformance result::/mu);
  });

  it("exits 0 with --strict when the result describes this code, and prints no annotation", () => {
    const { dir } = repo();
    const run = cli(dir, "--strict", "--annotate");
    assert.equal(run.status, 0, run.stdout);
    assert.match(run.stdout, /^the published result describes this code/u);
    assert.doesNotMatch(run.stdout, /::(warning|error)/u);
  });

  it("prints the decision as JSON, and refuses an option it does not know", () => {
    const { dir } = repo();
    const run = cli(dir, "--json");
    assert.equal(JSON.parse(run.stdout).verdict, "current");
    const bad = cli(dir, "--nope");
    assert.equal(bad.status, 64);
    assert.match(bad.stderr, /Unsupported option: --nope/u);
  });
});

describe("the readers", () => {
  it("reads suite.env without its comments", () => {
    assert.deepEqual(parseSuiteEnv("# a=b\n\nX=1\nPDPP_SUITE_COMMIT=abc\n  Y=2  \n"), {
      X: "1",
      PDPP_SUITE_COMMIT: "abc",
      Y: "2",
    });
  });

  it("takes only full commits as pins", () => {
    assert.deepEqual(
      publishedPins(
        { personalServer: { commit: "abc123" }, account: { commit: ACCOUNT } },
        { suite: { revision: SUITE } }
      ),
      {
        suite: SUITE,
        personalServer: undefined,
        account: ACCOUNT,
      }
    );
  });
});
