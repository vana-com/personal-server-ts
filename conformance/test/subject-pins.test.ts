// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk: a run's digest of what it executed moves when the build did not, or stays still when it did. The same
// committed tree must give the same digest whatever commit holds it; an edit to a tracked file or to the build output must
// change it.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { configDigest, sameSubject, workloadDigest } from "../scripts/subject-pins.mjs";

let root: string;
const git = (dir: string, ...args: string[]) => {
  const run = spawnSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t.invalid", ...args], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
};
function repo(): string {
  const dir = mkdtempSync(path.join(root, "repo-"));
  git(dir, "init", "-q");
  mkdirSync(path.join(dir, "packages", "core", "dist"), { recursive: true });
  writeFileSync(path.join(dir, "a.txt"), "a\n");
  writeFileSync(path.join(dir, "packages", "core", "dist", "index.js"), "built\n");
  git(dir, "add", "a.txt");
  git(dir, "commit", "-qm", "one");
  return dir;
}
before(() => {
  root = mkdtempSync(path.join(tmpdir(), "subject-pins-test-"));
});
after(() => rmSync(root, { recursive: true, force: true }));

describe("workload digest", () => {
  it("is the same for the same tree in two different commits, and on a second read", async () => {
    const dir = repo();
    const built = path.join(dir, "packages", "core", "dist");
    const first = await workloadDigest(dir, { builtDir: built });
    git(dir, "commit", "-q", "--amend", "-m", "reworded", "--date", "2020-01-01T00:00:00");
    const second = await workloadDigest(dir, { builtDir: built });
    assert.equal(first.sha256, second.sha256);
    assert.notEqual(first.commit, second.commit);
    assert.equal(first.dirty, false);
    assert.match(first.sha256, /^[a-f0-9]{64}$/u);
  });

  it("changes when a tracked file is edited, when the tree changes, and when the build output changes", async () => {
    const dir = repo();
    const built = path.join(dir, "packages", "core", "dist");
    const clean = await workloadDigest(dir, { builtDir: built });
    writeFileSync(path.join(dir, "a.txt"), "edited\n");
    const edited = await workloadDigest(dir, { builtDir: built });
    assert.equal(edited.dirty, true);
    assert.notEqual(edited.sha256, clean.sha256);
    git(dir, "commit", "-qam", "two");
    const committed = await workloadDigest(dir, { builtDir: built });
    assert.notEqual(committed.sha256, edited.sha256);
    writeFileSync(path.join(built, "index.js"), "built differently\n");
    const rebuilt = await workloadDigest(dir, { builtDir: built });
    assert.notEqual(rebuilt.sha256, committed.sha256);
    assert.equal(rebuilt.sourceSha256, committed.sourceSha256);
  });

  it("gives one digest for one edit on two machines whose git abbreviates object ids to different lengths", async () => {
    // A machine with a large object store abbreviates the ids in `git diff` further. The digest must not depend on that.
    const [short, long] = [repo(), repo()];
    git(short, "config", "core.abbrev", "7");
    git(long, "config", "core.abbrev", "12");
    for (const dir of [short, long]) writeFileSync(path.join(dir, "a.txt"), "edited\n");
    const [a, b] = [await workloadDigest(short), await workloadDigest(long)];
    assert.equal(a.dirty, true);
    assert.equal(a.changesSha256, b.changesSha256);
    assert.equal(a.sha256, b.sha256);
  });

  it("ignores untracked files such as installed dependencies and the generated boot file", async () => {
    const dir = repo();
    const clean = await workloadDigest(dir);
    mkdirSync(path.join(dir, "node_modules"), { recursive: true });
    writeFileSync(path.join(dir, "node_modules", "x.js"), "x");
    writeFileSync(path.join(dir, "pdpp-conformance-boot.mts"), `const STATE = "${dir}";`);
    assert.equal((await workloadDigest(dir)).sha256, clean.sha256);
  });

  it("fails when the build output is missing, so a run that built nothing pins nothing", async () => {
    const dir = repo();
    await assert.rejects(workloadDigest(dir, { builtDir: path.join(dir, "no-such-dist") }), /not built here/u);
  });
});

describe("configuration digest and subject comparison", () => {
  it("moves with any named file's bytes and not with its location", () => {
    const one = path.join(root, "one.json");
    const two = path.join(root, "two.json");
    writeFileSync(one, "{}");
    writeFileSync(two, "{}");
    assert.equal(configDigest({ target: one }).sha256, configDigest({ target: two }).sha256);
    writeFileSync(two, "{ }");
    assert.notEqual(configDigest({ target: one }).sha256, configDigest({ target: two }).sha256);
  });

  it("compares artifacts without order, and the configuration exactly", () => {
    const pins = { artifactSha256: ["b", "a"], configSha256: "c" };
    assert.equal(sameSubject(pins, { artifactSha256: ["a", "b"], configSha256: "c" }), true);
    assert.equal(sameSubject(pins, { artifactSha256: ["a", "x"], configSha256: "c" }), false);
    assert.equal(sameSubject(pins, { artifactSha256: ["a", "b"], configSha256: "d" }), false);
  });
});
