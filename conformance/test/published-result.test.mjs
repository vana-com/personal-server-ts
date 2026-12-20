// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import { publishedResult, exitCode, productDigest } from "../scripts/published-result.mjs";

const head = "1".repeat(40);
const old = "2".repeat(40);

function fixture(t) {
  const root = mkdtempSync(path.join(os.tmpdir(), "published-result-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const reports = path.join(root, "conformance", "reports");
  mkdirSync(reports, { recursive: true });
  const save = (name, value) => writeFileSync(path.join(reports, name), JSON.stringify(value));
  const run = (product, overrides = {}) => save("run.json", {
    status: "complete", exit: 0, subject: { pins: { product } }, cleanup: { ok: true }, ...overrides,
  });
  return { root, save, run };
}

test("a finished report that names the actual code passes in strict mode", (t) => {
  const { root, save, run } = fixture(t);
  run(head);
  save("assessment.json", {});
  const result = publishedResult(root, head);
  assert.equal(result.code, "current");
  assert.equal(exitCode(result, true), 0);
});

test("an older product commit names both hashes and warns unless strict", (t) => {
  const { root, save, run } = fixture(t);
  run(old);
  save("assessment.json", {});
  writeFileSync(path.join(root, "conformance", "suite.env"), "PERSONAL_SERVER_COMMIT=" + head + "\n");
  const result = publishedResult(root, head);
  assert.equal(result.code, "stale");
  assert.ok(result.message.includes(old) && result.message.includes(head));
  assert.equal(exitCode(result, false), 0);
  assert.equal(exitCode(result, true), 1);
});

test("absence produces a clear message and fails only in strict mode", (t) => {
  const { root } = fixture(t);
  const result = publishedResult(root, head);
  assert.equal(result.code, "missing");
  assert.match(result.message, /No published thin-kit result/u);
  assert.equal(exitCode(result, false), 0);
  assert.equal(exitCode(result, true), 1);
});

test("legacy provenance names the historic commit but cannot certify the thin kit", (t) => {
  const { root, save } = fixture(t);
  save("provenance.json", { personalServer: { commit: old } });
  const result = publishedResult(root, head);
  assert.equal(result.code, "legacy");
  assert.ok(result.message.includes(old) && result.message.includes(head));
  assert.equal(exitCode(result, true), 1);
});

test("unknown or incomplete v3 data never inherits legacy provenance", (t) => {
  const { root, save, run } = fixture(t);
  save("provenance.json", { personalServer: { commit: head } });
  run("self");
  assert.equal(publishedResult(root, head).code, "unknown");
  run(head, { cleanup: { ok: false } });
  save("assessment.json", {});
  assert.equal(publishedResult(root, head).code, "incomplete");
  run(head, { status: "refused" });
  assert.equal(publishedResult(root, head).code, "incomplete");
});

test("a product digest is current while only the kit changes, and stale once the product changes", (t) => {
  const { root, save, run } = fixture(t);
  const git = (...args) => execFileSync("git", ["-C", root, ...args], { encoding: "utf8" }).trim();
  const commit = (message) => git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", message);
  mkdirSync(path.join(root, "conformance", "v3"), { recursive: true });
  mkdirSync(path.join(root, "packages"), { recursive: true });
  writeFileSync(path.join(root, "conformance", "v3", "product-paths"), "# the product\npackages\npackage.json\n");
  writeFileSync(path.join(root, "packages", "server.ts"), "export {};\n");
  // Two entries alike up to the end of the shorter path, then a tab: where sorting lines and sorting
  // newline-terminated buffers would disagree.
  writeFileSync(path.join(root, "packages", "a"), "x\n");
  writeFileSync(path.join(root, "packages", "a\tb"), "x\n");
  writeFileSync(path.join(root, "package.json"), "{}\n");
  git("init", "-q");
  git("add", ".");
  commit("product");
  const measured = productDigest(root, git("rev-parse", "HEAD"));
  assert.match(measured, /^sha256:[0-9a-f]{64}$/u);
  // The same bytes launch prepare digests: the listing as lines, sorted with LC_ALL=C sort.
  const shell = execFileSync("bash", ["-c", "git -C \"$1\" ls-tree -r -z HEAD -- packages package.json | tr '\\0' '\\n' | LC_ALL=C sort | sha256sum | cut -d' ' -f1", "-", root], { encoding: "utf8" }).trim();
  assert.equal(measured, "sha256:" + shell);

  run(measured);
  save("assessment.json", {});
  git("add", ".");
  commit("publish the result");
  assert.equal(publishedResult(root, git("rev-parse", "HEAD")).code, "current");

  writeFileSync(path.join(root, "packages", "server.ts"), "export const changed = 1;\n");
  git("add", ".");
  commit("change the product");
  const stale = publishedResult(root, git("rev-parse", "HEAD"));
  assert.equal(stale.code, "stale");
  assert.ok(stale.message.includes(measured));
});
