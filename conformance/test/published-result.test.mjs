// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { publishedResult, exitCode } from "../scripts/published-result.mjs";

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
