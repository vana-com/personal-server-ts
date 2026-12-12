// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk: a run given signed statements records no subject digest, so the suite refuses every statement as
// "The run did not record subject pins" (suite report/publish.ts wrongRun), or a run without statements states a subject.

import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createVanaTarget, VANA_TARGET_CONFIG } from "../src/vana-personal-server.ts";
import { subjectFrom } from "../src/vana-ps-subject.ts";

const SUBJECT = {
  party: { id: `sha256:${"5".repeat(64)}` },
  artifactSha256: ["a".repeat(64), "b".repeat(64)],
  configSha256: "c".repeat(64),
};
const ENV = {
  PDPP_VANA_BASE_URL: "http://127.0.0.1:8420",
  PDPP_VANA_TARGET_VERSION: "abc123",
  PDPP_VANA_OWNER_TOKEN: "owner",
  PDPP_VANA_OPERATOR_TOKEN: "operator",
  PDPP_VANA_BLOB_ID: "blob",
  PDPP_VANA_OUT_OF_GRANT_BLOB_ID: "other",
  PDPP_VANA_BLOB_SHA256: "0".repeat(64),
  PDPP_VANA_BLOB_SIZE: "1",
  PDPP_VANA_DISPOSABLE_INSTANCE: "disposable-instance",
};

function file(content: unknown): { path: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "vana-subject-"));
  const path = join(dir, "subject.json");
  writeFileSync(path, typeof content === "string" ? content : JSON.stringify(content));
  return { path, done: () => rmSync(dir, { recursive: true, force: true }) };
}

function adapterWith(extra: Record<string, string>) {
  const previous = { ...process.env };
  delete process.env.PDPP_VANA_SUBJECT;
  Object.assign(process.env, ENV, extra);
  try {
    return createVanaTarget(VANA_TARGET_CONFIG);
  } finally {
    process.env = previous;
  }
}

test("a run with a signed statements subject states that subject, so the suite records its digest", () => {
  const signed = file(SUBJECT);
  try {
    assert.deepEqual(adapterWith({ PDPP_VANA_SUBJECT: signed.path }).subject, SUBJECT);
  } finally {
    signed.done();
  }
});

test("a run without statements states no subject", () => {
  assert.equal(adapterWith({}).subject, undefined);
});

test("a missing or malformed subject file states no subject", () => {
  assert.equal(subjectFrom(undefined), undefined);
  assert.equal(subjectFrom(join(tmpdir(), "no-such-dir-vana-subject", "subject.json")), undefined);
  for (const content of [
    "{",
    { ...SUBJECT, party: {} },
    { ...SUBJECT, artifactSha256: [] },
    { ...SUBJECT, artifactSha256: ["abc"] },
    { ...SUBJECT, configSha256: 1 },
    { ...SUBJECT, party: { id: "p", issuer: 1 } },
  ]) {
    const bad = file(content);
    try {
      assert.equal(subjectFrom(bad.path), undefined, JSON.stringify(content));
    } finally {
      bad.done();
    }
  }
});
