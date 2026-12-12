// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { declaredBuildFrom } from "../src/vana-ps-declared-build.ts";
import { vanaLifecycleDeployment } from "../src/vana-ps-lifecycle.ts";

const COMMIT = "0123456789abcdef0123456789abcdef01234567";

function pinsFile(content: unknown): { path: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "vana-declared-build-"));
  const path = join(dir, "subject-pins.json");
  writeFileSync(path, typeof content === "string" ? content : JSON.stringify(content));
  return { path, done: () => rmSync(dir, { recursive: true, force: true }) };
}

test("the declared build is the Personal Server commit and dirty flag the run pinned", () => {
  const pins = pinsFile({ components: { personalServer: { commit: COMMIT, dirty: true, sha256: "x" } } });
  try {
    assert.deepEqual(declaredBuildFrom(pins.path), { commit: COMMIT, dirty: true });
    assert.deepEqual(vanaLifecycleDeployment(undefined, declaredBuildFrom(pins.path)).declaredBuild, { commit: COMMIT, dirty: true });
  } finally {
    pins.done();
  }
});

test("no pins, unreadable pins or pins without a commit and dirty flag declare no build", () => {
  assert.equal(declaredBuildFrom(undefined), undefined);
  assert.equal(declaredBuildFrom(join(tmpdir(), "no-such-dir-vana", "subject-pins.json")), undefined);
  for (const content of ["{", { components: {} }, { components: { personalServer: { commit: "abc", dirty: false } } }, { components: { personalServer: { commit: COMMIT } } }]) {
    const pins = pinsFile(content);
    try {
      assert.equal(declaredBuildFrom(pins.path), undefined, JSON.stringify(content));
    } finally {
      pins.done();
    }
  }
  assert.equal("declaredBuild" in vanaLifecycleDeployment(), false);
});
