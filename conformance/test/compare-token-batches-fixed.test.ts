// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const program = fileURLToPath(new URL("../scripts/compare-token-batches.mjs", import.meta.url));
const compare = (original: string[], changed: string[]) => spawnSync(process.execPath, [program], {
  input: JSON.stringify({ original, changed }), encoding: "utf8", timeout: 5000, env: {},
});
const expectFlags = (original: string[], changed: string[], equalitySignalled: boolean, orderingSignalled: boolean) => {
  const answer = compare(original, changed);
  assert.ifError(answer.error);
  assert.equal(answer.status, 0, answer.stderr);
  assert.equal(answer.stderr, "");
  // Exact output shape: even on a match, the program must return only the comparison flags.
  assert.deepEqual(JSON.parse(answer.stdout), { equalitySignalled, orderingSignalled });
};

test("the standalone comparer separates homogeneous distinct batches and does not flag equal batches", () => {
  expectFlags(["paper", "paper"], ["wax", "wax"], true, true);
  expectFlags(["paper", "paper"], ["paper", "paper"], false, false);
});

test("two fixed interleaved 16-value batches do not have one equality or ordering signal", () => {
  const original = Array.from({ length: 16 }, (_, n) => "paper-" + String(2 * n).padStart(2, "0")).reverse();
  const changed = Array.from({ length: 16 }, (_, n) => "paper-" + String(2 * n + 1).padStart(2, "0"));
  expectFlags(original, changed, false, false);
});

test("strict separation works in either ordering, but a touching pair is not strictly separated", () => {
  expectFlags(["c", "a"], ["z", "v"], false, true);
  expectFlags(["z", "v"], ["c", "a"], false, true);
  expectFlags(["a", "c"], ["c", "z"], false, false);
});

test("a short batch or empty value exits unsuccessfully without printing a comparison", () => {
  const cases = [
    { original: ["a"], changed: ["c", "d"] },
    { original: ["a", "b"], changed: ["c"] },
    { original: ["a", ""], changed: ["c", "d"] },
    { original: ["a", "b"], changed: ["", "d"] },
  ];
  for (const { original, changed } of cases) {
    const answer = compare(original, changed);
    assert.ifError(answer.error);
    assert.ok(answer.status !== null && answer.status !== 0);
    assert.equal(answer.stdout, "");
    assert.match(answer.stderr, /each batch needs at least 2 non-empty/u);
  }
});
