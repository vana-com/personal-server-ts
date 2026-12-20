import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { KitRun } from "../_suite/src/harness/kit/kit-config.ts";
import { healthAndBuild } from "../_suite/src/targets/http-target.ts";
import { boundToBuild } from "../_suite/src/tests/lifecycle-revocation.ts";

function run(product?: unknown): KitRun {
  return { bases: {}, parameters: { subject: { pins: product === undefined ? {} : { product } } } } as KitRun;
}

test("a present product pin must be a full lowercase commit", () => {
  for (const product of [null, 42, "", "a".repeat(39), "A".repeat(40), "a".repeat(40) + "-dirty"]) {
    assert.throws(() => healthAndBuild(run(product)), /subject\.pins\.product.*40 or 64 lowercase hexadecimal/);
  }
  for (const product of ["a".repeat(40), "b".repeat(64)]) {
    assert.deepEqual(healthAndBuild(run(product)).declaredBuild, { commit: product, dirty: false });
  }
  assert.equal(healthAndBuild(run()).declaredBuild, undefined);
});

test("the AS-44 sibling's top-level pass is bound to the declared build too", () => {
  assert.equal(boundToBuild({ outcome: "pass", evidence: [] }, { comparison: { kind: "absent", why: "No declared build." } }).outcome, "not-run");
  const source = readFileSync(new URL("../_suite/src/tests/lifecycle-revocation.ts", import.meta.url), "utf8");
  assert.match(source, /return \{\s*\.\.\.boundToBuild\(verdict, build\),\s*byRecord: crashRecords\(/);
});
