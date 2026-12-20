import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

// Source-wiring test in the kit-test style: importing _suite modules here would pull the suite
// identity digest, which expects the suite's origin-repo layout, not this kit layout.
const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

test("each hosted-identity attempt publishes a fresh identity set and records its step", () => {
  const hosted = read("../_suite/src/harness/families/flip-hosted-clients.ts");
  // A fresh set is published per call (new valid + mismatched documents), not one shared set.
  assert.match(hosted, /export function publishHostedIdentities\(/);
  assert.match(hosted, /freshIdentities: \(\) => publishHostedIdentities\(host, redirectUri\)/);
  const admission = read("../_suite/src/tests/authorization-family-admission.ts");
  // AS-50a draws a fresh set for the refusal attempts and again per admitted entry point.
  assert.match(admission, /const freshSet = \(\) => family\.freshHostedClients\?\.\(\) \?\? identities;/);
  assert.match(admission, /const attempt = freshSet\(\);/);
  assert.match(admission, /Per-attempt hosted-identity steps:/);
});
