import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

test("the kit selects the Personal Server health endpoint, not authorization metadata", () => {
  const { addresses } = JSON.parse(readFileSync(new URL("../v3/parameters.base.json", import.meta.url), "utf8"));
  assert.equal(addresses.health, "{rs}/health");
});

test("AS-44 P4 revocation uses the kit-declared endpoint with no discovery fetch inside the crash window", () => {
  const { revocationEndpoint } = JSON.parse(readFileSync(new URL("../v3/parameters.base.json", import.meta.url), "utf8"));
  assert.equal(revocationEndpoint.url, "{as}/token/revoke");
  const members = readFileSync(new URL("../_suite/src/harness/families/flip-life-members.ts", import.meta.url), "utf8");
  assert.match(members, /declaredRevocationEndpoint\(run\) \?\? discoveredRevocationEndpoints\.get\(metadataUrl\)/u);
});

test("AS-44 P4 not-run reasons name every kill taken and each stage's reason code", () => {
  const revocation = readFileSync(new URL("../_suite/src/tests/lifecycle-revocation.ts", import.meta.url), "utf8");
  assert.match(revocation, /Kills: \$\{killSampleSummary\(samples\)\}/u);
  assert.match(revocation, /stage\("retry", stages\.retry\).*stage\("sweep", stages\.sweep\)/su);
  assert.match(revocation, /outcome\.reason\.code/u);
});
