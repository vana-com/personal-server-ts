// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A lifecycle recovery request opens the Account app's recovery review (`pdpp-recovery`), not the data-access review.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const pages = JSON.parse(readFileSync(new URL("../v3/parts/pages.json", import.meta.url), "utf8")) as {
  pages: { task: string; commands: unknown[][] }[];
};

test("the show task also recognises the recovery review, so a recovery request's owner review is read", () => {
  const show = pages.pages.find(({ task }) => task === "show");
  const wait = show?.commands.find(([command]) => command === "wait");
  assert.match(String(wait?.[2]), /data-testid="pdpp-recovery"/u);
  assert.match(String(wait?.[2]), /data-testid="pdpp-consent-review"/u);
});

// AS-47: contrast-grant not-run evidence distinguishes issue returning no grant from a kit control stop
// (registered reason code only, redacted); gate unchanged.
const lifecycleRecovery = readFileSync(new URL("../_suite/src/tests/lifecycle-recovery.ts", import.meta.url), "utf8");
const recovery = lifecycleRecovery;

test("AS-47 contrast evidence distinguishes no-grant from control stop, redacted", () => {
  assert.match(recovery, /export type ContrastMissing = "issue returned no grant" \| `control stop \$\{string\}`;/u);
  assert.match(recovery, /missing: "issue returned no grant"/u);
  assert.match(recovery, /missing: `control stop \$\{stopped\.reason\.code\}`/u);
  // Only the registered reason code is recorded: no grant/client/owner/session interpolation in the text.
  const evidence = recovery.slice(
    recovery.indexOf("export function missingRecoveryOwnershipEvidence"),
    recovery.indexOf("async function issueIfProvided")
  );
  assert.match(evidence, /different-client grant \(\$ \{foreignClient\}\)|different-client grant \(\$\{foreignClient\}\)/u);
  assert.match(evidence, /different-owner grant \(\$\{otherOwner\}\)/u);
  assert.doesNotMatch(evidence, /grantId|clientId|ownerId|session/iu);
});

test("AS-47 contrast gate is not weakened and both issues feed the evidence", () => {
  assert.match(recovery, /if \(!\(foreignClient \|\| otherOwner\)\) return null;/u);
  assert.match(recovery, /"recovery-independent-owner-client-contrasts"/u);
  assert.match(
    recovery,
    /missingRecoveryOwnershipEvidence\(otherClientIssue\.missing, otherOwnerIssue\.missing\)/u
  );
});

// AS-47 other-owner port (slice): second distinct owner label on single-owner-per-server product
// (ownerSubjects "single", no identities.secondOwner) issues via optional issueOtherOwnerGrant;
// without the hook the existing control stop is unchanged. Source-level: importing flip-life-members
// pulls uninstalled deps (ajv) in this checkout.
const lifeMembers = readFileSync(new URL("../_suite/src/harness/families/flip-life-members.ts", import.meta.url), "utf8");
test("AS-47 optional issueOtherOwnerGrant part declared on LifecycleRouteParts", () => {
  assert.match(lifeMembers, /readonly issueOtherOwnerGrant\?: \(wanted: GrantRequest\) => Promise<IssuedGrant \| null>;/u);
});
test("AS-47 second owner label uses other-owner hook only single-owner/no secondOwner", () => {
  assert.match(lifeMembers, /otherOwner = secondLabel && run\.parameters\.identities\?\.secondOwner === undefined && run\.parameters\.ownerSubjects === "single" && parts\.issueOtherOwnerGrant !== undefined;/u);
  assert.match(lifeMembers, /await \(otherOwner && parts\.issueOtherOwnerGrant \? parts\.issueOtherOwnerGrant : parts\.issueGrant\)\(/u);
  assert.match(lifeMembers, /owner = owners\.size > 1 && before === 1 && !otherOwner \? "secondOwner" : undefined;/u);
});
test("AS-47 without other-owner hook control stop unchanged", () => {
  assert.match(lifeMembers, /owners\.size > 2 \|\| \(owners\.size > 1 && run\.parameters\.identities\?\.secondOwner === undefined && !otherOwner\)/u);
  assert.match(lifeMembers, /stop\.control\("lifecycleDeployment\.issue\.identity", "A second separately provisioned owner in this fixture \(parameters\.identities\.secondOwner\)"\)/u);
});

// AS-47 wiring slice: cached other-owner grant issuer over a second instance (seed/other-owner-server.ts).
// Source-level for the same ajv reason as above; kit-target supplies prepare() next.
const otherOwnerServer = readFileSync(new URL("../_suite/src/harness/seed/other-owner-server.ts", import.meta.url), "utf8");
test("AS-47 otherOwnerGrantIssuer caches one second instance and stops it on close", () => {
  assert.match(otherOwnerServer, /export function otherOwnerGrantIssuer\(options: \{/u);
  assert.match(otherOwnerServer, /cached \?\?= open\(\)/u);
  assert.match(otherOwnerServer, /issue: await options\.prepare\(secondRunOf\(options\.run, second\)\)/u);
  assert.match(otherOwnerServer, /if \(opened\) await opened\.second\.stop\(\);/u);
});
test("AS-47 otherOwnerGrantIssuer null without second instance, failed prepare stops and clears cache", () => {
  assert.match(otherOwnerServer, /options\.channel === undefined \|\| !\(await options\.channel\.abilities\(\)\)\.secondInstance\) return null;/u);
  assert.match(otherOwnerServer, /return opened === null \? null : opened\.issue\(wanted\);/u);
  assert.match(otherOwnerServer, /await second\.stop\(\)\.catch\(\(\) => undefined\);\s+throw error;/u);
  assert.match(otherOwnerServer, /cached = undefined;\s+throw error;/u);
});

// AS-47 kit-target wiring: LifecycleKitTarget supplies issueOtherOwnerGrant from a second instance seeded
// with its own cast/source/journey; without a second-instance channel the hook is absent (stop unchanged).
const kitTarget = readFileSync(new URL("../_suite/src/targets/kit-target.ts", import.meta.url), "utf8");
test("AS-47 kit-target wires other-owner issuer only single-owner/no secondOwner with second-instance channel", () => {
  assert.match(kitTarget, /run\.parameters\.ownerSubjects !== "single" \|\| run\.parameters\.identities\?\.secondOwner !== undefined\) return undefined;/u);
  assert.match(kitTarget, /channel === undefined \|\| !\(await channel\.abilities\(\)\.catch\(\(\) => undefined\)\)\?\.secondInstance\) return undefined;/u);
  assert.match(kitTarget, /\.\.\.\(otherOwner && \{ issueOtherOwnerGrant: otherOwner\.issueOtherOwnerGrant \}\)/u);
});
test("AS-47 kit-target prepare seeds second run and issues via its own members/source, not the primary seeded source", () => {
  assert.match(kitTarget, /const journey = await AuthorizationJourney\.open\(secondRun\);/u);
  assert.match(kitTarget, /seedResourceCast\(\{ queryBase, run: secondRun, session: await journey\.ownerSession\(\) \}\)/u);
  assert.match(kitTarget, /const sourceId = cast\.fixture\.sourceId;/u);
  assert.match(kitTarget, /kitTargetMembers\(\{\s+run: secondRun,/u);
  assert.match(kitTarget, /client: async \(name\) => clientByName\(journey, name, secondRun\)/u);
  assert.doesNotMatch(kitTarget.slice(kitTarget.indexOf("private async otherOwnerIssuer"), kitTarget.indexOf("private protocolWhere")), /seededSourceIdFor|seededSourceId\(/u);
});
test("AS-47 kit-target teardown closes other-owner issuer and journey", () => {
  assert.match(kitTarget, /await this\.#otherOwner\?\.close\(\);\s+await this\.#otherOwnerJourney\?\.close\(\)/u);
});
