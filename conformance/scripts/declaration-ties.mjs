// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Which tests a signed declaration may close. A declaration says "this deployment does not offer <feature>" and lists tests that
// then do not apply. That is true only for a test the pinned suite itself makes conditional on that feature. The suite records the
// condition per Core record: the record's trigger names a capability item (`capabilityItemOf`, or `core-<line>` for a condition
// Core states in prose). A test cites one or more records, so it is tied to a feature only when every record it cites has a
// trigger item that the feature's alias lists. A test that cites an unconditional record, or a record under another item, or no
// record, is not tied: it is refused, never closed. A feature is never read from a test id.
//
// The suite's item names differ from this kit's feature names (the suite says `freshness-metadata`, the kit says `freshness`),
// so FEATURE_ITEMS is the one reviewed table between them. A feature with no entry is refused.

/**
 * Kit feature (the `feature` of a declaration slot) to the suite triggers that make a record apply only where the feature is
 * offered. An entry is a capability item the suite names ("freshness-metadata"), or `core-<line>: <condition>` for a condition
 * Core states in prose: the suite gives every prose condition on a Core line the same item, so the condition text must match
 * too. Add an entry only after reading the record's Core line in the pinned suite: a wrong entry lets a declaration close a test
 * that still applies. An empty list means the suite has no trigger that names the feature, so no test can be tied to it.
 */
export const FEATURE_ITEMS = {
  "blob-range": ["core-2370: if range requests are supported"],
  // No "expansions" entry: owner tokens are served declared expansions (packages/core/src/api/pdpp-record-query.ts:57-61,
  // pdpp-records-list.ts:523-535), so no declaration may close the owner-expansion records; they are measured.
  // Core 942 and 944 state each retrieval duty "when retrieving a declaration"; the suite's AS-48a..AS-48d name the capability itself.
  "declaration-retrieval": [
    "declaration-retrieval",
    "core-942: When retrieving a declaration",
    "core-942: a declaration that requires automatic retrieval of a remote schema",
    "core-942: when any check fails",
    "core-944: immediately before each connection attempt, including each redirect hop",
  ],
  // The declaration says the resource server delivers no evidence item and defines no evidence-type binding, so each condition
  // below, which presupposes a delivered or checkable item or a composed binding, does not arise. The two core-457 lines state
  // the per-record delivery decision; with no item delivered for any record the resource server decides none.
  "evidence-profiles": [
    "record-evidence",
    "core-443: A binding MAY be composed",
    "core-457: decide per record whether to deliver an item",
    "core-457: only when that decision is independent of hidden data",
    "core-466: an item that it cannot check",
  ],
  "extension-profiles": [],
  freshness: ["freshness", "freshness-metadata", "core-2040: when the resource server attaches `freshness` to a client-token response"],
  "history-compaction": ["core-1829: It MAY compact resolved history to minimal terminal records"],
  "identifier-election": ["core-1433: only when the owner explicitly chooses to disclose it to that client"],
  "introspection-cache": [
    "core-1819: A resource server MAY authorize a read using an introspection result cached under Section 8",
    "core-2686: the RS retains a positive introspection result computed before revocation, still within its original cache lifetime and applicable read deadline",
  ],
  // The declaration says the deployment keeps no replica of the authorization history; the suite cites core-1820 for D1-4 alone,
  // so it closes only that test. The restore rules (core-1823) stay measured: a restored store is not a replica.
  "lifecycle-replica": ["core-1820: A replica or restored store may be unable to show that it includes those events"],
  "live-passthrough": ["core-231: when the personal server does not hold a copy and reads from the platform to fulfill a downstream request"],
  "multiple-http-contracts": ["multiple-http-contracts"],
  "owner-proposed-terms": [],
  // One credential covering several grants exists only where a companion binding defines it (Core 1421); ending one of several
  // grants that share a credential (Core 2777) is the same arrangement.
  packages: [
    "multi-grant-credentials",
    "core-1421: For a credential that a companion binding defines to cover several grants",
    "core-2777: Ending one grant among several that share a credential",
  ],
  "processing-permissions": [
    "processing-permission",
    "it-supports-a-processing-permission",
    "core-2552: For a detail that carries a processing permission",
  ],
  "provider-actions": [
    "action-receipt",
    "core-1975: Provider-defined permissions continue to govern actions such as posting, sending, editing, and deleting",
    "core-1979: When an operation needs both permissions",
    "core-1981: An action response containing existing PDPP-governed records or facts derived from them",
    "core-1983: return a minimal action receipt",
    "core-1985: If the action response would disclose unauthorized data",
    "core-1985: predictable disclosure failure before performing the side effect",
    "core-1985: An unexpected post-action failure",
  ],
  "provider-native-sources": ["core-936: For a `provider_native` source"],
  "rate-limit": ["core-2431: Too many requests"],
  "representative-approval": [
    "representative-approval",
    "core-1216: For representative approval",
    "core-1390: when representatives approved on the subject's behalf",
    "core-1443: An authorization server that issues a grant with `grantors`",
    "core-1446: before showing a prospective grantor any subject-specific information or accepting their approval",
    "core-1446: when verification fails",
  ],
  // Only the security reason ties here. Core 1572 ("The AS ends a grant that the owner did not ask to end") covers any ending
  // the owner did not ask for, whatever its reason, so 7.15-4 and 7.15-4b are not declarable under this feature: a declaration
  // that the server never ends a grant for a security reason says nothing about a dropped chain entry or a client's own
  // token revocation. Those two records are measured, or stay Not run.
  "security-ending": ["security-ending"],
  "self-contained-jwt": ["core-2018: Self-contained JWTs (e.g., signed JWTs) are allowed as an optimization"],
  "separated-topology": [
    "core-1991: For separated AS/RS deployments",
    "core-2006: The separated RS MUST enforce only from that response",
    "core-2014: A separated RS",
    "core-2534: For a separated AS and RS",
    "core-2581: In a separated deployment",
    "core-2603: In a separated deployment",
    "core-2730: For separated AS/RS deployments",
    "core-2686: a positive introspection response computed before revocation reaches the RS more than 60 seconds after the RS sent the request",
  ],
  "signed-blob-redirect": ["signed-url-blob-delivery"],
  "standing-recipient-terms": [],
  "sync-checkpoint-retention": [],
};

const UNCONDITIONAL = "unconditional";

const LEGACY_ROLES = ["client", "authorization-server", "resource-server"];

/** An alias entry as { item, condition }; a prose item (`core-<line>`) must carry its condition. */
function parseEntry(entry) {
  const split = entry.indexOf(": ");
  const [item, condition] = split < 0 ? [entry, undefined] : [entry.slice(0, split), entry.slice(split + 2)];
  if (item.startsWith("core-") !== (condition !== undefined)) throw new Error(`Alias entry "${entry}" must be "core-<line>: <condition>" or a bare capability item.`);
  return { item, condition };
}

/**
 * The records each test id cites, read from the pinned suite: `legacy:<case id>` through the clause-matrix links, and
 * `family:<case id>` through the family registry. Returns a Map of test id to [{ id, item, condition, coreLine }], where `item`
 * is the record's trigger item (UNCONDITIONAL when it has none) and `condition` / `coreLine` its Core condition and line.
 */
export async function loadTestRecords(load) {
  const { legacyLinkedRecords } = await load("src/report/plan.ts");
  const { registeredFamilyCaseList } = await load("src/tests/family-registry.ts");
  const { capabilityItemOf } = await load("src/report/result.ts");
  const cited = (record) =>
    record.trigger.kind === "unconditional"
      ? { id: record.id, item: UNCONDITIONAL }
      : { id: record.id, item: capabilityItemOf(record), condition: record.trigger.condition, coreLine: record.trigger.coreLine };
  const tests = new Map();
  for (const [caseId, records] of legacyLinkedRecords(LEGACY_ROLES)) tests.set(`legacy:${caseId}`, records.map(cited));
  for (const { caseId, requirements } of registeredFamilyCaseList()) tests.set(`family:${caseId}`, requirements.map(cited));
  return tests;
}

/**
 * The tests a declaration lists that the suite does not tie to its feature, each with the reason. `testRecords` is the Map
 * `loadTestRecords` returns; `aliases` is FEATURE_ITEMS.
 */
export function tieRefusals({ feature, testIds }, testRecords, aliases = FEATURE_ITEMS) {
  const entries = Object.hasOwn(aliases, feature) ? aliases[feature].map(parseEntry) : [];
  if (entries.length === 0) {
    return testIds.map((test) => ({ test, reason: `the kit names no suite trigger for feature ${feature} (scripts/declaration-ties.mjs), so no test is tied to it` }));
  }
  const ties = (record) => entries.some(({ item, condition }) => item === record.item && (condition === undefined || condition === record.condition));
  return testIds.flatMap((test) => {
    const records = testRecords.get(test);
    if (records === undefined) return [{ test, reason: `the pinned suite links no Core record to this test, so it is not conditioned on ${feature}` }];
    const untied = records.filter((record) => !ties(record));
    if (untied.length === 0) return [];
    const named = untied.map(({ id, item, condition }) => `${id} (${item === UNCONDITIONAL ? "unconditional" : `${item}: ${condition}`})`).join("; ");
    return [{ test, reason: `not conditioned on ${feature}: it cites ${named}, which the suite does not tie to it` }];
  });
}
