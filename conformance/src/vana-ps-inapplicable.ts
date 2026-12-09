// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Core conditions Vana's authorization server and resource server show to be false, so the duties that depend on
// them are Not applicable rather than Not run. Each entry names the record, the Core line and condition the
// suite planned for it, and two sources: the Core line that makes the feature optional, and the product code (or
// the kit's own worksheet answer) that shows Vana does not offer it. A declaration fills only a record no case
// observed; an observed Pass, Fail or Not applicable stands (suite declared-outcomes.ts).
//
// What is NOT declared here, and why:
//   AS-46a (security revocation)   The suite plans it as an unconditional duty, so it cannot be excused
//                                  (declared-outcomes.ts inapplicabilityProblem). Reported as a suite defect.
//   6.R1032-1 (positive trust)     Vana does hold a positive trust signal, verified domain control
//                                  (packages/core/src/pdpp/client-metadata.ts:148), so the condition is true.
//   RS-11b (continuation binding)  Unconditional in the suite, and Vana does bind cursors to the contract.
//   Legacy AS-23/*, AS-7/positive-registry-trust-is-visible and RS-11/incompatible-list, RS-11/optional-response
//   cases decide no record, so no declaration reaches them.

import type { DeclaredInapplicability } from "@pdpp/conformance-suite";

type Evidence = DeclaredInapplicability["evidence"];

const PS = "personal-server-ts (fe4271e1a)";

/** Core 1453: "An AS that does not support representative approval never issues a grant with `grantors`." */
const REPRESENTATIVE_APPROVAL: Evidence = [
  {
    source: "PDPP Core spec-core.md:1453",
    observation:
      "An authorization server that does not support representative approval never issues a grant with `grantors`, so the duties of an AS that issues one do not arise.",
  },
  {
    source: `${PS} packages/core/src/pdpp/types.ts:269-294`,
    observation:
      "The Grant record the authorization server issues has no `grantors` member; no source under packages/core/src or packages/server/src mentions `grantors`.",
  },
  {
    source: "conformance/vana-personal-server.target.json:194",
    observation: "The worksheet answers `representative-approval` No (source: explicit).",
  },
];

/** Core 2482, 2492 and the worksheet: one contract, `0.1`, so there is no other contract to select or reject. */
const SINGLE_HTTP_CONTRACT: Evidence = [
  {
    source: "PDPP Core spec-core.md:2482-2492",
    observation:
      "Selecting between HTTP contracts and rejecting a cursor used under another contract arise only for a resource server that serves more than one contract.",
  },
  {
    source: `${PS} packages/core/src/pdpp-version.ts:22-26`,
    observation:
      "SUPPORTED_PDPP_VERSIONS is [PDPP_VERSION], the single contract `0.1` (\"Exactly one in v0.1.0\"); any other PDPP-Version value is refused with unsupported_version.",
  },
  {
    source: "conformance/vana-personal-server.target.json:202",
    observation: "The worksheet answers `multiple-http-contracts` No (source: explicit).",
  },
];

/** Core 2372-2376: the signed-URL duties sit under "Redirect response (HTTP 302)", a response Vana never sends. */
const NO_BLOB_REDIRECT: Evidence = [
  {
    source: "PDPP Core spec-core.md:2372-2376",
    observation:
      "The signed URL's expiry duties belong to the optional `Redirect response (HTTP 302)` variant of a blob read; a resource server that serves bytes directly has no signed URL to expire.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-blobs.ts:400-465`,
    observation:
      "GET /blobs/:blobId answers 200 with the stored bytes (Content-Length from blob metadata) or a structured error; no branch returns a 302 or a Location header.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-blobs.ts:477-483`,
    observation:
      "placeholderSignedBlobRedirectTarget is documented as not a real signed-URL service and is not wired into any route.",
  },
  {
    source: "conformance/vana-personal-server.target.json:211",
    observation: "The worksheet answers `signed-blob-redirect` No (source: explicit).",
  },
];

/** Core 1983 and the worksheet: an action receipt belongs to provider actions, which Vana does not offer. */
const NO_ACTION_RECEIPT: Evidence = [
  {
    source: "PDPP Core spec-core.md:1983",
    observation:
      "A server MAY return a minimal action receipt under the action permission alone; the duties on that receipt arise only when it does.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-records.ts:1105-2270`,
    observation:
      "The resource server's routes are stream and record reads, record ingest, replace, delete, completions and blob ingest; none invokes a provider action or returns an action receipt.",
  },
  {
    source: "conformance/vana-personal-server.target.json:203",
    observation: "The worksheet answers `provider-actions` No (source: explicit).",
  },
];

/** Core 416: `evidence` is an optional record member; Vana serves none. */
const NO_RECORD_EVIDENCE: Evidence = [
  {
    source: "PDPP Core spec-core.md:416",
    observation:
      "A served record MAY carry an `evidence` member; the disclosure duties of 4.7 attach to the items of that member.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-records.ts:750-800`,
    observation:
      "The list response is built from object, has_more, next_cursor, next_changes_since, data and meta; the record serializer adds no `evidence` member, and no source under packages/core/src, packages/server/src or packages/lite/src emits one.",
  },
  {
    source: "conformance/vana-personal-server.target.json:202",
    observation: "The worksheet answers `evidence-profiles` No (source: explicit).",
  },
];

/** Core 1433: a globally resolvable `subject.id` is offered only on owner choice; Vana never offers that choice. */
const NO_OWNER_CHOSEN_IDENTIFIER: Evidence = [
  {
    source: "PDPP Core spec-core.md:1433",
    observation:
      "The AS MAY use a globally resolvable identifier as a client's `subject.id` only when the owner explicitly chooses to disclose it; the binding and no-switch duties apply to that choice.",
  },
  {
    source: `${PS} packages/core/src/pdpp/issuance.ts:110-114`,
    observation:
      "The consent evidence type allows `kind: \"pairwise\"` only: \"pairwise is the only kind this build assigns; an owner-chosen globally resolvable identifier (L1433) is not offered\".",
  },
  {
    source: `${PS} packages/core/src/pdpp/issuance.ts:362-376`,
    observation:
      "Issuance sets the grant's `subject.id` to the pairwise id and records `subject_identifier.kind` as `pairwise`; no code path reads an owner-chosen identifier.",
  },
];

/** Core 2604: freshness duties apply "when it attaches `freshness`"; Vana attaches none. */
const NO_FRESHNESS: Evidence = [
  {
    source: "PDPP Core spec-core.md:2604",
    observation:
      "Resource-server item 25 begins \"When it attaches `freshness`\": its duties arise only for a server that does.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-records.ts:750-800`,
    observation:
      "The record list response has no `freshness` member, no `last_success_at` and no declared granularity, and no source under packages/core/src/pdpp-http, packages/server/src or packages/lite/src emits any of them. The one served `freshness` hit, packages/core/src/api/index.ts:2010-2024, is the legacy scope listing's `latestCollectedAt`, not the PDPP member.",
  },
  {
    source: "conformance/vana-personal-server.target.json:195",
    observation: "The worksheet answers `freshness` No (source: explicit).",
  },
];

const ROW = (recordId: string, coreLine: number, condition: string, evidence: Evidence): DeclaredInapplicability => ({
  recordId,
  condition: { coreLine, condition },
  evidence,
});

const GRANTORS = "An authorization server that issues a grant with `grantors`";
const REPRESENTATIVES = "when representatives approved on the subject's behalf";

/** The conditions below are the record's own, word for word; the suite refuses a declaration that differs. */
export const vanaInapplicable: readonly DeclaredInapplicability[] = [
  ROW("6.12-2", 1216, "For representative approval", REPRESENTATIVE_APPROVAL),
  ROW("7.5-1a", 1443, GRANTORS, REPRESENTATIVE_APPROVAL),
  ROW(
    "7.5-1b",
    1446,
    "before showing a prospective grantor any subject-specific information or accepting their approval",
    REPRESENTATIVE_APPROVAL
  ),
  ROW("7.5-1c", 1446, "when verification fails", REPRESENTATIVE_APPROVAL),
  ROW("7.5-1d", 1443, GRANTORS, REPRESENTATIVE_APPROVAL),
  ROW("7.5-1e", 1443, GRANTORS, REPRESENTATIVE_APPROVAL),
  ROW("7.5-1f", 1443, GRANTORS, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-5", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-8", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-9", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-10", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-11", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("AS-23a", 2539, "Issues a grant with `grantors`", REPRESENTATIVE_APPROVAL),
  ROW("AS-23b", 2539, "each representative", REPRESENTATIVE_APPROVAL),
  ROW("AS-23c", 2539, "each identity and capacity", REPRESENTATIVE_APPROVAL),
  ROW(
    "8.17-8",
    2482,
    "merely because a later document or another HTTP contract becomes available",
    SINGLE_HTTP_CONTRACT
  ),
  ROW("8.17-18", 2492, "use under another contract", SINGLE_HTTP_CONTRACT),
  ROW("4.7-25", 416, "MAY carry an `evidence` member", NO_RECORD_EVIDENCE),
  ROW("4.7-26", 416, "MAY carry an `evidence` member", NO_RECORD_EVIDENCE),
  ROW(
    "8.2-7",
    1983,
    "A server MAY return a minimal action receipt under the action permission alone",
    NO_ACTION_RECEIPT
  ),
  ROW("8.2-8", 1983, "return a minimal action receipt", NO_ACTION_RECEIPT),
  ROW("8.15-7", 2376, "the positive-status cache expiry", NO_BLOB_REDIRECT),
  ROW("8.15-8", 2376, "If no result was cached", NO_BLOB_REDIRECT),
  ROW("8.15-9", 2376, "the access token or grant expiration when present", NO_BLOB_REDIRECT),
  ROW("RS-18c", 2597, "a redirect's signed URL", NO_BLOB_REDIRECT),
  ROW("RS-18d", 2597, "a redirect's signed URL", NO_BLOB_REDIRECT),
  ROW(
    "7.4-4",
    1433,
    "only when the owner explicitly chooses to disclose it to that client",
    NO_OWNER_CHOSEN_IDENTIFIER
  ),
  ROW(
    "7.4-5",
    1433,
    "only when the owner explicitly chooses to disclose it to that client",
    NO_OWNER_CHOSEN_IDENTIFIER
  ),
  ROW("RS-25a", 2604, "When it attaches `freshness`", NO_FRESHNESS),
  ROW("RS-25b", 2604, "When it attaches `freshness`", NO_FRESHNESS),
  ROW("RS-25c", 2604, "When it attaches `freshness`", NO_FRESHNESS),
  ROW("RS-25d", 2604, "When it attaches `freshness`", NO_FRESHNESS),
  ROW("RS-25e", 2604, "When it attaches `freshness`", NO_FRESHNESS),
];
