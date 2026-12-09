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

/** The record-evidence evidence plus the serializers behind every record the resource server returns. */
const NO_EVIDENCE_ITEMS: Evidence = [
  ...NO_RECORD_EVIDENCE,
  {
    source: `${PS} packages/core/src/api/pdpp-records-list.ts:121-163`,
    observation:
      "servedRecordJson builds every record and tombstone the resource server returns (list, change feed and single-record reads: pdpp-records.ts:764, :795, :1560, pdpp-records-list.ts:73) from object, id, instance_id, stream, data, emitted_at and owner-only preview labels; it adds no `evidence` member, and no other `object: \"record\"` serializer exists in packages/core/src, packages/server/src or packages/lite/src. A resource server that serves no evidence item has none to carry an id, refs, a delivery rule or a disclosure decision for.",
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

/** Core 231: only live passthrough is bounded by the upstream grant; Vana answers every downstream read from its own copy. */
const NO_LIVE_PASSTHROUGH: Evidence = [
  {
    source: "PDPP Core spec-core.md:231",
    observation:
      "The upstream-grant bound applies \"when the personal server does not hold a copy and reads from the platform to fulfill a downstream request\"; a server that always answers from a copy it holds never meets the condition.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-records.ts:1382-1437 and :1439-1589`,
    observation:
      "The stream list and single-record handlers read through listPdppRecords / reads(context).getRecord / the linked record query, all over the server's own database; neither handler, nor pdpp-records-list.ts:575-620, contains a network call to a platform or a connector invocation.",
  },
  {
    source: `${PS} packages/core/src/localdb/source-record-reader.ts:69-91`,
    observation:
      "A grant read of a stream the server holds no copy of returns nothing (`if (!selected) return undefined`) or fails with CursorExpiredError (`if (!before) throw`); it never falls through to a read from the source platform. Records enter only through the ingest routes (pdpp-records.ts:1710, :1870), not on a downstream read.",
  },
  {
    source: "conformance/vana-personal-server.target.json:204",
    observation: "The worksheet answers `live-passthrough` No (source: explicit).",
  },
];

/** Core 1126, 1144 and the worksheet: no processing permission is advertised or issued, so no detail or grant carries one. */
const NO_PROCESSING_PERMISSIONS: Evidence = [
  {
    source: "PDPP Core spec-core.md:1126, 1144",
    observation:
      "Closed issuance: the AS rejects a detail with an unsupported `processing_permissions` value and never advertises or grants a permission whose defining contract it does not implement; the duties of consent, binding and AI-training review arise only for a detail or grant that carries one.",
  },
  {
    source: `${PS} packages/core/src/pdpp/public-validation.ts:62-68`,
    observation:
      "SUPPORTED_PROCESSING_PERMISSIONS is the empty list: Core's only identifier, `https://pdpp.dev/processing/ai_training`, is \"Reserved and unsupported until that profile is published\".",
  },
  {
    source: `${PS} packages/core/src/pdpp/public-validation.ts:430-447 and packages/core/src/pdpp-http/pdpp-auth.ts:1117-1126`,
    observation:
      "POST /authorize (the only authorization entry point, pdpp-auth.ts:890) runs validatePublicDetail before any review session is opened; any non-empty `processing_permissions` is not in the supported list and is refused with `invalid_authorization_details`, so no review, approval artifact, grant, token result or introspection result ever holds a permission.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-auth.ts:497-499`,
    observation: "Discovery publishes `pdpp_processing_permissions_supported` as the empty list.",
  },
  {
    source: "unity-surfaces 0e717e0465 apps/account/src/lib/pdpp-consent/par-request.ts:160, 201, 239",
    observation:
      "The Account's pushed-request route, in front of the server, also refuses a request or detail that carries `processing_permissions`.",
  },
  {
    source: "conformance/vana-personal-server.target.json:196",
    observation: "The worksheet answers `processing-permissions` No (source: explicit).",
  },
];

/** Core 1234: Vana's authorization entry points are all owner-authenticated or interactive; none is a noninteractive request. */
const NO_NONINTERACTIVE_REQUEST: Evidence = [
  {
    source: "PDPP Core spec-core.md:1232-1234",
    observation:
      "The error duty applies to a noninteractive authorization request that cannot proceed without owner authentication or review, an entry point only an AS that supports one has.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-auth.ts:890-1126`,
    observation:
      "The only route that starts an authorization is POST /authorize, a JSON call that needs an authenticated owner session (`currentSubjectId`, 401 otherwise) and opens a review session that only the owner's later approve or deny (pdpp-auth.ts:1398, :1659) can finish. It reads no `prompt` or other no-interaction parameter, and no route in packages/core/src/pdpp-http/pdpp-auth.ts or packages/server/src registers a front-channel GET /authorize, a device flow or a prompt=none path.",
  },
  {
    source: `${PS} packages/server/src/routes/pdpp-auth-privacy.md:20`,
    observation:
      "The privacy record Core AS item 55 requires lists pushed authorization requests, noninteractive requests and front-channel GET /authorize as \"not offered by this AS\" (the pushed request is the Account's, below).",
  },
  {
    source:
      "unity-surfaces 0e717e0465 apps/account/src/app/pdpp/authorize/page.tsx:1-12 and apps/account/src/lib/pdpp-consent/par-request.ts",
    observation:
      "The Account's PDPP consent page is reached only with a pushed `request_uri` and always signs the owner in and walks them through consent; nothing under apps/account/src/app/api/pdpp or apps/account/src/lib/pdpp-consent reads `prompt`, `login_required` or `interaction_required`. The Account's /oauth/authorize is Vana sign-in (Hydra), not PDPP authorization.",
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
const NONINTERACTIVE = "When a noninteractive request cannot proceed without owner authentication or review";
const OWN_DETAIL = "a processing permission in its own detail";
const PERMISSION_DETAIL = "For a detail that carries a processing permission";
const AI_TRAINING_DETAIL = "A detail that carries the AI training permission";
const TRAINING_GRANT = "every grant carrying the AI training permission";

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
  ROW(
    "3.0-1",
    231,
    "when the personal server does not hold a copy and reads from the platform to fulfill a downstream request",
    NO_LIVE_PASSTHROUGH
  ),
  ROW("4.7-2", 416, "MAY carry an `evidence` member", NO_EVIDENCE_ITEMS),
  ROW("4.7-4", 416, "MAY carry an `evidence` member", NO_EVIDENCE_ITEMS),
  ROW("4.7-11", 416, "MAY carry an `evidence` member", NO_EVIDENCE_ITEMS),
  ROW("4.7-24", 416, "MAY carry an `evidence` member", NO_EVIDENCE_ITEMS),
  ROW("4.7-27", 457, "only when that decision is independent of hidden data", NO_EVIDENCE_ITEMS),
  ROW("RS-28b", 457, "decide per record whether to deliver an item", NO_EVIDENCE_ITEMS),
  ROW("6.12-26", 1234, NONINTERACTIVE, NO_NONINTERACTIVE_REQUEST),
  ROW("6.12-27", 1234, NONINTERACTIVE, NO_NONINTERACTIVE_REQUEST),
  ROW("6.8-20", 1154, OWN_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("6.8-21", 1154, OWN_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("6.8-22", 1154, OWN_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("6.8-22-mn", 1154, OWN_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("6.8-23", 1154, "each permission as a distinct, labeled term", NO_PROCESSING_PERMISSIONS),
  ROW("6.8-25", 1156, "the exact permission set", NO_PROCESSING_PERMISSIONS),
  ROW("6.L1156-1", 1156, "If the set changes after review, including by removal", NO_PROCESSING_PERMISSIONS),
  ROW("6.9-2", 1164, "a grant carrying `https://pdpp.dev/processing/ai_training`", NO_PROCESSING_PERMISSIONS),
  ROW("6.10-2", 1172, AI_TRAINING_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("6.10-3", 1172, AI_TRAINING_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("6.10-4", 1172, TRAINING_GRANT, NO_PROCESSING_PERMISSIONS),
  ROW("6.10-5", 1172, TRAINING_GRANT, NO_PROCESSING_PERMISSIONS),
  ROW("6.10-6", 1172, TRAINING_GRANT, NO_PROCESSING_PERMISSIONS),
  ROW("6.16-14", 1282, "any processing permissions", NO_PROCESSING_PERMISSIONS),
  ROW("AS-36a", 2552, PERMISSION_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("AS-36b", 2552, PERMISSION_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("AS-36c", 2552, "on an AI training detail", NO_PROCESSING_PERMISSIONS),
  ROW("AS-36d", 2552, PERMISSION_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("AS-36e", 2552, PERMISSION_DETAIL, NO_PROCESSING_PERMISSIONS),
  ROW("AS-36f", 2552, "every training grant", NO_PROCESSING_PERMISSIONS),
  ROW("AS-36g", 2552, "On the approval surface for an AI training detail", NO_PROCESSING_PERMISSIONS),
];
