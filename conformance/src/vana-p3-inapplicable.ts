// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Packet P3: Core conditions the Vana Personal Server's own source shows to be false, so the duties that depend on
// them are Not applicable rather than Not run. Each row names the record, the Core line and condition the suite
// planned for it, and two kinds of source: the Core line that makes the duty conditional, and the product code that
// shows Vana does not have the thing. A declaration fills only a record no case observed (suite declared-outcomes.ts).
// Product line numbers are those of the packages tree pinned in vana-ps-inapplicable.ts, which guards these rows
// with its own (scripts/repin-static-rows.mjs).
//
// What is NOT declared here, and why (each checked against the code, not the PICS worksheet):
//   confidential clients (P4-6 and the AS-25 / P4-2 / P4-8 / P4-9 / S10-revocation-12 records)
//        Vana has them: the token endpoint authenticates a registered client's secret
//        (packages/core/src/pdpp-http/pdpp-auth.ts:332-381; clients[].clientSecret, schemas/server-config.ts:162-166).
//   extension profiles (S12-extensions-1)
//        Vana serves GET /pdpp/capabilities -> ["connections_v1"] (packages/server/src/routes/pdpp-connections.ts:106).
//   provider actions are declared, but the kit's openProviderAction control stays packet P6's; a declaration never
//        replaces an observed outcome.
//   unconditional records (AS-1, S12-extensions-2, S10-token-security-5, the AS-44 / D1 / D4 restore records) and
//        SHOULD records (6.5-2): the suite refuses a declaration for them (declared-outcomes.ts inapplicabilityProblem).
//   7-1822-0: the owner IS shown a stop-use time (core/src/pdpp/held-data-statements.ts:103-116), so the condition is
//        not shown false.

import type { DeclaredInapplicability } from "@pdpp/conformance-suite";

type Evidence = DeclaredInapplicability["evidence"];

const PS = "personal-server-ts, the packages tree pinned in conformance/src/vana-ps-inapplicable.ts,";
const TARGET = "conformance/vana-personal-server.target.json";

/** Core 416: a record MAY carry an `evidence` member; v0.1 defines no evidence type. */
const NO_RECORD_EVIDENCE: Evidence = [
  {
    source: "PDPP Core spec-core.md:416",
    observation:
      "A served record MAY carry an `evidence` member; the evidence duties of 4.7 bind a resource server that delivers evidence items.",
  },
  {
    source: `${PS} packages/core/src/api/pdpp-records-list.ts:137-182`,
    observation:
      "servedRecordJson builds every served record: identity, `data`, `emitted_at` for an owner, and owner-only preview labels. It has no `evidence` member, and it is the only place under packages/ that builds an object of `object: \"record\"` for a response (line 139).",
  },
  {
    source: `${PS} packages/core/src/api and packages/server/src/routes/pdpp-records.ts`,
    observation:
      "The record read path has no `evidence` member and no code that stores, checks or delivers an evidence item; every other use of the word under packages/core/src and packages/server/src is consent, history, durability, account-mode or replica evidence, not a record member.",
  },
  { source: TARGET, observation: "The worksheet answers `evidence-profiles` No (source: explicit); this corroborates, it is not the evidence." },
];

/** Core 2000, 2736: every token Vana issues has an expiration. */
const TOKENS_ALWAYS_EXPIRE: Evidence = [
  {
    source: "PDPP Core spec-core.md:2000,2736",
    observation:
      "`expires_in` and `exp` are omitted only for a token that has no expiration; the duty binds an AS that issues such a token.",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:400-414,444-447`,
    observation:
      "A client token is issued with expiresAt = the access lifetime (default one hour, line 46) or the earlier grant expiry; expires_in is derived from that persisted expiry, always at least 1.",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:670-686`,
    observation: "An owner token is issued with expiresAt = now + ttl. These two methods are the only token issuers (issueAccessToken, auth-state.ts:1899, has no other non-test caller).",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:592-594`,
    observation: "Introspection adds `exp` from the token's persisted expiry, which every issued token has.",
  },
  { source: TARGET, observation: "The worksheet answers `non-expiring-tokens` No (source: explicit); this corroborates, it is not the evidence." },
];

/** Core 2372-2376: the signed-URL expiry duties bind a resource server that answers a blob read with a redirect. */
const NO_SIGNED_BLOB_REDIRECT: Evidence = [
  {
    source: "PDPP Core spec-core.md:2372-2376",
    observation:
      "A signed URL exists only when the resource server answers a blob read with a redirect (HTTP 302); the expiry duties of 2376 arise only for a resource server that does so.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-blobs.ts:403-473`,
    observation:
      "The only blob read route (app.get(\"/:blobId\")) answers 200 with the bytes streamed in the response; the file has no redirect response, so no serving path issues a signed URL.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-blobs.ts:479-486`,
    observation:
      "placeholderSignedBlobRedirectTarget is documented as not a real signed-URL service and \"not wired into any route\".",
  },
  { source: TARGET, observation: "The worksheet answers `signed-blob-redirect` No (source: explicit); this corroborates, it is not the evidence." },
];

/** Core 231: live passthrough means reading the platform at request time; Vana serves held copies. */
const NO_LIVE_PASSTHROUGH: Evidence = [
  {
    source: "PDPP Core spec-core.md:231",
    observation:
      "The upstream-grant bound applies only when the personal server does not hold a copy and reads from the platform to fulfill a downstream request.",
  },
  {
    source: `${PS} packages/core/src/api/pdpp-records-list.ts:210-267`,
    observation:
      "localRecordPage answers a record read from the authorized stored instances only (\"Only authorized connection ids enter the query\"); the record, list and blob routes make no outbound request to a platform (no fetch call in api/pdpp-records-list.ts, pdpp-http/pdpp-blobs.ts or server/src/routes/pdpp-records.ts).",
  },
  { source: TARGET, observation: "The worksheet answers `live-passthrough` No (source: explicit); this corroborates, it is not the evidence." },
];

const ROW = (recordId: string, coreLine: number, condition: string, evidence: Evidence): DeclaredInapplicability => ({
  recordId,
  condition: { coreLine, condition },
  evidence,
});

const EVIDENCE_MEMBER = "MAY carry an `evidence` member";
const NO_EXPIRATION = "when the access token has no expiration";

/** Each condition is the record's own, word for word; the suite refuses a declaration that differs. */
export const vanaP3Inapplicable: readonly DeclaredInapplicability[] = [
  // evidence-profiles (rows 16, 79)
  ...["4.7-2", "4.7-4", "4.7-11", "4.7-24", "4.7-25", "4.7-26", "4.7-29b"].map((id) =>
    ROW(id, 416, EVIDENCE_MEMBER, NO_RECORD_EVIDENCE)
  ),
  ROW("4.7-27", 457, "only when that decision is independent of hidden data", NO_RECORD_EVIDENCE),
  // The duties whose own Core condition presupposes a delivered evidence item (a composed binding, an item the RS cannot
  // check, a per-record delivery decision). Core 466: "A resource server that implements no evidence type delivers no
  // evidence and still conforms." The unconditional delivery records (4.7-28.1 to 4.7-28.4, RS-28a, RS-28c, RS-28e) are
  // not declared here: the suite refuses a declaration for them.
  ROW("4.7-8a", 443, "A binding MAY be composed", NO_RECORD_EVIDENCE),
  ROW("4.7-8b", 443, "A binding MAY be composed", NO_RECORD_EVIDENCE),
  ROW("4.7-29a", 466, "an item that it cannot check", NO_RECORD_EVIDENCE),
  ROW("RS-28b", 457, "decide per record whether to deliver an item", NO_RECORD_EVIDENCE),
  // non-expiring-tokens (row 44)
  ROW("8.L2000b", 2000, "when the token has no expiration", TOKENS_ALWAYS_EXPIRE),
  ROW("S10-token-security-8", 2736, NO_EXPIRATION, TOKENS_ALWAYS_EXPIRE),
  ROW("S10-token-security-9", 2736, NO_EXPIRATION, TOKENS_ALWAYS_EXPIRE),
  // signed-blob-redirect (row 45)
  ROW("8.15-7", 2376, "the positive-status cache expiry", NO_SIGNED_BLOB_REDIRECT),
  ROW("8.15-8", 2376, "If no result was cached", NO_SIGNED_BLOB_REDIRECT),
  ROW("8.15-9", 2376, "the access token or grant expiration when present", NO_SIGNED_BLOB_REDIRECT),
  // live-passthrough (row 73)
  ROW(
    "3.0-1",
    231,
    "when the personal server does not hold a copy and reads from the platform to fulfill a downstream request",
    NO_LIVE_PASSTHROUGH
  ),
];
