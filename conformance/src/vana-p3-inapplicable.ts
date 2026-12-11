// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Packet P3: Core conditions the Vana Personal Server's own source shows to be false, so the duties that depend on
// them are Not applicable rather than Not run. Each row names the record, the Core line and condition the suite
// planned for it, and two kinds of source: the Core line that makes the duty conditional, and the product code that
// shows Vana does not have the thing. A declaration fills only a record no case observed (suite declared-outcomes.ts).
// Product line numbers are those of the with-fixes checkout named in PS.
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

const PS = "personal-server-ts (0cb1c44de, with the conformance fixes)";
const TARGET = "conformance/vana-personal-server.target.json";

/** Core 416: a record MAY carry an `evidence` member; v0.1 defines no evidence type. */
const NO_RECORD_EVIDENCE: Evidence = [
  {
    source: "PDPP Core spec-core.md:416",
    observation:
      "A served record MAY carry an `evidence` member; the evidence duties of 4.7 bind a resource server that delivers evidence items.",
  },
  {
    source: `${PS} packages/core/src/api/pdpp-records-list.ts:130-175`,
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

/** Core 1975-1985: provider-defined permissions govern provider actions; Vana has no provider action. */
const NO_PROVIDER_ACTIONS: Evidence = [
  {
    source: "PDPP Core spec-core.md:1975-1985",
    observation:
      "The action-permission duties arise only for an operation that needs both a PDPP data grant and a provider action permission, or that returns an action receipt or response.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-auth.ts:615-622`,
    observation:
      "authorization_details_types_supported lists the data-access types and the grant-lifecycle type only; no action permission type is advertised or accepted (an unsupported type is refused: core/src/pdpp/public-validation.ts:405-416).",
  },
  {
    source: `${PS} packages/core/src and packages/server/src`,
    observation:
      "No source performs, authorizes or receipts an action at a provider (no match for provider action, action permission or action receipt); the resource server's routes read stored records and blobs.",
  },
  { source: TARGET, observation: "The worksheet answers `provider-actions` No (source: explicit); this corroborates, it is not the evidence." },
];

/** Core 1421, 2542, 2777: a credential covers one grant on Vana, and no companion binding defines more. */
const ONE_GRANT_PER_CREDENTIAL: Evidence = [
  {
    source: "PDPP Core spec-core.md:1421,2542,2777",
    observation:
      "The duties for a credential that covers several grants arise only when a companion binding defines such a credential.",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:387-408`,
    observation:
      "Each access token is issued with one `grantId` (line 401) and each refresh family is created for one grant (createRefreshFamily(grant.grant_id), line 387); no token row names a second grant.",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:501-521`,
    observation:
      "resolveToken looks up the one grant the token record names and returns that single grant as the token's context; introspection (line 615) answers with that one grant_id.",
  },
  {
    source: `${PS} packages/core/src and packages/server/src`,
    observation: "No non-test source under packages/core/src or packages/server/src defines or mentions a companion binding (no match for \"companion\").",
  },
  { source: TARGET, observation: "The worksheet answers `multi-grant-credentials` No (source: explicit); this corroborates, it is not the evidence." },
];

/** Core 2000, 2736: every token Vana issues has an expiration. */
const TOKENS_ALWAYS_EXPIRE: Evidence = [
  {
    source: "PDPP Core spec-core.md:2000,2736",
    observation:
      "`expires_in` and `exp` are omitted only for a token that has no expiration; the duty binds an AS that issues such a token.",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:394-408,438-441`,
    observation:
      "A client token is issued with expiresAt = the access lifetime (default one hour, line 46) or the earlier grant expiry; expires_in is derived from that persisted expiry, always at least 1.",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:656-672`,
    observation: "An owner token is issued with expiresAt = now + ttl. These two methods are the only token issuers (issueAccessToken, auth-state.ts:1899, has no other non-test caller).",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:578-580`,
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
    source: `${PS} packages/core/src/pdpp-http/pdpp-blobs.ts:401-471`,
    observation:
      "The only blob read route (app.get(\"/:blobId\")) answers 200 with the bytes streamed in the response; the file has no redirect response, so no serving path issues a signed URL.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-blobs.ts:477-484`,
    observation:
      "placeholderSignedBlobRedirectTarget is documented as not a real signed-URL service and \"not wired into any route\".",
  },
  { source: TARGET, observation: "The worksheet answers `signed-blob-redirect` No (source: explicit); this corroborates, it is not the evidence." },
];

/** Core 2018: the duty on self-contained JWTs binds an AS that issues them; Vana's tokens are opaque. */
const OPAQUE_TOKENS_ONLY: Evidence = [
  {
    source: "PDPP Core spec-core.md:2018",
    observation:
      "The limit on self-contained JWTs (they MUST NOT be the sole revocation mechanism) binds a deployment whose tokens are self-contained; an opaque token carries nothing the RS could trust without asking.",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:390,432,656`,
    observation:
      "Every token is minted by newOpaqueToken (prefixes pdpp_at, pdpp_rt, pdpp_ot): random strings with no claims. No source under packages/core/src or packages/server/src signs, decodes or reads a JWT.",
  },
  {
    source: `${PS} packages/core/src/pdpp/tokens.ts:458-520`,
    observation:
      "Each resolution reads the token's row and the grant's current state from the store, so revocation is checked on every read, never inferred from the token's own content.",
  },
];

/** Core 231: live passthrough means reading the platform at request time; Vana serves held copies. */
const NO_LIVE_PASSTHROUGH: Evidence = [
  {
    source: "PDPP Core spec-core.md:231",
    observation:
      "The upstream-grant bound applies only when the personal server does not hold a copy and reads from the platform to fulfill a downstream request.",
  },
  {
    source: `${PS} packages/core/src/api/pdpp-records-list.ts:203-260`,
    observation:
      "localRecordPage answers a record read from the authorized stored instances only (\"Only authorized connection ids enter the query\"); the record, list and blob routes make no outbound request to a platform (no fetch call in api/pdpp-records-list.ts, pdpp-http/pdpp-blobs.ts or server/src/routes/pdpp-records.ts).",
  },
  { source: TARGET, observation: "The worksheet answers `live-passthrough` No (source: explicit); this corroborates, it is not the evidence." },
];

/** Core 1829: compaction of resolved history is optional; Vana keeps every row. */
const NO_HISTORY_COMPACTION: Evidence = [
  {
    source: "PDPP Core spec-core.md:1829",
    observation:
      "The AS MAY compact resolved history to minimal terminal records; the duty to preserve what prevents a revival binds an AS that does.",
  },
  {
    source: `${PS} packages/core/src/pdpp/history.ts:51,296`,
    observation:
      "pdpp_history_log is created at line 51 and written only by INSERT at line 296; no statement under packages/core/src/pdpp deletes, rewrites or summarizes its rows (no non-test DELETE FROM there).",
  },
  {
    source: `${PS} docs/pdpp-durability-statement.md:242-243`,
    observation: "The AS's durability statement says it keeps every grant's lifecycle and authentication bindings indefinitely and \"does not compact resolved history\".",
  },
];

/** Core 1572, 2777: a security ending is the AS's own optional act; no Vana route performs it. */
const NO_SECURITY_ENDING: Evidence = [
  {
    source: "PDPP Core spec-core.md:2777",
    observation:
      "\"The AS MAY also end a grant for a security reason\": the owner-surface duties of 1572 (show that the grant ended and why, offer the disposition) arise once the AS does so.",
  },
  {
    source: `${PS} packages/core/src/pdpp/lifecycle.ts:1297-1317`,
    observation:
      "securityRevoke is the only code that ends a grant with reason \"security\". Its only caller under packages/ is a unit test (pdpp/wp6-held-data-lifecycle.test.ts:980); no route, job or timer calls it.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-auth.ts:2461-2483`,
    observation:
      "The owner ending route accepts the actions revoke, narrowing and disconnect_client only; each is the owner's own request. Refresh-token reuse burns the family and its tokens but is recorded as \"a credential event, not a grant ending\" (pdpp/auth-state.ts:2078). Client revocation, owner erasure and expiry are separate endings with their own Core rows.",
  },
  {
    source: "observable",
    observation:
      "There is no served observable of the absence: no owner route lists an ending action or reason that could be absent, and the discovery document names none. The declaration rests on the code citations above; the driver rules whether that suffices.",
  },
];

/** Core 2534: the introspection-endpoint duties bind a separated AS and RS; Vana's are one co-located server. */
const CO_LOCATED_AS_RS: Evidence = [
  {
    source: "PDPP Core spec-core.md:2534",
    observation: "The duty to authenticate the RS at the RFC 7662 introspection endpoint binds a separated AS and RS.",
  },
  {
    source: `${PS} packages/server/src/pdpp/records-bootstrap.ts:809 and packages/server/src/pdpp/bootstrap.ts:321`,
    observation:
      "The resource server resolves a presented token in process (pdppAuth.tokens.resolveToken(accessToken)); it makes no introspection request to an authorization server. The AS and RS are one server on one store.",
  },
  { source: TARGET, observation: "The worksheet answers `separated-topology` No (source: topology); this corroborates, it is not the evidence." },
];

/** Core 2494: the Vary duty binds a response a cache may reuse; every Vana RS response is private, no-store. */
const NO_REUSABLE_RESPONSES: Evidence = [
  {
    source: "PDPP Core spec-core.md:2494",
    observation: "The `Vary: PDPP-Version` duty binds a response that an HTTP cache can reuse and whose representation depends on `PDPP-Version`.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-records.ts:967-973`,
    observation:
      "app.use(\"*\") sets `Cache-Control: private, no-store` on every records-router response (\"no shared or stored copies\"); blob reads set the same value (pdpp-http/pdpp-blobs.ts:413) and so do version refusals (pdpp-version-negotiation.ts:57). The header is served on each response, so a cache may not reuse any of them.",
  },
];

/** Core 2604: the freshness duties bind a response that attaches `freshness`; no Vana records response does. */
const NO_FRESHNESS_ATTACHED: Evidence = [
  {
    source: "PDPP Core spec-core.md:2604",
    observation: "\"When it attaches `freshness`\": the duties on its entries bind an RS that attaches the member.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-records.ts:849-867`,
    observation:
      "The records list response is built as { object, has_more, next_cursor?, next_changes_since?, data } and no `freshness` member is added; no non-test file under packages/core/src/pdpp-http or packages/server/src/routes sets one. This is the route a client token reads.",
  },
  {
    source: "observable",
    observation:
      "A records list response from Vana has no `freshness` member. This holds for Vana's own build only: it is not evidence about any other build, and a build that attaches `freshness` would make these records applicable.",
  },
];

const ROW = (recordId: string, coreLine: number, condition: string, evidence: Evidence): DeclaredInapplicability => ({
  recordId,
  condition: { coreLine, condition },
  evidence,
});

const EVIDENCE_MEMBER = "MAY carry an `evidence` member";
const BOTH_PERMISSIONS = "When an operation needs both permissions";
const SEVERAL_GRANTS = "For a credential that a companion binding defines to cover several grants";
const NO_EXPIRATION = "when the access token has no expiration";
const JWT = "Self-contained JWTs (e.g., signed JWTs) are allowed as an optimization";

/** Each condition is the record's own, word for word; the suite refuses a declaration that differs. */
export const vanaP3Inapplicable: readonly DeclaredInapplicability[] = [
  // evidence-profiles (rows 16, 79)
  ...["4.7-2", "4.7-3", "4.7-4", "4.7-11", "4.7-24", "4.7-25", "4.7-26", "4.7-29b"].map((id) =>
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
  // provider-actions (row 28)
  ROW("8.2-4", 1979, BOTH_PERMISSIONS, NO_PROVIDER_ACTIONS),
  ROW("8.2-5", 1979, BOTH_PERMISSIONS, NO_PROVIDER_ACTIONS),
  ROW("8.2-7", 1983, "A server MAY return a minimal action receipt under the action permission alone", NO_PROVIDER_ACTIONS),
  ROW("8.2-8", 1983, "return a minimal action receipt", NO_PROVIDER_ACTIONS),
  ROW("8.2-9", 1985, "If the action response would disclose unauthorized data", NO_PROVIDER_ACTIONS),
  ROW("8.2-6", 1981, "An action response containing existing PDPP-governed records or facts derived from them", NO_PROVIDER_ACTIONS),
  ROW("8.2-10", 1985, "predictable disclosure failure before performing the side effect", NO_PROVIDER_ACTIONS),
  ROW("8.2-11", 1985, "An unexpected post-action failure", NO_PROVIDER_ACTIONS),
  // multi-grant-credentials (row 34)
  ROW("7.3-9", 1421, SEVERAL_GRANTS, ONE_GRANT_PER_CREDENTIAL),
  ROW("7.3-10", 1421, SEVERAL_GRANTS, ONE_GRANT_PER_CREDENTIAL),
  ROW("AS-26", 2542, "one grant among several", ONE_GRANT_PER_CREDENTIAL),
  ROW("S10-revocation-7", 2777, "Ending one grant among several that share a credential", ONE_GRANT_PER_CREDENTIAL),
  // non-expiring-tokens (row 44)
  ROW("8.L2000b", 2000, "when the token has no expiration", TOKENS_ALWAYS_EXPIRE),
  ROW("S10-token-security-8", 2736, NO_EXPIRATION, TOKENS_ALWAYS_EXPIRE),
  ROW("S10-token-security-9", 2736, NO_EXPIRATION, TOKENS_ALWAYS_EXPIRE),
  // signed-blob-redirect (row 45)
  ROW("8.15-7", 2376, "the positive-status cache expiry", NO_SIGNED_BLOB_REDIRECT),
  ROW("8.15-8", 2376, "If no result was cached", NO_SIGNED_BLOB_REDIRECT),
  ROW("8.15-9", 2376, "the access token or grant expiration when present", NO_SIGNED_BLOB_REDIRECT),
  // self-contained JWTs (rows 66, 123)
  ROW("8.L2018c", 2018, JWT, OPAQUE_TOKENS_ONLY),
  ROW("8.3-21", 2018, JWT, OPAQUE_TOKENS_ONLY),
  // live-passthrough (row 73)
  ROW(
    "3.0-1",
    231,
    "when the personal server does not hold a copy and reads from the platform to fulfill a downstream request",
    NO_LIVE_PASSTHROUGH
  ),
  // history compaction (row 119)
  ROW("7.23-36b", 1829, "It MAY compact resolved history to minimal terminal records", NO_HISTORY_COMPACTION),
  ROW("7.23-37", 1829, "It MAY compact resolved history to minimal terminal records", NO_HISTORY_COMPACTION),
  ROW("RS-25b", 2604, "When it attaches `freshness`", NO_FRESHNESS_ATTACHED),
  ROW("RS-25c", 2604, "When it attaches `freshness`", NO_FRESHNESS_ATTACHED),
  ROW("RS-25d", 2604, "When it attaches `freshness`", NO_FRESHNESS_ATTACHED),
  ROW("RS-25e", 2604, "When it attaches `freshness`", NO_FRESHNESS_ATTACHED),
  ROW("8.5-4", 2040, "when the resource server attaches `freshness` to a client-token response", NO_FRESHNESS_ATTACHED),
  // security ending by the AS (7.15-4, 7.15-4b; P7-1..3 are unconditional, so the suite refuses a declaration for them)
  ROW("7.15-4", 1572, "The AS ends a grant that the owner did not ask to end", NO_SECURITY_ENDING),
  ROW("7.15-4b", 1572, "The AS ends a grant that the owner did not ask to end", NO_SECURITY_ENDING),
  // separated topology (P6 list) and cache reuse (P6 list)
  ROW("AS-18a", 2534, "For a separated AS and RS", CO_LOCATED_AS_RS),
  ROW(
    "8.17-20",
    2494,
    "If a response is reusable by an HTTP cache and its representation depends on `PDPP-Version`",
    NO_REUSABLE_RESPONSES
  ),
];
