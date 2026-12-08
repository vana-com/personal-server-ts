# Conformance report: sha256:50ad51e34cf65fa86a4211367ab2a44de36831fd5c56d1f505a7453a48e9fbda

Suite: pdpp-conformance-suite v0.2.0 (SHA-256 847d17f84e164d14b29558cfb4bbdc1ab511c61c0bb880f48c14b7c5405ee393)
Spec: PDPP Core v0.1.0 locked text (27 October 2026), Section 9 (packages/conformance-suite/spec/spec-core.md)
Spec SHA-256: 176e0a2c1fd6a0e8cd5d13185d11172bb2ed315de256b8bf06505ef9b8bd6297
Clause inventory: spec revision v0.1 (the adopted draft)
Target ID, version and endpoint digests: sha256:50ad51e34cf65fa86a4211367ab2a44de36831fd5c56d1f505a7453a48e9fbda, sha256:0af8638a06f64785c6ab520dd21485f2fa426b38c6117bb76ebe80ffcf0e9aa9, sha256:149b79b2f40c0612e764e93f9a8f7caa5dc6355bc86a224bd78befe48c027b37 (roles: resource-server, authorization-server)
Target deployment and adapter fixture identity: unpinned
Run: started 2026-12-08T23:44:25.314Z, finished 2026-12-08T23:44:35.918Z

Technical result: failed MUST finding

## Coverage

Coverage (tested/applicable): 12/86 (14.0%)
Passed/tested: 4/12
Failed: 8

A pass count alone does not describe this run. Read coverage first: a suite that tested a third of applicable requirements and passed all of them is not equivalent to a complete run.

Clause coverage at v0.1: 648/722 MUST-level clauses have at least one case (89.8%), and 34 roll up to pass, out of 792 clauses in force at this revision. The report names sampled passes and the cases that support them.

Requirement coverage counts Section 9 items, which are one-line summaries; clause coverage counts the normative sentences behind them. The second is always the harder number, and changing the spec revision changes its denominator.

10 MUST-level clauses have a check in the separate Source declaration runner. This Core run did not execute those checks.

## Disclaimer

This report records technical evidence for the named target and scope. Status decisions follow the process in GOVERNANCE.md Section 5.

## Legend

| Marker | Meaning |
| --- | --- |
| `PASS` | A pass means every tested example passed. A sampled pass names its examples under Tested on. |
| `ADVISORY` | The target met every MUST the case checks, but did not follow a SHOULD-level recommendation. Not a conformance failure; see Advisories below. |
| `FAIL` | The target demonstrated a violation. |
| `NOT APPLICABLE` | The Core condition that triggers the duty is absent, shown by evidence such as a role manifest or verified metadata. A capability declaration alone never produces it. |
| `NOT VERIFIED` | The duty could not be judged: an input is missing, a registered case did not run, the item has no case, or the clause has an open evidence slot. The detail names the input and who must supply it. |

“Testing cannot guarantee conformance to a specification since it detects errors rather than their absence.” [ISO/IEC 9646-1 / ITU-T X.290](https://www.itu.int/rec/dologin_pub.asp?lang=e&id=T-REC-X.290-199504-I%21%21PDF-E&type=items)

## Coverage by role

| Role | Total | Applicable | Tested | Passed | Failed | Not applicable | Not verified |
| --- | --- | --- | --- | --- | --- | --- | --- |
| resource-server | 33 | 32 | 5 | 2 | 3 | 1 | 27 |
| authorization-server | 57 | 54 | 7 | 2 | 5 | 3 | 47 |

## Failures

Failed MUST clauses: `6.8-1`, `6.8-2`, `6.9-7`, `6.11-15`, `6.11-16`, `6.11-17`, `7.2-1`, `7.2-7`, `7.10-2`, `8.12-16`, `8.12-21`

### Failed MUSTs

### AS-2 (#authorization-privacy)

- Case `AS-2/dotted-nested-field-refused`
  - Assertion: A selection request naming a dotted nested-field selector is refused as invalid\_authorization\_details.
  - Observed HTTP statuses: 201

### AS-11 (#conformance)

A mapped MUST clause for this role failed. See Failed MUST clauses above.

### AS-14 (#ai-training-consent)

- Case `AS-14/reserved-ai-training-permission-refused`
  - Assertion: A detail requesting the reserved AI training processing permission is refused as invalid\_authorization\_details.
  - Observed HTTP statuses: 201

### AS-15 (#grant)

- Case `AS-15/final-approval-artifact-carries-resolved-terms`
  - Assertion: The final approval artifact carries the resolved instance ids, streams, fields, resources, temporal field, since/until, purpose, retention, client identity and grant expiry.
  - Observed HTTP statuses: 200

### AS-27 (#authorization-privacy)

- Case `AS-27/date-time-range-shape`
  - Assertion: Valid full-date bounds reach review. Empty ranges, invalid dates, reversed bounds and wrong bound types are refused.
- Case `AS-27/instant-time-range-shape`
  - Assertion: Date-time ranges compare precise instants across offsets and reject wrong-type, invalid, or reversed bounds.

### RS-1 (#resource-server-interface)

- Case `RS-1/owner-sparse-fields-keep-required-fields`
  - Assertion: An owner-token list read narrowed with fields= still includes the schema-required fields the record carries.
  - Observed HTTP statuses: 200

### RS-7 (#list-records)

- Case `RS-7/paginated-sync-session-anchored-to-one-horizon`
  - Assertion: A write arriving after page 1 of a paginated changes\_since session does not appear in later pages of that session, and is delivered by the next session instead.
  - Observed HTTP statuses: 200, 400

### RS-8 (#list-records)

A mapped MUST clause for this role failed. See Failed MUST clauses above.

### Failed SHOULDs

None.


## Advisories

These cases record SHOULD-level observations. Other cases for the same requirement may fail; those appear under Failures.

No advisory observations in this run.


## Not verified

These requirements have missing case or clause evidence, or a missing input.

| Requirement | Role | Level | Spec anchor |
| --- | --- | --- | --- |
| AS-1 | authorization-server | must | #conformance |
| AS-3 | authorization-server | must | #grant |
| AS-4 | authorization-server | must | #grant |
| AS-5 | authorization-server | must | #selection-request |
| AS-6 | authorization-server | must | #selection-request |
| AS-7 | authorization-server | must | #client-claims |
| AS-8 | authorization-server | must | #revocation |
| AS-9 | authorization-server | must | #token-introspection |
| AS-10 | authorization-server | must | #access-modes |
| AS-12 | authorization-server | must | #views |
| AS-13 | authorization-server | must | #views |
| AS-16 | authorization-server | must | #declaration-acceptance |
| AS-20 | authorization-server | must | #access-modes |
| AS-21 | authorization-server | must | #errors |
| AS-22 | authorization-server | must | #display-text-languages |
| AS-23 | authorization-server | must | #representative-approval |
| AS-25 | authorization-server | must | #conformance |
| AS-26 | authorization-server | must | #conformance |
| AS-28 | authorization-server | must | #conformance |
| AS-30 | authorization-server | must | #request-resolution |
| AS-31 | authorization-server | must | #conformance |
| AS-32 | authorization-server | must | #authorization-result |
| AS-33 | authorization-server | must | #conformance |
| AS-34 | authorization-server | must | #display-language |
| AS-35 | authorization-server | should | #conformance |
| AS-36 | authorization-server | must | #ai-training-consent |
| AS-37 | authorization-server | must | #processing-authority |
| AS-38 | authorization-server | must | #conformance |
| AS-39 | authorization-server | must | #grant-lifecycle |
| AS-40 | authorization-server | must | #conformance |
| AS-41 | authorization-server | must | #ending-paths |
| AS-42 | authorization-server | must | #conformance |
| AS-43 | authorization-server | must | #erasure |
| AS-44 | authorization-server | must | #lifecycle-durability |
| AS-45 | authorization-server | must | #recipient-commitments |
| AS-46 | authorization-server | must | #grant-narrowing |
| AS-47 | authorization-server | must | #lifecycle-recovery |
| AS-48 | authorization-server | must | #conformance |
| AS-49 | authorization-server | must | #conformance |
| AS-50 | authorization-server | must | #conformance |
| AS-51 | authorization-server | must | #conformance |
| AS-52 | authorization-server | must | #authorization-privacy |
| AS-53 | authorization-server | must | #conformance |
| AS-54 | authorization-server | must | #conformance |
| AS-55 | authorization-server | must | #conformance |
| AS-56 | authorization-server | must | #conformance |
| AS-57 | authorization-server | must | #conformance |
| RS-2 | resource-server | must | #resource-server-interface |
| RS-3 | resource-server | must | #token-introspection |
| RS-4 | resource-server | must | #token-introspection |
| RS-5 | resource-server | must | #list-records |
| RS-6 | resource-server | must | #errors |
| RS-9 | resource-server | must | #list-records |
| RS-11 | resource-server | must | #api-versioning |
| RS-12 | resource-server | must | #resource-server-interface |
| RS-14 | resource-server | must | #stream-metadata |
| RS-15 | resource-server | must | #stream-metadata |
| RS-16 | resource-server | must | #protected-resource-metadata |
| RS-17 | resource-server | must | #conformance |
| RS-18 | resource-server | must | #conformance |
| RS-19 | resource-server | must | #conformance |
| RS-20 | resource-server | must | #conformance |
| RS-21 | resource-server | must | #conformance |
| RS-22 | resource-server | must | #conformance |
| RS-23 | resource-server | must | #conformance |
| RS-25 | resource-server | must | #conformance |
| RS-26 | resource-server | must | #conformance |
| RS-27 | resource-server | must | #existing-permissions |
| RS-28 | resource-server | must | #conformance |
| RS-29 | resource-server | must | #conformance |
| RS-30 | resource-server | must | #conformance |
| RS-31 | resource-server | must | #conformance |
| RS-32 | resource-server | must | #conformance |
| RS-33 | resource-server | must | #conformance |

## All requirements

Case evidence summarizes the registered cases. The requirement outcome also includes this role’s mapped MUST clauses.

| Requirement | Role | Level | Case evidence | Outcome | Spec anchor |
| --- | --- | --- | --- | --- | --- |
| AS-1 | authorization-server | must | PASS | NOT VERIFIED | #conformance |
| AS-2 | authorization-server | must | FAIL | FAIL | #authorization-privacy |
| AS-3 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #grant |
| AS-4 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #grant |
| AS-5 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #selection-request |
| AS-6 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #selection-request |
| AS-7 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #client-claims |
| AS-8 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #revocation |
| AS-9 | authorization-server | must | PASS | NOT VERIFIED | #token-introspection |
| AS-10 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #access-modes |
| AS-11 | authorization-server | must | NOT VERIFIED | FAIL | #conformance |
| AS-12 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #views |
| AS-13 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #views |
| AS-14 | authorization-server | must | FAIL | FAIL | #ai-training-consent |
| AS-15 | authorization-server | must | FAIL | FAIL | #grant |
| AS-16 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #declaration-acceptance |
| AS-17 | authorization-server | may | NOT VERIFIED | NOT APPLICABLE — Not used. \`PDPP-Version\` negotiation is a Resource Server requirement and does not version Authorization Server endpoints. | #errors |
| AS-18 | authorization-server | must | NOT APPLICABLE | NOT APPLICABLE | #token-introspection |
| AS-19 | authorization-server | must | PASS | PASS | #conformance |
| AS-20 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #access-modes |
| AS-21 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #errors |
| AS-22 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #display-text-languages |
| AS-23 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #representative-approval |
| AS-24 | authorization-server | must | PASS | PASS | #conformance |
| AS-25 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-26 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-27 | authorization-server | must | FAIL | FAIL | #authorization-privacy |
| AS-28 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-29 | authorization-server | must | NOT APPLICABLE | NOT APPLICABLE | #conformance |
| AS-30 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #request-resolution |
| AS-31 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-32 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #authorization-result |
| AS-33 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-34 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #display-language |
| AS-35 | authorization-server | should | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-36 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #ai-training-consent |
| AS-37 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #processing-authority |
| AS-38 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-39 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #grant-lifecycle |
| AS-40 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-41 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #ending-paths |
| AS-42 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-43 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #erasure |
| AS-44 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #lifecycle-durability |
| AS-45 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #recipient-commitments |
| AS-46 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #grant-narrowing |
| AS-47 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #lifecycle-recovery |
| AS-48 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-49 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-50 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-51 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-52 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #authorization-privacy |
| AS-53 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-54 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-55 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-56 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| AS-57 | authorization-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-1 | resource-server | must | FAIL | FAIL | #resource-server-interface |
| RS-2 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #resource-server-interface |
| RS-3 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #token-introspection |
| RS-4 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #token-introspection |
| RS-5 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #list-records |
| RS-6 | resource-server | must | PASS | NOT VERIFIED | #errors |
| RS-7 | resource-server | must | FAIL | FAIL | #list-records |
| RS-8 | resource-server | must | NOT VERIFIED | FAIL | #list-records |
| RS-9 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #list-records |
| RS-10 | resource-server | must | PASS | PASS | #list-records |
| RS-11 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #api-versioning |
| RS-12 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #resource-server-interface |
| RS-13 | resource-server | should | PASS | PASS | #resource-server-interface |
| RS-14 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #stream-metadata |
| RS-15 | resource-server | must | PASS | NOT VERIFIED | #stream-metadata |
| RS-16 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #protected-resource-metadata |
| RS-17 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-18 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-19 | resource-server | must | PASS | NOT VERIFIED | #conformance |
| RS-20 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-21 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-22 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-23 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-24 | resource-server | must | NOT APPLICABLE | NOT APPLICABLE | #conformance |
| RS-25 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-26 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-27 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #existing-permissions |
| RS-28 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-29 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-30 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-31 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-32 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |
| RS-33 | resource-server | must | NOT VERIFIED | NOT VERIFIED | #conformance |

## Clause coverage

Each item lists its mapped normative clauses, the evidence gaps for MUSTs with no cases, and any registered cases missing from the run. See `requirements.json` for each clause’s result by role.

Full inventory at this revision: `docs/reference/conformance-normative-matrix.md`.

### AS-1 (NOT VERIFIED)

Clauses: `6.0-1`, `10.3-2`

Uncovered MUST clauses:

- `6.0-1`: Covers an unsupported detail and an invalid Core detail. Use the defining profile's public validation vectors for each other supported detail type.

### AS-2 (FAIL)

Clauses: `5.3-7`, `6.11-3`, `6.11-14`, `6.11-19`, `6.11-20`, `6.12-1`, `6.12-2`, `6.12-3`, `6.12-4`, `6.12-5`, `6.12-6`, `6.12-7`, `6.12-8`, `6.12-9`, `6.12-10`, `6.12-11`, `6.12-12`, `6.12-13`, `6.12-14`, `6.12-15`, `6.12-16`, `6.12-17`, `6.12-18`, `6.12-19`, `6.12-20`, `6.12-21`, `6.12-22`, `6.12-23`, `6.12-24`, `6.12-25`, `6.12-26`, `6.12-27`, `6.12-28`, `6.12-29`, `6.12-30`, `6.12-31`, `6.12-32`, `6.12-33`, `6.12-34`, `6.17-1`

Uncovered MUST clauses:

- `5.3-7`: Checks public temporal capability, including a stream that declares only cursor_field. Other selection parameters and private declaration eligibility are unobserved here.
- `6.11-3`: Confirms rejection and binding error with a declared view. The capture requires an independently available view fixture and does not exercise an AS that supports no views.
- `6.11-14`: Checks public temporal capability, including a stream that declares only cursor_field. An otherwise valid request against a privately accepted declaration must defer to owner review and may not be rejected publicly for this reason.
- `6.11-20`: Covers an explicit stream request. Submit an independently accepted declaration with the preset row changed to omit both fields and view, then retain the declaration rejection.
- `6.12-1`: Covers matched interactive, PAR and OIDC prompt=none captures when supplied. Other deployed entry points, raw wire size and systematic timing remain unverified.
- `6.12-2`: Checks authority-verification order in one ordinary completed approval. Other authority decisions and representative capacities need separate captures.
- `6.12-3`: Requires independently public source capabilities. The unmapped AS-2/declared-field-accepted case is a positive staging control. Private eligibility and other public invalidities are unobserved.
- `6.12-4`: Compares every response to a registered and an unregistered synthetic callback at each reported entry point. Entry points the deployment does not report are unobserved.
- `6.12-5`: Captures when an owner-only diagnostic appears for one synthetic flow. Review the ordered validation and authentication traces to establish when the target actually read protected state.
- `6.12-6`: Captures when an owner-only diagnostic appears for one synthetic flow. Review the ordered validation and authentication traces to establish when the target actually read protected state.
- `6.12-7`: Covers a synthetic unavailable instance. Repeat with an unavailable source and a privately accepted declaration whose stream capability does not match the valid request.
- `6.12-8`: Covers a synthetic unavailable instance. Repeat with an unavailable source and a privately accepted declaration whose stream capability does not match the valid request.
- `6.12-9`: Traces an early public capability decision while connection eligibility changes. Other public capabilities and private states remain unobserved.
- `6.12-10`: Checks the public decision and its dependencies in two private eligibility states. Other response paths remain unobserved.
- `6.12-11`: Compares the trust record and outbound retrieval audit before and after one request naming an unaccepted synthetic source. Other request members that could name an authority are unobserved.
- `6.12-12`: Exercises a changed instance on one stream and compares a matching eligible control. Repeat for omitted handles, every supported entry point and unavailable sources.
- `6.12-13`: Exercises a changed instance on one stream and compares a matching eligible control. Repeat for omitted handles, every supported entry point and unavailable sources.
- `6.12-14`: Covers client issuance with selected required-stream and minimum failures. Correlate persisted grant writes and credential issuance to the recorded checks to verify ordering and absence of temporary authority.
- `6.12-15`: Covers the observed owner-only diagnostic and matched interactive refusal. Repeat for every supported cause and examine optional authorization to disclose.
- `6.12-16`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-17`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-18`: Observes one interactive eligibility denial. Representative, pushed, noninteractive and stale eligibility variants are unverified.
- `6.12-19`: Tests synthetic inventory markers in one initial OAuth result. Add distinct unapproved-source, stream and instance markers to each supported initial, refresh and companion result channel.
- `6.12-20`: Covers a successful initial Core result after declining a stream. Refresh, companion grants and non-token result channels need separate captures.
- `6.12-21`: Observes one interactive eligibility denial. Representative, pushed, noninteractive and stale eligibility variants are unverified.
- `6.12-22`: Covers three specified entry-point forms. Inventory every other supported entry point and attach the synthetic owner and client traces or record it as unverified.
- `6.12-23`: The receipt discloses no owner outcome. Correlate a normal pushed request with the later owner authentication and resolution trace to verify when the target read protected state.
- `6.12-24`: Checks equivalence and no OAuth authorization outcome in two ordinary accepted receipts. Inspect additional response fields and any claimed owner eligibility semantics in the deployed binding.
- `6.12-25`: Covers the valid public PAR receipt, with no owner-interaction error. Separately compare publicly invalid synthetic requests with the binding's documented error responses.
- `6.12-26`: Covers missing interaction in OIDC prompt=none, with an independently captured authenticated owner control. Other supported noninteractive bindings require their own captures.
- `6.12-27`: Compares status, body, callback, headers and transaction observations across two normal OIDC fixture eligibility states.
- `6.12-28`: Compares one OIDC login_hint without an owner session with an authenticated owner control. Repeat for other identity hints and supported bindings.
- `6.12-29`: Compares observable status, headers, redirect, captured body and transaction state when all three captures are supplied. Other entry points, raw wire size and systematic timing remain unverified.
- `6.12-30`: Methodology review only. A reviewer assesses the deployment's independent timing measurement on isolated synthetic flows: matched variants, randomized order, clock and sample method, response boundaries, detection limit and measured paths. The finding states an explicit outcome and its partial scope. A few samples never establish that no timing difference exists.
- `6.12-31`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-32`: The existing fixture captures owner and client responses. Capture the first owner-specific resolution event and the earlier authorization boundary from a correlated execution trace.
- `6.12-33`: An ineligibility result is observed during ordinary review. Change eligibility after the final review has been staged and capture the same ordering in the replacement flow.
- `6.12-34`: Compare the tested eligibility denial and owner decline, including the private explanation. Repeat with a stale explicit handle and inspect each client-visible result.

### AS-3 (NOT VERIFIED)

Clauses: `6.3-3`, `7.1-1`, `7.2-2`, `7.2-16`, `7.2-18`, `8.3-9`, `10.3-1`

Uncovered MUST clauses:

- `7.2-16`: The AS case searches the issued grant for the claim text. The RS case compares a field-narrowed list read, and a read naming an omitted field that a claim also names, with and without claims. Other enforcement terms (time window, resources, instances) and bound display text are unobserved.
- `7.2-18`: The normative StreamGrant name row supplies this rule. Checks grants observed for one unnarrowed wildcard selection. Other selection and issuance paths are unobserved.
- `8.3-9`: Checks initial separated Core issuance and the same grant after an independent declaration change. Other bindings, optional or empty scope fixture variants, and co-located enforcement remain separate.
- `10.3-1`: Operator-held archived audit records show one controlled change to one synthetic stored grant. They include an original and an independently authorized wider grant as controls, and a separate decision for each role. The design of integrity protection at every storage and transport boundary remains an explicit review finding, because Core prescribes no signature or encoding and one trial cannot show the other boundaries. A passing trial supplies partial evidence. A corrupted grant that is accepted without widening access, or records missing any control, are unverified.

### AS-4 (NOT VERIFIED)

Clauses: `6.11-19`, `7.2-6`

Uncovered MUST clauses:

- `7.2-6`: Checks resolution of one omitted, uniquely eligible handle before approval. Exercise multiple eligible handles, explicit owner choice and a resources request separately.

### AS-5 (NOT VERIFIED)

Clauses: `6.11-3`, `6.11-20`, `6.11-22`

Uncovered MUST clauses:

- `6.11-3`: Confirms rejection and binding error with a declared view. The capture requires an independently available view fixture and does not exercise an AS that supports no views.
- `6.11-20`: Covers an explicit stream request. Submit an independently accepted declaration with the preset row changed to omit both fields and view, then retain the declaration rejection.

### AS-6 (NOT VERIFIED)

Clauses: `6.6-2`, `A.0-1`

Uncovered MUST clauses:

- `6.6-2`: Uses a complete detail and compares it with the same request missing purpose_description. Local-policy refusals may leave acceptance unverified. Consent display is unobserved.
- `A.0-1`: Uses a complete detail and compares it with the same request missing purpose_description. Local-policy refusals may leave acceptance unverified. Consent display is unobserved.

### AS-7 (NOT VERIFIED)

Clauses: `5.4-2`, `5.4-3`, `5.6-7`, `5.10-7`, `6.1-1`, `6.1-2`, `6.1-4`, `6.1-5`, `6.1-6`, `6.1-7`, `6.1-9`, `6.1-10`, `6.1-11`, `6.1-12`, `6.2-2`, `6.3-1`, `6.4-1`, `6.6-3`, `7.2-10`

Uncovered MUST clauses:

- `5.6-7`: Checks declared meanings for an owner-entered date and a source-recorded event instant, plus controlled source-date wording when the date has no declared meaning. Equivalent or localized wording still needs review.
- `5.10-7`: Machine half only: compares visible text and structure of a declaration label holding ordinary text with literal delimiters and entity-looking aliases against a plain-text control, in each sink the fixture reports. Human review of the output construction and of every sink remains required.
- `6.1-5`: Exercises requester names from registration, validated binding, inline metadata and the fallback, plus software statements when configured. Other metadata members and trust registries remain unobserved.
- `6.1-6`: Checks displayed name and identifier fallback on one consent surface.
- `6.1-9`: Observes the active and absent local registry signal on one review. Other trust signals and the distinction as perceived by owners need separate evidence.
- `6.1-10`: Where domain verification is displayed, compare the stated domain in the requester row with the verified domain in the synthetic verification record.
- `6.1-11`: Compares renderer snapshots for an unverified client with no asset approval, an approved proxied copy and a verified client. The monogram is advisory. Other rendering surfaces and browser requests are unobserved.
- `6.3-1`: Checks actual attribution and captured presentation treatment for one claim. Human review assesses how distinctly the consent surface communicates the difference.
- `6.4-1`: Compares the client claim with a field limit, purpose and source description. Clarity and distinctions among the remaining categories require review.
- `6.6-3`: Checks transmitted text and the custom-purpose description on final review. Human review determines whether the wording is understandable.
- `7.2-10`: Checks the exact submitted commitments and requesting client in the staged artifact, including the digest where the wire format defines one. Rendered presentation, approval mutation, and retained consent evidence require independent observations.

### AS-8 (NOT VERIFIED)

Clauses: `2.2-3`, `10.2-2`, `10.2-8`, `10.8-12`

Uncovered MUST clauses:

- `2.2-3`: Operator-held records show one signed access token, its single revocation and one same-path read before and after it, with a same-scope control. They do not cover other token or signing types, grant-level revocation, refresh tokens or other paths. A deployment with no self-contained tokens, or records that miss any control, earns no credit. The AS case reads only AS records. The RS case reads RS records and uses AS records for timing.
- `10.2-2`: Operator-held records show one signed access token, its single revocation and one same-path read before and after it, with a same-scope control. They do not cover other token or signing types, grant-level revocation, refresh tokens or other paths. A deployment with no self-contained tokens, or records that miss any control, earns no credit. The AS case reads only AS records. The RS case reads RS records and uses AS records for timing.
- `10.2-8`: The ordinary single-use-only exchange checks refresh ineligibility. Family-wide inactive introspection still requires evidence for every linked bearer.

### AS-9 (NOT VERIFIED)

Clauses: `8.3-22`, `10.2-4`, `10.2-5`

Uncovered MUST clauses:

- `8.3-22`: Checks the required Core client and owner context for ordinary separated responses. Other token configurations and the full RFC 7662 field contract require separate evidence.
- `10.2-4`: Family linkage is tested through reuse revocation; the `expires_in`/`exp` derivation and omission rules are not, and would need a target that can issue a non-expiring access token.

### AS-10 (NOT VERIFIED)

Clauses: `7.8-1`, `7.8-3`, `7.8-4`

Uncovered MUST clauses:

- `7.8-3`: The first Core token becomes inactive and cannot read at the deadline. Other bearers in companion bindings that permit successors require separate observations.
- `7.8-4`: Tests a second issuance decision outside the refresh family when the adapter reaches that path. Successor tokens and read-window behavior are unobserved here.

### AS-11 (FAIL)

Clauses: `4.6-7`, `4.6-8`, `7.1-1`, `7.2-1`

Uncovered MUST clauses:

- `4.6-7`: The RS case checks compound record id values and one encoded path round trip. The AS case issues a canonical compound resource entry that holds a literal percent escape and requires the issued grant to keep it unchanged, not decoded. Other escapes, private declarations and the AS handling of response record ids remain unobserved.
- `4.6-8`: Checks public compound-key admission against a valid canonical grant and five noncanonical spellings: extra whitespace, a numeric component, an escape the canonical serialization would not write, a percent-encoded entry and a bare component. The selection fixture has no private compound-key declaration, so the same refusals for a private declaration remain unobserved.
- `7.2-1`: Validates the issued allowlist shape, uniqueness, required-field containment and one nested selector. Whether every authorized field is a declared top-level name is unobserved.

### AS-12 (NOT VERIFIED)

Clauses: `5.8-2`

Every MUST-level clause under this item has at least one case.

### AS-13 (NOT VERIFIED)

Clauses: `5.3-4`, `5.8-3`

Uncovered MUST clauses:

- `5.8-3`: Recorded as MUST-equivalent because Section 9 AS item 13 states it as one; the spec's own sentence here carries no RFC 2119 keyword, so the binding level is the conformance list's rather than this subsection's. The covering case exercises the field-widening half against a target whose view evolves after issuance; the re-consent half binds a consent flow the suite cannot drive.

### AS-14 (FAIL)

Clauses: `6.8-1`, `6.8-2`, `6.8-3`, `6.9-7`

Uncovered MUST clauses:

- `6.8-1`: The duplicate control uses an unregistered URI. Distinguishing duplicate detection from unsupported-value rejection requires a registered and advertised permission.
- `6.8-2`: The OAuth/RAR controls exercise malformed, unknown and reserved permission values. Mixed supported and unsupported values require a registered and advertised permission.
- `6.8-3`: Discovery compares the received metadata with the independently registered identifiers. Issuance and implementation of the complete defining contract require separate evidence.
- `6.9-7`: Exercises public metadata and one ordinary selection binding while the permission remains reserved. Other authorization entry points are unobserved.

### AS-15 (FAIL)

Clauses: `6.3-2`, `7.2-6`, `7.2-7`, `7.2-10`, `7.2-15`, `7.2-16`, `7.2-17`

Uncovered MUST clauses:

- `6.3-2`: Checks the exact submitted commitments and requesting client in the staged artifact, including the digest where the wire format defines one. Rendered presentation, approval mutation, and retained consent evidence require independent observations.
- `7.2-6`: Checks resolution of one omitted, uniquely eligible handle before approval. Exercise multiple eligible handles, explicit owner choice and a resources request separately.
- `7.2-7`: Checks the required fields, configured grant expiry, and exact date-time bounds with controlled inclusive and exclusive wording. Explicit resources on a bounded stream, processing permissions, and other artifact wording need separate evidence.
- `7.2-10`: Checks the exact submitted commitments and requesting client in the staged artifact, including the digest where the wire format defines one. Rendered presentation, approval mutation, and retained consent evidence require independent observations.
- `7.2-16`: The AS case searches the issued grant for the claim text. The RS case compares a field-narrowed list read, and a read naming an omitted field that a claim also names, with and without claims. Other enforcement terms (time window, resources, instances) and bound display text are unobserved.
- `7.2-17`: The case rejects approval of a revision the AS never issued. It never makes a previously valid revision stale, nor changes instance eligibility after review, so the stale-after-change obligation is not exercised. Missing case: approve a revision after eligibility changes.

### AS-16 (NOT VERIFIED)

Clauses: `5.3-1`, `5.10-2`, `5.10-3`, `5.10-4`, `5.10-5`, `5.10-6`, `5.10-7`, `5.10-9`, `10.1-1`

Uncovered MUST clauses:

- `5.3-1`: What the AS treated as authenticated is an internal trust decision; from outside, an accepted and a rejected declaration differ only by whether consent proceeded, which does not discriminate this clause.
- `5.10-3`: Restates 5.3-1 as an acceptance obligation; what the AS relied on internally is not observable from a request outcome.
- `5.10-5`: Reads the AS's own retrieval audit for three synthetic pointers on a reserved host: URL scheme, credential headers, a policy decision before each connection, failure on an outside redirect and no remote schema retrieval. TLS validation and the connection-bound address check beyond the audit record are unobserved.
- `5.10-6`: Compares each audited hop's recorded policy decision, its allowed addresses and the connection address and order, including later hops. It trusts the deployment's audit; it does not independently observe the socket.
- `5.10-7`: Machine half only: compares visible text and structure of a declaration label holding ordinary text with literal delimiters and entity-looking aliases against a plain-text control, in each sink the fixture reports. Human review of the output construction and of every sink remains required.
- `5.10-9`: The RS case checks the client metadata projection. The AS cases keep an issued grant fixed after a view gains a field and after a declaration changes its required-field floor, read through introspection and refresh. Other current declaration capabilities (new fields, streams, instances, time fields) remain unobserved.

### AS-17 (NOT APPLICABLE)

No clause in sections 4-8 or 10 maps to this item.

### AS-18 (NOT APPLICABLE)

Clauses: `2.2-1`, `8.3-1`, `8.3-8`, `9.1-18`, `10.2-1`

Uncovered MUST clauses:

- `2.2-1`: Checks the complete call trace for one normal uncached separated record read. Other operations, cache reuse and grant or RS identities still need deployment evidence.
- `8.3-1`: Checks the complete call trace for one normal uncached separated record read. Other operations, cache reuse and grant or RS identities still need deployment evidence.
- `8.3-8`: Checks the complete call trace for one normal uncached separated record read. Other operations, cache reuse and grant or RS identities still need deployment evidence.
- `9.1-18`: Checks unauthenticated refusal and the initial Core client context in one authenticated response. Other credential types and client-facing surfaces are unobserved here.
- `10.2-1`: The captured separated read demonstrates enforcement of one frozen authorization fact. RS authentication and a complete per-request AS trace to rule out a second lookup remain unobserved.

### AS-19 (PASS)

Clauses: `10.2-6`

Every MUST-level clause under this item has at least one case.

### AS-20 (NOT VERIFIED)

Clauses: `7.21-6`, `10.2-4`, `10.2-7`, `10.2-8`

Uncovered MUST clauses:

- `7.21-6`: Expired and revoked access tokens and a superseded refresh token are exercised. Other token/proof binding variants remain unverified.
- `10.2-4`: Family linkage is tested through reuse revocation; the `expires_in`/`exp` derivation and omission rules are not, and would need a target that can issue a non-expiring access token.
- `10.2-7`: Rotation and replay revocation are tested. That refresh issuance and family revocation are serialized is an internal ordering property that no black-box case can observe.
- `10.2-8`: The ordinary single-use-only exchange checks refresh ineligibility. Family-wide inactive introspection still requires evidence for every linked bearer.

### AS-21 (NOT VERIFIED)

Clauses: `7.7-3`, `10.2-9`

Uncovered MUST clauses:

- `7.7-3`: The AS reader is exercised with known valid records and three unsupported examples. The RS cases present an unsupported grant schema version, an unrecognized authorization detail type and missing, conflicting or unknown instance bindings, and require a refusal before any read. They judge the RS enforcement context, not a persisted store, so an independently deployed RS reader of persisted state needs its own deployment evidence. Explicit migrations and other stored shapes are unobserved.
- `10.2-9`: The upgrade exercises one bearer per ordinary family. Package-bound credentials and families with additional bearers require their own persisted-linkage evidence.

### AS-22 (NOT VERIFIED)

Clauses: `4.2-3`, `5.5-1`, `5.5-2`, `5.5-3`, `5.5-4`, `5.5-5`, `5.5-6`, `5.5-7`, `6.7-1`, `6.7-2`

Uncovered MUST clauses:

- `5.5-4`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `5.5-5`: Observes the language attributed to one plain declaration label on final review. Other members and surfaces remain unobserved.
- `6.7-1`: Observes the client selection, redeemed grant and subsequent record read for connector provenance. The AS case sends a selection with no source.kind and compares the issued grant's source.kind with the retained declaration's kind, read apart from any grant. The kind in retained consent evidence, introspection and a client-asserted kind in a request remain unobserved.

### AS-23 (NOT VERIFIED)

Clauses: `7.5-1`

Uncovered MUST clauses:

- `7.5-1`: Reads one ordinary approval and one unauthorized attempt from the AS's own records. How the deployment establishes authority, each narrower-purpose or narrower-scope variant, agreement among several grantors, approval-surface wording that differs from the policy's labels, and later authority checks on reads or grant management need review against the deployment's authority policy.

### AS-24 (PASS)

Clauses: `7.0-1`

Every MUST-level clause under this item has at least one case.

### AS-25 (NOT VERIFIED)

Clauses: `7.15-3`, `7.18-30`, `7.21-2`, `10.8-1`, `10.8-2`, `10.8-3`, `10.8-5`, `10.8-7`, `10.8-8`

Uncovered MUST clauses:

- `10.8-1`: Current and superseded refresh tokens are exercised over one grant. Other access tokens, multi-grant refresh families and scope variants remain unverified.

### AS-26 (NOT VERIFIED)

Clauses: `10.8-4`

Every MUST-level clause under this item has at least one case.

### AS-27 (FAIL)

Clauses: `5.3-6`, `5.6-3`, `6.12-1`, `6.12-2`, `6.12-3`, `6.12-4`, `6.12-5`, `6.12-6`, `6.12-7`, `6.12-8`, `6.12-9`, `6.12-10`, `6.12-11`, `6.12-12`, `6.12-13`, `6.12-14`, `6.12-15`, `6.12-16`, `6.12-17`, `6.12-18`, `6.12-19`, `6.12-20`, `6.12-21`, `6.12-22`, `6.12-23`, `6.12-24`, `6.12-25`, `6.12-26`, `6.12-27`, `6.12-28`, `6.12-29`, `6.12-30`, `6.12-31`, `6.12-32`, `6.12-33`, `6.12-34`

Uncovered MUST clauses:

- `5.6-3`: Covers undeclared and nested fields, absent format and format time, and numeric types with a date annotation. Accepts nullable date and date-time controls. Type and format interactions through schema applicators are unobserved.
- `6.12-1`: Covers matched interactive, PAR and OIDC prompt=none captures when supplied. Other deployed entry points, raw wire size and systematic timing remain unverified.
- `6.12-2`: Checks authority-verification order in one ordinary completed approval. Other authority decisions and representative capacities need separate captures.
- `6.12-3`: Requires independently public source capabilities. The unmapped AS-2/declared-field-accepted case is a positive staging control. Private eligibility and other public invalidities are unobserved.
- `6.12-4`: Compares every response to a registered and an unregistered synthetic callback at each reported entry point. Entry points the deployment does not report are unobserved.
- `6.12-5`: Captures when an owner-only diagnostic appears for one synthetic flow. Review the ordered validation and authentication traces to establish when the target actually read protected state.
- `6.12-6`: Captures when an owner-only diagnostic appears for one synthetic flow. Review the ordered validation and authentication traces to establish when the target actually read protected state.
- `6.12-7`: Covers a synthetic unavailable instance. Repeat with an unavailable source and a privately accepted declaration whose stream capability does not match the valid request.
- `6.12-8`: Covers a synthetic unavailable instance. Repeat with an unavailable source and a privately accepted declaration whose stream capability does not match the valid request.
- `6.12-9`: Traces an early public capability decision while connection eligibility changes. Other public capabilities and private states remain unobserved.
- `6.12-10`: Checks the public decision and its dependencies in two private eligibility states. Other response paths remain unobserved.
- `6.12-11`: Compares the trust record and outbound retrieval audit before and after one request naming an unaccepted synthetic source. Other request members that could name an authority are unobserved.
- `6.12-12`: Exercises a changed instance on one stream and compares a matching eligible control. Repeat for omitted handles, every supported entry point and unavailable sources.
- `6.12-13`: Exercises a changed instance on one stream and compares a matching eligible control. Repeat for omitted handles, every supported entry point and unavailable sources.
- `6.12-14`: Covers client issuance with selected required-stream and minimum failures. Correlate persisted grant writes and credential issuance to the recorded checks to verify ordering and absence of temporary authority.
- `6.12-15`: Covers the observed owner-only diagnostic and matched interactive refusal. Repeat for every supported cause and examine optional authorization to disclose.
- `6.12-16`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-17`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-18`: Observes one interactive eligibility denial. Representative, pushed, noninteractive and stale eligibility variants are unverified.
- `6.12-19`: Tests synthetic inventory markers in one initial OAuth result. Add distinct unapproved-source, stream and instance markers to each supported initial, refresh and companion result channel.
- `6.12-20`: Covers a successful initial Core result after declining a stream. Refresh, companion grants and non-token result channels need separate captures.
- `6.12-21`: Observes one interactive eligibility denial. Representative, pushed, noninteractive and stale eligibility variants are unverified.
- `6.12-22`: Covers three specified entry-point forms. Inventory every other supported entry point and attach the synthetic owner and client traces or record it as unverified.
- `6.12-23`: The receipt discloses no owner outcome. Correlate a normal pushed request with the later owner authentication and resolution trace to verify when the target read protected state.
- `6.12-24`: Checks equivalence and no OAuth authorization outcome in two ordinary accepted receipts. Inspect additional response fields and any claimed owner eligibility semantics in the deployed binding.
- `6.12-25`: Covers the valid public PAR receipt, with no owner-interaction error. Separately compare publicly invalid synthetic requests with the binding's documented error responses.
- `6.12-26`: Covers missing interaction in OIDC prompt=none, with an independently captured authenticated owner control. Other supported noninteractive bindings require their own captures.
- `6.12-27`: Compares status, body, callback, headers and transaction observations across two normal OIDC fixture eligibility states.
- `6.12-28`: Compares one OIDC login_hint without an owner session with an authenticated owner control. Repeat for other identity hints and supported bindings.
- `6.12-29`: Compares observable status, headers, redirect, captured body and transaction state when all three captures are supplied. Other entry points, raw wire size and systematic timing remain unverified.
- `6.12-30`: Methodology review only. A reviewer assesses the deployment's independent timing measurement on isolated synthetic flows: matched variants, randomized order, clock and sample method, response boundaries, detection limit and measured paths. The finding states an explicit outcome and its partial scope. A few samples never establish that no timing difference exists.
- `6.12-31`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-32`: The existing fixture captures owner and client responses. Capture the first owner-specific resolution event and the earlier authorization boundary from a correlated execution trace.
- `6.12-33`: An ineligibility result is observed during ordinary review. Change eligibility after the final review has been staged and capture the same ordering in the replacement flow.
- `6.12-34`: Compare the tested eligibility denial and owner decline, including the private explanation. Repeat with a stale explicit handle and inspect each client-visible result.

### AS-28 (NOT VERIFIED)

Clauses: `5.6-5`, `5.6-6`, `5.6-8`, `5.6-10`, `5.6-11`, `5.6-12`

Uncovered MUST clauses:

- `5.6-5`: Checks one whole-period date window for the exact inclusive start, exclusive end, matched day, and wider contents. Alternative language and other period shapes need review.
- `5.6-6`: The captured period review detects controlled claims that all contents are inside the dates. Other presentations and equivalent language need review.
- `5.6-10`: Checks a fixed start and inclusion of future arrivals on a captured since-only date window. Other valid wording needs review.
- `5.6-11`: The captured since-only review detects a controlled rolling-window claim. Other presentations and equivalent language need review.
- `5.6-12`: Checks bounded and since-only date reviews describing changed record dates. Other temporal formats and alternate language need review.

### AS-29 (NOT APPLICABLE)

Clauses: `7.4-1`

Uncovered MUST clauses:

- `7.4-1`: Checks repeated consent and two independent sectors for one synthetic subject and instance scope. Grantor IDs, reassignment to other subjects, and all response channels remain unobserved.

### AS-30 (NOT VERIFIED)

Clauses: `6.13-1`, `6.13-2`, `6.13-3`, `6.14-1`, `6.14-2`, `6.14-3`, `6.14-4`, `6.14-5`, `6.14-6`, `6.14-7`, `6.14-8`, `6.14-9`, `6.15-1`, `6.15-2`, `6.15-3`, `6.15-4`, `6.15-5`, `6.15-6`, `6.15-7`, `6.15-8`, `6.15-9`, `6.15-10`, `6.15-11`, `6.15-12`, `6.15-13`, `6.15-14`, `6.15-16`, `6.15-17`, `6.15-18`, `6.15-19`, `6.16-1`, `6.16-2`, `6.16-3`, `6.16-4`, `6.16-5`, `6.16-6`, `6.16-7`, `6.16-8`, `6.16-9`, `6.16-10`, `6.16-11`, `6.16-12`, `6.16-13`, `6.16-14`, `6.16-15`, `6.16-16`, `6.16-17`, `6.16-18`, `6.16-19`, `6.16-20`

Uncovered MUST clauses:

- `6.13-1`: The cases observe explicit field and stream wildcard expansion in review. Preset expansion, instance and resource resolution and the timing of owner choices are unobserved.
- `6.13-2`: Exercises explicit stream, temporal, purpose and retention constraints for a normal synthetic client. Preset, view, representative, and processing-permission outcomes are separate variants.
- `6.13-3`: Exercises explicit stream, temporal, purpose and retention constraints for a normal synthetic client. Preset, view, representative, and processing-permission outcomes are separate variants.
- `6.14-1`: Tests the effective ceiling before and after narrowing. Review the operation order showing expansion and floor inclusion before choices and minimum checks.
- `6.14-2`: Checks the exact narrowed fields, time bounds and sole eligible handle. Exercise multi-instance and resource narrowing, views and wildcards in separate fixtures.
- `6.14-3`: Checks the exact narrowed fields, time bounds and sole eligible handle. Exercise multi-instance and resource narrowing, views and wildcards in separate fixtures.
- `6.14-4`: Checks that a schema-required field does not make its stream compulsory. Other required property and client minimum combinations need separate evidence.
- `6.14-7`: Checks no fields, streams, instance, source or resources are substituted in the issued example. Repeat with explicit instance and resource lists.
- `6.14-8`: Checks explicit scope and commitments, including removal of a declined stream between the choices and final review. Presets, views, representatives, and processing permissions need separate evidence.
- `6.14-9`: Checks controlled English labels for an optional stream whose schema has a required field. Inspect alternative wording, implicit choices, localized review, and other consent layouts.
- `6.15-4`: Covers one field minimum and a finite date window. Repeat for unbounded requests, fractional instant windows, and multi-stream choices.
- `6.15-5`: Distinguishes the authorized client's named minimum from the retained schema floor in one resolved row. Repeat with no explicit minimum and inspect the recorded minimum inputs.
- `6.15-7`: Exercises date minimum errors against a retained date consent_time_field, including a date-time range and date-time minimum on it, which only the declaration makes wrong, beside a valid date-bounded request. Under per-owner declaration acceptance that variant fails only on a client-visible refusal beside its accepted control or a grant issued in review; otherwise it is Not verified, because the suite does not establish the privacy equivalence of Core 1216, 1228 and 1232. A stream with no consent_time_field is a different duty (6.15-9). Run the corresponding date-time minimum grammar and private declaration capability variants separately.
- `6.15-9`: Exercises date minimum errors and an untimed stream. Run the corresponding date-time minimum grammar and private declaration capability variants separately.
- `6.15-10`: Covers one field minimum and a finite date window. Repeat for unbounded requests, fractional instant windows, and multi-stream choices.
- `6.15-13`: Compares OAuth error descriptions with four private fixture identifiers. Indirect descriptions of existence still need review.
- `6.15-17`: Covers public minimum syntax and separate authenticated ineligibility. Use a privately accepted declaration whose minimum cannot be met to observe this combined path.
- `6.15-18`: The tested empty stream still issues the allowed minimum. Review the decision trace for independence from collection status and completeness, and compare those fixture states separately.
- `6.15-19`: Checks a matched exact approval and refusal one nanosecond inside either bound of a required stream. Other date-time forms, calendar windows and optional minima remain unobserved. Verify lexical preservation with an independent read of the retained minimum.
- `6.16-1`: Exercises a proposed retention change for which the recipient supplies no acceptance. Repeat for a purpose change, capability-only advertisement, standing terms, and successful acceptance before revised review.
- `6.16-2`: Uses recipient terms from the current request and observes final review. Repeat with independently authorized, versioned standing terms and conflicting request terms.
- `6.16-3`: Reads the terms identity and version retained for one approved selection. Other acceptance and persistence paths need separate captures.
- `6.16-4`: Exercises a proposed retention change for which the recipient supplies no acceptance. Repeat for a purpose change, capability-only advertisement, standing terms, and successful acceptance before revised review.
- `6.16-5`: Exercises a proposed retention change for which the recipient supplies no acceptance. Repeat for a purpose change, capability-only advertisement, standing terms, and successful acceptance before revised review.
- `6.16-6`: Observes refusal or the Core constraints rendered for one synthetic owner condition. Other conditions and representations remain unobserved.
- `6.16-7`: For each supported companion that adds recipient terms, trace a synthetic term from its documented representation through recipient acceptance, final review, and the resulting grant or evidence.
- `6.16-8`: Checks continuous access on data narrowing. Repeat with single_use and the same client, policy and data changes.
- `6.16-9`: The mapped case reads the actual final review for a synthetic explicit purpose. Exercise a resolved standing purpose and the Appendix A presentation path separately.
- `6.16-11`: The mapped case reads the actual final review for one explicit retention term. Exercise versioned standing retention and both expiry actions separately.
- `6.16-13`: Compares one configured expiry with the final review, approval artifact, revision, retained consent, and issued grant. Other expiry policies need separate evidence.
- `6.16-15`: Checks the initial final review for the restriction using the deployer's tested wording in one language. Other wording and languages go to human review.
- `6.16-16`: Checks whether tested wording in the initial final review conveys both the independent-recipient restriction and processing on the client's behalf. Other wording and languages go to human review.
- `6.16-17`: Checks full tested statements in the initial review and any locally captured explanation in one language. Review untested wording, other languages and uncaptured explanations by hand.
- `6.16-18`: Compares tested held-data wording across the initial review and any explanation opened locally before approval. The captured retention terms determine which statements apply. Human review covers unobserved terms, facets that depend on uncaptured explanations, alternate wording and languages, deletion controls whose availability is unknown, and grants with processing permissions.
- `6.16-19`: Covers client issuance with selected required-stream and minimum failures. Correlate persisted grant writes and credential issuance to the recorded checks to verify ordering and absence of temporary authority.
- `6.16-20`: Checks issuance history for a field later removed by its owner. Other temporary scope expansion needs separate evidence.

### AS-31 (NOT VERIFIED)

Clauses: `6.16-2`, `7.24-2`, `7.24-3`

Uncovered MUST clauses:

- `6.16-2`: Uses recipient terms from the current request and observes final review. Repeat with independently authorized, versioned standing terms and conflicting request terms.
- `7.24-2`: A valid positive whole-day duration is accepted and representative invalid forms are refused at authorization. Any normalized value retained in the issued grant is outside this request case.

### AS-32 (NOT VERIFIED)

Clauses: `7.2-5`, `7.3-1`, `7.3-2`, `7.3-3`, `7.3-4`, `7.3-5`, `7.3-7`, `7.3-9`, `7.3-10`, `7.3-11`, `7.3-12`, `7.3-13`, `7.3-14`, `8.3-9`

Uncovered MUST clauses:

- `7.2-5`: Checks initial separated Core issuance and the same grant after an independent declaration change. Other bindings, optional or empty scope fixture variants, and co-located enforcement remain separate.
- `7.3-1`: Counts complete results on Core code issuance, ordinary refresh and a two-child companion package. Other supported issuance and companion paths remain unobserved. The wildcard trial also counts the result for a single wildcard field selection.
- `7.3-2`: Checks the grant shape and complete comparison with observed issued grant facts across refresh and a companion package. Profile-defined terms and other supported issuance paths remain unobserved. The wildcard trial compares fields with the unnarrowed owner review.
- `7.3-3`: Rejects observed lossy summaries or changed grants in ordinary refresh and companion issuance. Other issuance and profile-defined result paths remain unobserved.
- `7.3-4`: Compares all observed immutable facts and independently scoped package fields, instances and resources. Terms absent from the issued grants, such as processing or selected temporal constraints, remain unverified.
- `7.3-5`: Covers a successful initial Core result after declining a stream. Refresh, companion grants and non-token result channels need separate captures.
- `7.3-7`: Observes a token shaped like a claim set naming an extra stream, with the result omitting it. An MCP tool listing, other token shapes and the original request as inference sources remain unobserved.
- `7.3-9`: Both issue and refresh paths exercise a two-child package. Other supported companion bindings remain unobserved.
- `7.3-10`: Both package exchanges preserve disjoint field, instance and resource scopes. Additional supported companion bindings remain unobserved.
- `7.3-11`: The separate publisher check compares two normal child dispatches to their frozen source, client and resource associations. Other child sets and bindings require their own evidence.
- `7.3-12`: Compares the original facts with authenticated introspection after ordinary refresh and the exercised package refresh. Other companion or initial issuance paths remain unobserved.
- `7.3-13`: Compares one ordinary result trace, its callback, and a fresh code redeemed without the client's proof. Other delivery channels and client kinds are unobserved.
- `7.3-14`: Tests synthetic inventory markers in one initial OAuth result. Add distinct unapproved-source, stream and instance markers to each supported initial, refresh and companion result channel.
- `8.3-9`: Checks initial separated Core issuance and the same grant after an independent declaration change. Other bindings, optional or empty scope fixture variants, and co-located enforcement remain separate.

### AS-33 (NOT VERIFIED)

Clauses: `8.4-1`

Uncovered MUST clauses:

- `8.4-1`: Checks one explicitly linked Core issuer at its canonical public metadata path. Other configured issuers and advertised detail combinations remain separate.

### AS-34 (NOT VERIFIED)

Clauses: `6.5-1`, `6.5-2`, `6.5-3`, `6.5-4`, `6.5-5`, `7.2-11`, `7.2-12`, `7.2-14`

Uncovered MUST clauses:

- `6.5-1`: Exercises one otherwise valid consent flow with an unsupported requested language. Other authorization entry points are unobserved.
- `6.5-3`: Observes an owner preference, ordered regional lookup, one malformed request tag and case-insensitive fallback for one declaration label. Other declaration members and malformed tag shapes are unobserved.
- `7.2-11`: Compares one localized declaration label rendered to the owner with the value read from the artifact and revision input. Other declaration fields are unobserved.
- `7.2-12`: Compares a localized label and its chosen language with the artifact and revision input. Other language maps are unobserved.
- `7.2-14`: Checks one localized label and one ordinary narrowed disclosure. Review earlier-step text, rendered claims and optional profile terms separately.

### AS-35 (NOT VERIFIED)

Clauses: `7.8-5`

Every MUST-level clause under this item has at least one case.

### AS-36 (NOT VERIFIED)

Clauses: `6.10-1`, `6.10-2`, `6.10-3`, `6.10-4`, `6.10-5`, `6.10-6`, `6.10-7`, `6.10-8`, `6.10-9`, `6.10-10`

Uncovered MUST clauses:

- `6.10-1`: A received description establishes the wire field. Review whether the text identifies the model type, functions and service or recipient.
- `6.10-3`: The captured label is bound to the training term. Review its wording in the owner's language.
- `6.10-7`: The obligation governs what the authorization server shows or retains during owner review, which the black-box adapter cannot observe.
- `6.10-8`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `6.10-9`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `6.10-10`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.

### AS-37 (NOT VERIFIED)

Clauses: `7.9-1`, `7.9-2`, `7.9-3`, `7.9-4`

Every MUST-level clause under this item has at least one case.

### AS-38 (NOT VERIFIED)

Clauses: `6.9-6`

Uncovered MUST clauses:

- `6.9-6`: An operator's own use of the data it holds in its AS or RS role is an attestation. No request, adapter fixture or client capture can show that no training job reads that data, so the suite offers no case and never reports a pass. Reproduce the review with the operator-training-use procedure: inventory training jobs and their inputs, trace a seeded synthetic dataset, and compare each use with a training grant issued to the operator as a client.

### AS-39 (NOT VERIFIED)

Clauses: `7.18-30`, `7.21-1`, `7.21-2`, `7.21-3`, `7.21-4`, `7.21-5`, `7.21-6`, `7.21-7`, `7.21-8`, `7-1715-0`, `7-1715-0b`, `7.21-9`, `7.21-10`, `7.21-11`, `7.21-12`, `7.21-13`, `7.21-14`, `7.21-15`, `7.21-16`, `7.21-17`, `7.21-18`, `7.21-19`, `7.21-20`, `7.21-21`, `7.21-22`, `7.21-23`, `7.21-24`, `7.21-25`, `7.21-26`, `7.21-27`, `7.22-1`, `7.22-2`, `7.22-2b`, `7.22-3`, `7.22-4`, `7.22-5`, `7.22-6`, `7.22-7`, `7.22-8`, `7.22-9`, `7.22-10`

Uncovered MUST clauses:

- `7.21-1`: One public-client query and write refusal are exercised. Other authentication modes and operation shapes remain unverified.
- `7.21-3`: The client's own capture of public-client lifecycle requests is checked for one grant_id. A client that sent none stays unverified. Only records the operator already holds are read; the suite sends no request, so a condition absent from them stays unverified.
- `7.21-4`: Corrected to the client role: the clause states what a write names, and the AS's refusal of a malformed request is 7.21-5. Only writes the client captured are judged. Only records the operator already holds are read; the suite sends no request, so a condition absent from them stays unverified.
- `7.21-5`: Refusals recorded for a malformed request, a missing grant_id, instruction_id, reported_at or retained_until, an unknown report, disposition or token_type_hint value, and a request carrying both report and pdpp_disposition must each be HTTP 400 invalid_request. A missing token is not judged. The 7.21-25 date checks stay with their own case. Only records the operator already holds are read; the suite sends no request, so a condition absent from them stays unverified.
- `7.21-6`: Expired and revoked access tokens and a superseded refresh token are exercised. Other token/proof binding variants remain unverified.
- `7.21-7`: Compares the authentication method name the confidential client used with its registered token-endpoint method. Secrets, assertion signatures and key material are not observable. Only records the operator already holds are read; the suite sends no request, so a condition absent from them stays unverified.
- `7.21-8`: Records of the operator's own DPoP-bound access-token requests cover acceptance with a valid proof and refusals, one departure at a time, for a missing proof, another key, another method, another endpoint and another access token. The client case judges the client's own captured DPoP-bound lifecycle requests for a proof made with the token's bound key, a jti, an asymmetric algorithm and a current time. Proof signatures, refresh-token and recovery-token binding and other key and algorithm variants remain unverified. The verdict rests only on sanitized records the operator already holds. The suite sends no request, so any condition missing from those records stays unverified.
- `7.21-9`: The audience and jti of the client's captured assertions are checked. The assertion signature and an absent versus empty jti are not observable. Only records the operator already holds are read; the suite sends no request, so a condition absent from them stays unverified.
- `7.21-10`: Refusal of a wrong audience and of an empty jti is read from the operator's records. An assertion with the jti member absent is not told apart from an empty one. The verdict rests only on sanitized records the operator already holds. The suite sends no request, so any condition missing from those records stays unverified.
- `7.21-11`: Refusal of a reused jti is read from the operator's records while the first assertion's exp still holds. An assertion without exp has no observable validity window. The verdict rests only on sanitized records the operator already holds. The suite sends no request, so any condition missing from those records stays unverified.
- `7.21-12`: Only the client's captured DPoP-bound requests are judged for htm and htu, never a foreign proof found in an AS audit. Only records the operator already holds are read; the suite sends no request, so a condition absent from them stays unverified.
- `7.21-13`: Only the client's captured requests for a DPoP-bound access or recovery token are judged. The expected digest comes from the independent credential record. Only records the operator already holds are read; the suite sends no request, so a condition absent from them stays unverified.
- `7.21-14`: Records cover refusal of a missing proof, another key, method, endpoint or token hash, a missing jti, an unsigned or symmetric algorithm, a stale iat and a jti reused inside the window. The proof signature and the embedded key are not observable from sanitized claims and remain unverified. The verdict rests only on sanitized records the operator already holds. The suite sends no request, so any condition missing from those records stays unverified.
- `7.21-15`: A token disabled before its first use must be refused as invalid_token. A token already presented, and the compromise trigger itself, are not covered. The verdict rests only on sanitized records the operator already holds. The suite sends no request, so any condition missing from those records stays unverified.
- `7.21-17`: One observed recovery after a refused disabled token covers the public-client path. The confidential-client path and a client that never needed recovery stay unverified. Only records the operator already holds are read; the suite sends no request, so a condition absent from them stays unverified.
- `7.21-19`: The obligation concerns internal state or ordering that a black-box request sequence cannot distinguish from a non-conforming implementation.
- `7.22-1`: Checks the linked AS's Core recovery metadata. Recovery request validation and end-to-end functionality are covered separately where supplied.
- `7.22-2`: The AS refusal cases exercise mixed ordinary/recovery details and injected processing terms. Separately, the client case checks the original outgoing recovery request for all forbidden detail and authority fields.
- `7.22-9`: The AS case checks that introspection reports the recovery token inactive. The RS case presents it on one record read after an ordinary token of another grant read successfully. Other RS operations (single records, blobs, sync) are unobserved.
- `7.22-10`: Recovery is compared against the grant inventory, read decisions and a closed single-use window. Reopening supported processing authority remains unverified.

### AS-40 (NOT VERIFIED)

Clauses: `7.17-2`

Uncovered MUST clauses:

- `7.17-2`: A lifecycle query received before a terminal event and computed after acknowledgement uses current state. Other event types and assessment paths remain unverified.

### AS-41 (NOT VERIFIED)

Clauses: `7.15-1`, `7.15-2`, `7.15-3`, `7.15-4`, `7.15-5`, `7.15-6`, `7.15-7`, `7.15-8`, `7.15-9`, `7.15-10`, `7.15-11`, `7.15-12`, `7.15-13`, `7.15-14`, `7.15-15`, `7.15-16`, `7.15-17`, `7.15-18`

Uncovered MUST clauses:

- `7.15-1`: Owner disconnect choice and effect are tested for continuous and consumed grants. Other owner ending interfaces and package scopes remain unverified.
- `7.15-2`: Continuous, consumed, offered and already-ended grants are exercised. The explicit wording that distinguishes planned endings from dispositions for ended grants remains unverified.
- `7.15-5`: The decommission fixture exercises four known grants. Completeness across separate processing permissions and other hidden scopes remains unverified.
- `7.15-7`: Both undelivered stages are warned for. The owner-visible warning wording remains review evidence.
- `7.15-8`: The tested disconnect submission omits one required disposition. No evidence covers every programmatic owner-ending interface.
- `7.15-9`: Disconnect is submitted with one disposition missing. Other ending interfaces remain unverified.
- `7.15-10`: Disconnect review is sampled. Effects on other interactive owner-ending surfaces remain unverified.
- `7.15-11`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `7.15-12`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `7.15-13`: The case covers an election accepted before a declared restore and applies it at natural expiry. Other grant endings and recovery paths remain unverified.
- `7.15-14`: A pre-expiry election preserves ordinary reads and a positive held-data assessment. Real client use and supported processing issuance remain unverified.
- `7.15-18`: Later keep, a repeated advance election and an immediate retry leave the instruction unchanged. Other owner action and recovery paths remain unverified.

### AS-42 (NOT VERIFIED)

Clauses: `7.9-3`, `7.15-15`, `7.21-25`, `7.21-26`, `7.21-27`, `P1-4`, `P6-2`, `P6-3`

Every MUST-level clause under this item has at least one case.

### AS-43 (NOT VERIFIED)

Clauses: `7.18-1`, `7.18-2`, `7.18-3`, `7.18-4`, `7.18-5`, `7.18-6`, `7.18-7`, `7.18-8`, `7.18-9`, `7.18-10`, `7.18-11`, `7.18-12`, `7.18-13`, `7.18-14`, `7.18-15`, `7.18-16`, `7.18-17`, `7.18-18`, `7.18-19`, `7.18-20`, `7.18-21`, `7.18-22`, `7.18-23`, `7.18-24`, `7.18-25`, `7.18-26`, `7.18-27`, `7.18-28`, `7.18-29`, `7.18-30`, `7.18-31`, `7.18-32`, `7.19-1`, `7.19-2`, `7.19-3`, `7.19-4`, `7.19-5`, `7.19-6`, `7.19-7`, `7.20-1`, `7.20-2`, `7.20-3`, `7.20-4`, `7.20-5`, `7.20-6`, `7.20-7`, `7.20-8`, `7.20-9`, `7.21-6`, `7.21-26`

Uncovered MUST clauses:

- `7.18-1`: The owner erasure acknowledgement and original instruction are compared after a disposable restart. Other origins of instructions and persistence failures remain unverified.
- `7.18-2`: Tests exercise later keep, retry, passage of the original expiry, and new grants. Reapproval of the original authorization and client handling of the remaining paths are unverified.
- `7.18-3`: The cases observe ordinary mixed derivatives. They do not observe deletion or regeneration of a model whose learned state consists of stored examples.
- `7.18-4`: After a client restart the regeneration case checks local storage for the old derivative immediately and processor storage for covered inputs and markers at the original deadline. Other derivative forms, backup histories and unobserved processor stores remain unverified.
- `7.18-5`: Immediate practicable cessation, late receipt and earlier retention are sampled on declared job surfaces.
- `7.18-8`: The tests exercise first receipt and an earlier retention ceiling for observed copies, plus one backup, processor and legal-retention path. The processor path includes a mixed derivative and a client restart on either side of receipt. The adapter reads the controlled processor’s storage and compares its confirmations with the reopened client record. Untested acquisition paths and inaccessible processor stores remain unverified.
- `7.18-10`: Redelivery does not restart the bound. Acknowledgement, forwarding and other AS record changes remain unverified.
- `7.18-13`: For records still held at interruption, the three clock fixtures check the recorded miss and compare any captured completion report with the receipt-based deadline and observed late disposal. Silence is allowed. Other reporting paths, including later lifecycle recovery, remain unverified.
- `7.18-14`: Ordinary use is blocked and legal use succeeds on the event and unknown end fixtures. Other work modes, retention bases and downstream sinks remain unverified.
- `7.18-15`: Outbound reports preserve the scope, basis, and stated end. Durable client record storage of those terms remains unverified.
- `7.18-16`: The stored exception uses the supplied date, condition or unknown despite changes in reporting availability. Coverage across persistence restarts and additional legal bases remains unverified.
- `7.18-17`: An observed lifecycle report contains scope and basis when allowed. The tested prohibition and absence of current authentication produce no valid report. Late reporting after renewed authentication remains unverified.
- `7.18-18`: Compares the client's durable record of one instruction with the fixture's own observations of receipt, stopped use, completed disposal and relay to one processor, and checks the record holds no covered data. The content of recorded exceptions is observed by the CL-23 legal-retention cases. Missed deadlines, backups, other holders and the retention of records after the data is gone are unobserved.
- `7.18-22`: Durable acceptance and first return are read for one ordinary grant. Other entry points, recovery and persisted backend variants remain unverified.
- `7.18-23`: The case reads separate delayed receipt, completion and legal-exception event times for one recovery-authenticated grant. Other authentication and event combinations remain unverified.
- `7.18-24`: One structured ordinary delete surface states covered fields and applicable ordinary exclusions. Other owner surfaces, consent types and the wording of unstructured notices remain unverified.
- `7.18-25`: One structured ordinary owner surface states delivery on answer and daily attempts while running and holding. Other owner surfaces and free-text notices remain unverified.
- `7.18-26`: The structured ordinary delete surface distinguishes an attempt from delivery and states the lack of a delay bound. Other owner surfaces and unstructured statements remain unverified.
- `7.18-27`: The structured ordinary delete surface describes both finite and unlimited retention during a permanent outage. The consequences for processing grants and other owner surfaces remain unverified.
- `7.18-28`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `7.18-29`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `7.18-31`: One ordinary owner view observes each stage, including retained and completed. Decommission covers offered, recorded, sent and reported receipt. Other affected scopes and owner surfaces remain unverified.
- `7.18-32`: The owner display is exercised after first return and authenticated receipt. Other pre-receipt stages remain unverified.
- `7.19-1`: One processor sink receives the approved purpose and retention terms. Contract enforceability and additional processors or purposes remain unverified.
- `7.19-2`: One processor receives structured use and erasure terms, then an actual relay and confirmation. The complete set of downstream duties and additional processors remain unverified.
- `7.19-3`: One processor sink receives the ordinary training restriction. The legal agreement, actual downstream training behavior and profile-specific terms remain unverified.
- `7.19-4`: The ordinary delivery case distinguishes independent use at a controlled recipient. Review the agreements and purposes of other processors.
- `7.19-5`: One observed processor receives its instruction. Multiple and nested processors remain unverified.
- `7.19-7`: For one processor, the client’s confirmation record is reopened after a restart and compared with the receiver’s capture. Other retry patterns and multiple or nested processors remain unverified.
- `7.20-1`: The registered-recipient trial covers its instrumented record channel. Other channels and complete profile conformance require deployment evidence.
- `7.20-3`: The retention-only trial needs a registered disclosure control. Existing ordinary-grant cases exercise the other proposed substitutes.
- `7.20-4`: A synthetic learned-parameter retention and egress indicator exercises only the registered training path. Real learned-parameter lineage and erasure exceptions need separate review.
- `7.20-8`: The observed delivery is limited to a controlled obligation. Review the scope of the actual legal obligation independently.
- `7.20-9`: The recorded fields and prohibited-record control are executable. Review whether the deployed legal rule requires or prohibits the record.
- `7.21-6`: Expired and revoked access tokens and a superseded refresh token are exercised. Other token/proof binding variants remain unverified.

### AS-44 (NOT VERIFIED)

Clauses: `7.17-1`, `7.18-2`, `7.23-1`, `7.23-2`, `7.23-3`, `7.23-4`, `7.23-5`, `7.23-6`, `7.23-7`, `7.23-8`, `7.23-9`, `7.23-10`, `7.23-11`, `7.23-12`, `7.23-13`, `7.23-14`, `7.23-15`, `7.23-16`, `7.23-17`, `7.23-18`, `7.23-19`, `7.23-20`, `7.23-21`, `7.23-22`, `7.23-23`, `7.23-24`, `7.23-25`, `7.23-26`, `7.23-27`, `7.23-28`, `7.23-29`, `7.23-30`, `7.23-31`, `7.23-32`, `7.23-33`, `7.23-34`, `7.23-35`, `7.23-36`, `7.23-37`, `10.8-6`, `10.8-9`, `10.8-10`

Uncovered MUST clauses:

- `7.17-1`: Effective erasure is tested during ordered and restored state. Other issuance or read states remain unverified.
- `7.18-2`: Tests exercise later keep, retry, passage of the original expiry, and new grants. Reapproval of the original authorization and client handling of the remaining paths are unverified.
- `7.23-1`: A structured owner surface discloses the identified undetected path and its effects on a fixture topology. Independently exercising that path and testing other deployments remain unverified.
- `7.23-2`: The obligation concerns internal state or ordering that a black-box request sequence cannot distinguish from a non-conforming implementation.
- `7.23-3`: Owner erasure is observed across an owner acknowledgement, a controlled write fault and disposable reopen. An acknowledged family delete is read back after intact replica takeover and durable reopen. Other terminal events and acknowledgement paths remain unverified.
- `7.23-4`: Cases order direct lifecycle query and write against earlier acknowledged owner actions. Direct token issuance, processing issuance and other history paths remain unverified.
- `7.23-5`: Declared restore, selected issuance paths, direct fan-out, lifecycle writes and history loss are exercised. Other declared paths and profile authority remain unverified.
- `7.23-6`: Direct lifecycle query, write and package fan-out exercise this ordering. Remaining enforcement paths and terminal event combinations are unverified.
- `7.23-7`: The AS is queried after a stale main-store restore and while a decision spans acknowledged revocation and stale replica takeover. An intact replica first returns active for the same token. Other failure domains and RS direct status paths remain unobserved.
- `7.23-8`: Restore and delayed response cannot extend the observed original read or cache limits. A backward RS wall-clock step cannot extend the observed lifetime for a records read. Standalone replay and other clock discontinuities remain unverified.
- `7.23-9`: Direct package fan-out is exercised. Other direct read enforcement paths remain unverified.
- `7.23-10`: Introspection, refresh, code, device code and re-delivery are exercised. Profile processing authority remains unverified.
- `7.23-11`: The selected stale main-store restore and history-loss paths are exercised.
- `7.23-12`: A stale advance election observed in a restored main store is exercised. A separate stale replica path remains unverified.
- `7.23-13`: Package fan-out, selected introspection-cache paths and a records read after stale restore beyond the original cache bound are exercised. Other declared enforcement stores remain unverified.
- `7.23-14`: The main-store restore and a stale replica with a previous advance election cannot establish current lifecycle state. A pending AS introspection also checks currency at stale replica takeover. Other declared failure domains and enforcement points remain unverified.
- `7.23-15`: An injected failure at the currency evidence write point must prevent owner erasure acknowledgement. Other terminal events, evidence mechanisms and history stores remain unverified.
- `7.23-16`: Lifecycle assessments and direct read fail closed in the exercised main-store, replica and unavailable-history conditions. Remaining enforcement paths and failure domains are unverified.
- `7.23-17`: The restored redemption and single-use window exercise covered durable facts. Binding and identifier allocation, refresh supersession and other durability boundaries remain unverified.
- `7.23-18`: Compares one grant identifier and one erasure instruction identifier exposed after a snapshot with those allocated after restoring it. Other rollback paths, mass allocation and undetected mechanisms are represented only by that restore control.
- `7.23-19`: Compares pairwise identifiers of synthetic owner and client pairs, before and after one declared restore, and refusal after the restore is not judged. Other declared paths and identifiers shown to other parties remain unobserved.
- `7.23-20`: The suite exercises stale restore and history loss over selected lifecycle and issuance paths. Profile issuance and additional failure domains remain unverified.
- `7.23-22`: Pending owner revocation with delete is exercised during main-store history loss. Other owner routes and declared loss paths remain unverified.
- `7.23-23`: The first recovered answer reflects the pending owner action. Interruption before initial acknowledgement and other persistence domains remain unverified.
- `7.23-24`: The pending owner stage is observed. The wording of the full implications for reads, processing and assessments remains review evidence.
- `7.23-25`: Under pending history loss, the structured owner statement names the bound and original cache and read deadlines. Other owner surfaces and unstructured wording remain unverified.
- `7.23-26`: Exercises one witnessed interruption of a combined ending and disposition in a three-grant disconnect, using keep and delete, owner readback, and lifecycle results after reopen and retry. It accepts either durable outcome of the unacknowledged write. Other owner actions, separate writes for one grant, and interruptions that prevent owner readback remain unverified.
- `7.23-27`: A two-child package disconnect demonstrates distinct pending and recorded outcomes. Other bulk owner actions remain unverified.
- `7.23-28`: A two-child package disconnect is exercised. Other partial multi-grant responses remain unverified.
- `7.23-29`: Pending and recorded stages are exercised on named paths. Other terminal event and owner surfaces remain unverified.
- `7.23-30`: The obligation concerns internal state or ordering that a black-box request sequence cannot distinguish from a non-conforming implementation.
- `7.23-31`: The obligation concerns internal state or ordering that a black-box request sequence cannot distinguish from a non-conforming implementation.
- `7.23-32`: The obligation concerns internal state or ordering that a black-box request sequence cannot distinguish from a non-conforming implementation.
- `7.23-33`: A captured one-disk topology does not claim disk-loss survival. The case exercises one structured owner-facing declaration.
- `7.23-34`: One compaction pass exercises an unresolved legal-retention exception with old lifecycle authentication alongside an enabled control. Active processing bindings and other compaction, restore and storage domains remain unverified.
- `7.23-35`: One compaction pass preserves a legally retained instruction and exception, accepts the old query credential, and supports a recovery-authenticated correction. Other unresolved duties and compaction paths remain unverified.
- `7.23-36`: One declared restore after compaction and a durable reopen preserve the completed event and read refusal. Replay, later issuance and other compaction and restore paths remain unverified.
- `7.23-37`: One parsed terminal record is scanned after compaction for an observed synthetic source value. Other terminal record types, storage paths and encodings remain unverified.
- `10.8-6`: The package disconnect tests preserve the first ending of an already-revoked child and the recorded instruction on retry. Other revocation and expired-grant paths remain unverified.
- `10.8-9`: Retained request replay and two-child partial recording are observed. Complete persisted credential and scope fields before any effect remain unverified.
- `10.8-10`: A matching retry finishes an interrupted request. For one acknowledged family delete, AS introspection, the instruction and the owner receipt are checked on the promoted replica and after durable reopen alongside an active family. Internal transaction ordering and multi-grant family revocation remain unverified.

### AS-45 (NOT VERIFIED)

Clauses: `6.16-1`, `6.16-2`, `6.16-3`, `6.16-4`, `6.16-5`, `6.16-6`, `6.16-7`, `6.16-8`, `6.16-9`, `6.16-10`, `6.16-11`, `6.16-12`, `6.16-13`, `6.16-14`, `6.16-15`, `6.16-16`, `6.16-17`, `6.16-18`, `6.16-19`, `6.16-20`

Uncovered MUST clauses:

- `6.16-1`: Exercises a proposed retention change for which the recipient supplies no acceptance. Repeat for a purpose change, capability-only advertisement, standing terms, and successful acceptance before revised review.
- `6.16-2`: Uses recipient terms from the current request and observes final review. Repeat with independently authorized, versioned standing terms and conflicting request terms.
- `6.16-3`: Reads the terms identity and version retained for one approved selection. Other acceptance and persistence paths need separate captures.
- `6.16-4`: Exercises a proposed retention change for which the recipient supplies no acceptance. Repeat for a purpose change, capability-only advertisement, standing terms, and successful acceptance before revised review.
- `6.16-5`: Exercises a proposed retention change for which the recipient supplies no acceptance. Repeat for a purpose change, capability-only advertisement, standing terms, and successful acceptance before revised review.
- `6.16-6`: Observes refusal or the Core constraints rendered for one synthetic owner condition. Other conditions and representations remain unobserved.
- `6.16-7`: For each supported companion that adds recipient terms, trace a synthetic term from its documented representation through recipient acceptance, final review, and the resulting grant or evidence.
- `6.16-8`: Checks continuous access on data narrowing. Repeat with single_use and the same client, policy and data changes.
- `6.16-9`: The mapped case reads the actual final review for a synthetic explicit purpose. Exercise a resolved standing purpose and the Appendix A presentation path separately.
- `6.16-11`: The mapped case reads the actual final review for one explicit retention term. Exercise versioned standing retention and both expiry actions separately.
- `6.16-13`: Compares one configured expiry with the final review, approval artifact, revision, retained consent, and issued grant. Other expiry policies need separate evidence.
- `6.16-15`: Checks the initial final review for the restriction using the deployer's tested wording in one language. Other wording and languages go to human review.
- `6.16-16`: Checks whether tested wording in the initial final review conveys both the independent-recipient restriction and processing on the client's behalf. Other wording and languages go to human review.
- `6.16-17`: Checks full tested statements in the initial review and any locally captured explanation in one language. Review untested wording, other languages and uncaptured explanations by hand.
- `6.16-18`: Compares tested held-data wording across the initial review and any explanation opened locally before approval. The captured retention terms determine which statements apply. Human review covers unobserved terms, facets that depend on uncaptured explanations, alternate wording and languages, deletion controls whose availability is unknown, and grants with processing permissions.
- `6.16-19`: Covers client issuance with selected required-stream and minimum failures. Correlate persisted grant writes and credential issuance to the recorded checks to verify ordering and absence of temporary authority.
- `6.16-20`: Checks issuance history for a field later removed by its owner. Other temporary scope expansion needs separate evidence.

### AS-46 (NOT VERIFIED)

Clauses: `7.12-2`, `7.12-3`, `7.15-2`, `7.15-4`, `7.15-5`, `7.15-6`, `7.15-7`, `7.23-29`

Uncovered MUST clauses:

- `7.12-2`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `7.12-3`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `7.15-2`: Continuous, consumed, offered and already-ended grants are exercised. The explicit wording that distinguishes planned endings from dispositions for ended grants remains unverified.
- `7.15-5`: The decommission fixture exercises four known grants. Completeness across separate processing permissions and other hidden scopes remains unverified.
- `7.15-7`: Both undelivered stages are warned for. The owner-visible warning wording remains review evidence.
- `7.23-29`: Pending and recorded stages are exercised on named paths. Other terminal event and owner surfaces remain unverified.

### AS-47 (NOT VERIFIED)

Clauses: `7.21-16`, `7.21-18`, `7.21-22`, `7.22-1`, `7.22-2`, `7.22-3`, `7.22-4`, `7.22-5`, `7.22-6`, `7.22-7`, `7.22-8`, `7.22-9`, `7.22-10`

Uncovered MUST clauses:

- `7.22-1`: Checks the linked AS's Core recovery metadata. Recovery request validation and end-to-end functionality are covered separately where supplied.
- `7.22-2`: The AS refusal cases exercise mixed ordinary/recovery details and injected processing terms. Separately, the client case checks the original outgoing recovery request for all forbidden detail and authority fields.
- `7.22-9`: The AS case checks that introspection reports the recovery token inactive. The RS case presents it on one record read after an ordinary token of another grant read successfully. Other RS operations (single records, blobs, sync) are unobserved.
- `7.22-10`: Recovery is compared against the grant inventory, read decisions and a closed single-use window. Reopening supported processing authority remains unverified.

### AS-48 (NOT VERIFIED)

Clauses: `5.10-5`, `5.10-6`

Uncovered MUST clauses:

- `5.10-5`: Reads the AS's own retrieval audit for three synthetic pointers on a reserved host: URL scheme, credential headers, a policy decision before each connection, failure on an outside redirect and no remote schema retrieval. TLS validation and the connection-bound address check beyond the audit record are unobserved.
- `5.10-6`: Compares each audited hop's recorded policy decision, its allowed addresses and the connection address and order, including later hops. It trusts the deployment's audit; it does not independently observe the socket.

### AS-49 (NOT VERIFIED)

Clauses: `5.10-7`

Uncovered MUST clauses:

- `5.10-7`: Machine half only: compares visible text and structure of a declaration label holding ordinary text with literal delimiters and entity-looking aliases against a plain-text control, in each sink the fixture reports. Human review of the output construction and of every sink remains required.

### AS-50 (NOT VERIFIED)

Clauses: `6.1-2`

Every MUST-level clause under this item has at least one case.

### AS-51 (NOT VERIFIED)

Clauses: `6.14-3`

Uncovered MUST clauses:

- `6.14-3`: Checks the exact narrowed fields, time bounds and sole eligible handle. Exercise multi-instance and resource narrowing, views and wildcards in separate fixtures.

### AS-52 (NOT VERIFIED)

Clauses: `6.12-1`, `6.12-2`, `6.12-3`, `6.12-4`, `6.12-5`, `6.12-6`, `6.12-7`, `6.12-8`, `6.12-9`, `6.12-10`, `6.12-11`, `6.12-12`, `6.12-13`, `6.12-14`, `6.12-15`, `6.12-16`, `6.12-17`, `6.12-18`, `6.12-19`, `6.12-20`, `6.12-21`, `6.12-22`, `6.12-23`, `6.12-24`, `6.12-25`, `6.12-26`, `6.12-27`, `6.12-28`, `6.12-29`, `6.12-30`, `6.12-31`, `6.12-32`, `6.12-33`, `6.12-34`

Uncovered MUST clauses:

- `6.12-1`: Covers matched interactive, PAR and OIDC prompt=none captures when supplied. Other deployed entry points, raw wire size and systematic timing remain unverified.
- `6.12-2`: Checks authority-verification order in one ordinary completed approval. Other authority decisions and representative capacities need separate captures.
- `6.12-3`: Requires independently public source capabilities. The unmapped AS-2/declared-field-accepted case is a positive staging control. Private eligibility and other public invalidities are unobserved.
- `6.12-4`: Compares every response to a registered and an unregistered synthetic callback at each reported entry point. Entry points the deployment does not report are unobserved.
- `6.12-5`: Captures when an owner-only diagnostic appears for one synthetic flow. Review the ordered validation and authentication traces to establish when the target actually read protected state.
- `6.12-6`: Captures when an owner-only diagnostic appears for one synthetic flow. Review the ordered validation and authentication traces to establish when the target actually read protected state.
- `6.12-7`: Covers a synthetic unavailable instance. Repeat with an unavailable source and a privately accepted declaration whose stream capability does not match the valid request.
- `6.12-8`: Covers a synthetic unavailable instance. Repeat with an unavailable source and a privately accepted declaration whose stream capability does not match the valid request.
- `6.12-9`: Traces an early public capability decision while connection eligibility changes. Other public capabilities and private states remain unobserved.
- `6.12-10`: Checks the public decision and its dependencies in two private eligibility states. Other response paths remain unobserved.
- `6.12-11`: Compares the trust record and outbound retrieval audit before and after one request naming an unaccepted synthetic source. Other request members that could name an authority are unobserved.
- `6.12-12`: Exercises a changed instance on one stream and compares a matching eligible control. Repeat for omitted handles, every supported entry point and unavailable sources.
- `6.12-13`: Exercises a changed instance on one stream and compares a matching eligible control. Repeat for omitted handles, every supported entry point and unavailable sources.
- `6.12-14`: Covers client issuance with selected required-stream and minimum failures. Correlate persisted grant writes and credential issuance to the recorded checks to verify ordering and absence of temporary authority.
- `6.12-15`: Covers the observed owner-only diagnostic and matched interactive refusal. Repeat for every supported cause and examine optional authorization to disclose.
- `6.12-16`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-17`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-18`: Observes one interactive eligibility denial. Representative, pushed, noninteractive and stale eligibility variants are unverified.
- `6.12-19`: Tests synthetic inventory markers in one initial OAuth result. Add distinct unapproved-source, stream and instance markers to each supported initial, refresh and companion result channel.
- `6.12-20`: Covers a successful initial Core result after declining a stream. Refresh, companion grants and non-token result channels need separate captures.
- `6.12-21`: Observes one interactive eligibility denial. Representative, pushed, noninteractive and stale eligibility variants are unverified.
- `6.12-22`: Covers three specified entry-point forms. Inventory every other supported entry point and attach the synthetic owner and client traces or record it as unverified.
- `6.12-23`: The receipt discloses no owner outcome. Correlate a normal pushed request with the later owner authentication and resolution trace to verify when the target read protected state.
- `6.12-24`: Checks equivalence and no OAuth authorization outcome in two ordinary accepted receipts. Inspect additional response fields and any claimed owner eligibility semantics in the deployed binding.
- `6.12-25`: Covers the valid public PAR receipt, with no owner-interaction error. Separately compare publicly invalid synthetic requests with the binding's documented error responses.
- `6.12-26`: Covers missing interaction in OIDC prompt=none, with an independently captured authenticated owner control. Other supported noninteractive bindings require their own captures.
- `6.12-27`: Compares status, body, callback, headers and transaction observations across two normal OIDC fixture eligibility states.
- `6.12-28`: Compares one OIDC login_hint without an owner session with an authenticated owner control. Repeat for other identity hints and supported bindings.
- `6.12-29`: Compares observable status, headers, redirect, captured body and transaction state when all three captures are supplied. Other entry points, raw wire size and systematic timing remain unverified.
- `6.12-30`: Methodology review only. A reviewer assesses the deployment's independent timing measurement on isolated synthetic flows: matched variants, randomized order, clock and sample method, response boundaries, detection limit and measured paths. The finding states an explicit outcome and its partial scope. A few samples never establish that no timing difference exists.
- `6.12-31`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-32`: The existing fixture captures owner and client responses. Capture the first owner-specific resolution event and the earlier authorization boundary from a correlated execution trace.
- `6.12-33`: An ineligibility result is observed during ordinary review. Change eligibility after the final review has been staged and capture the same ordering in the replacement flow.
- `6.12-34`: Compare the tested eligibility denial and owner decline, including the private explanation. Repeat with a stale explicit handle and inspect each client-visible result.

### AS-53 (NOT VERIFIED)

Clauses: `6.15-11`

Every MUST-level clause under this item has at least one case.

### AS-54 (NOT VERIFIED)

Clauses: `6.12-29`, `6.12-31`

Uncovered MUST clauses:

- `6.12-29`: Compares observable status, headers, redirect, captured body and transaction state when all three captures are supplied. Other entry points, raw wire size and systematic timing remain unverified.
- `6.12-31`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.

### AS-55 (NOT VERIFIED)

Clauses: `6.12-22`, `6.12-30`

Uncovered MUST clauses:

- `6.12-22`: Covers three specified entry-point forms. Inventory every other supported entry point and attach the synthetic owner and client traces or record it as unverified.
- `6.12-30`: Methodology review only. A reviewer assesses the deployment's independent timing measurement on isolated synthetic flows: matched variants, randomized order, clock and sample method, response boundaries, detection limit and measured paths. The finding states an explicit outcome and its partial scope. A few samples never establish that no timing difference exists.

### AS-56 (NOT VERIFIED)

Clauses: `6.16-15`, `6.16-17`, `7.20-6`

Uncovered MUST clauses:

- `6.16-15`: Checks the initial final review for the restriction using the deployer's tested wording in one language. Other wording and languages go to human review.
- `6.16-17`: Checks full tested statements in the initial review and any locally captured explanation in one language. Review untested wording, other languages and uncaptured explanations by hand.

### AS-57 (NOT VERIFIED)

Clauses: `6.12-17`, `6.12-31`, `6.12-34`

Uncovered MUST clauses:

- `6.12-17`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-31`: Compares stored synthetic OAuth owner-decline and private-ineligibility outcomes after authenticated review. Representative authority, other bindings and entry points, pre-authentication equivalence, and timing are unobserved.
- `6.12-34`: Compare the tested eligibility denial and owner decline, including the private explanation. Repeat with a stale explicit handle and inspect each client-visible result.

### RS-1 (FAIL)

Clauses: `8.8-1`, `8.12-20`, `8.12-21`, `8.12-22`, `8.12-23`, `8.13-4`, `8.15-4`, `8.15-5`, `8.15-6`

Uncovered MUST clauses:

- `8.8-1`: The linked case checks the list representation. The role assessment judges scoped stream membership and record counts under 8.L2071a.
- `8.12-20`: Ascending reads cover a frozen temporal field, differing offsets, sub-millisecond precision and ties. The no-field fixture covers default descending instance and key order. The opposite direction in each branch, temporal extremes and changing the declaration's cursor field after issuance remain unobserved.
- `8.12-21`: Checks one sparse owner list projection relative to a baseline. Other read surfaces and field values are unobserved.
- `8.12-23`: Checks continuing a multi-instance walk and ordinary client and owner cursor binding, including a supported owner exact filter and adding a sync opening input. Same-subject owner scope, changing or removing filters, range or combined filters, filtered pages within sync, expansion, replacing an issued opening checkpoint, and changing the HTTP contract are unobserved.
- `8.13-4`: Checks one listed identity, a nonexistent key on the same instance, an encoded compound key, and single-instance owner and client reads with and without the selector. The fixture does not exhaust canonical key encodings.
- `8.15-4`: Observes real blobs of the pinned instance whose reference lies outside the grant's streams, its field projection or its time window, each with the ordinary 404 blob_not_found and a control blob the same grant fetches byte for byte. A reference removed by revocation or deletion after discovery, and other grant filters, are not exercised.
- `8.15-5`: Content-Length is checked against the body only when present: the case cannot tell whether the length was known, so an omitted Content-Length is not a finding. `Accept-Ranges: bytes` is asserted only when a Range request demonstrably returns the exact stored bytes in a 206; a target that ignores Range is unsupported, and one without retained raw bytes is skipped.
- `8.15-6`: The header half is checked. The suite deliberately does not follow the signed URL, so the expiry bounds the following paragraph sets on it are not observed.

### RS-2 (NOT VERIFIED)

Clauses: `7.20-7`, `8.1-3`, `8.1-5`, `8.15-4`

Uncovered MUST clauses:

- `8.1-5`: Checks separate stream grants and field projection, and checks exact instant membership in ordinary client lists. Other time-bounded read paths and further instance and resource restrictions need separate evidence.
- `8.15-4`: Observes real blobs of the pinned instance whose reference lies outside the grant's streams, its field projection or its time window, each with the ordinary 404 blob_not_found and a control blob the same grant fetches byte for byte. A reference removed by revocation or deletion after discovery, and other grant filters, are not exercised.

### RS-3 (NOT VERIFIED)

Clauses: `2.2-1`, `2.2-2`, `7.23-8`, `7.23-13`, `8.1-1`, `8.3-1`, `8.3-8`, `8.3-21`, `10.2-1`

Uncovered MUST clauses:

- `2.2-1`: Checks the complete call trace for one normal uncached separated record read. Other operations, cache reuse and grant or RS identities still need deployment evidence.
- `2.2-2`: Checks the complete call trace for one normal uncached separated record read. Other operations, cache reuse and grant or RS identities still need deployment evidence.
- `7.23-8`: Restore and delayed response cannot extend the observed original read or cache limits. A backward RS wall-clock step cannot extend the observed lifetime for a records read. Standalone replay and other clock discontinuities remain unverified.
- `7.23-13`: Package fan-out, selected introspection-cache paths and a records read after stale restore beyond the original cache bound are exercised. Other declared enforcement stores remain unverified.
- `8.3-1`: Checks the complete call trace for one normal uncached separated record read. Other operations, cache reuse and grant or RS identities still need deployment evidence.
- `8.3-8`: Checks the complete call trace for one normal uncached separated record read. Other operations, cache reuse and grant or RS identities still need deployment evidence.
- `8.3-21`: Operator-held records show one signed access token, its single revocation and one same-path read before and after it, with a same-scope control. They do not cover other token or signing types, grant-level revocation, refresh tokens or other paths. A deployment with no self-contained tokens, or records that miss any control, earns no credit. Only the RS reads and status resolution are judged here.
- `10.2-1`: The captured separated read demonstrates enforcement of one frozen authorization fact. RS authentication and a complete per-request AS trace to rule out a second lookup remain unobserved.

### RS-4 (NOT VERIFIED)

Clauses: `8.1-4`, `8.3-19`

Uncovered MUST clauses:

- `8.3-19`: Checks a normal list read with one unsupported token kind in a local fault capture. Additional operations are unobserved.

### RS-5 (NOT VERIFIED)

Clauses: `8.1-2`

Uncovered MUST clauses:

- `8.1-2`: The client cases observe the filter refusals listed at 8.12-2 and 8.12-10. An owner exact filter narrows the same owner's read and a non-matching filter returns nothing. A filter naming a record outside the owner's scope remains unobserved.

### RS-6 (NOT VERIFIED)

Clauses: `8.12-12`, `8.16-8`, `8.16-9`

Uncovered MUST clauses:

- `8.12-12`: Resource-server cases vary grant or owner subject, stream, fields, owner view, order, a supported owner exact filter, and adding a sync opening input. Same-subject owner scope, changing or removing filters, range or combined filters, filtered pages within sync, expansion, replacing an issued opening checkpoint, and changing the HTTP contract are unobserved. Client-role evidence checks the HTTP contract on continuation. The client hooks do not observe a deliberate query change followed by a cursor-free restart.
- `8.16-8`: Checks malformed page cursor, token-space mismatch and exact errors for ordinary context changes on fresh page cursors and sync checkpoints, including the addition of one supported owner exact filter. Other malformed or unrecognized tokens, owner scope within one subject, and advanced query contexts remain unobserved.
- `8.16-9`: Checks status, type and code for separate stream grants on detail reads. Additional structured error members remain unobserved.

### RS-7 (FAIL)

Clauses: `4.4-0`, `4.4-4`, `4.4-10`, `4.4-11`, `4.4-17`, `8.12-14`, `8.12-16`, `8.12-28`

Uncovered MUST clauses:

- `4.4-0`: One stream per target run and an arranged multi-instance stream are observed. Other streams in the inventory may be unobserved.
- `4.4-4`: Checks committed deletion on both stream semantics and a witnessed mutable consent-time edit that moves a record outside a client grant. Other ways of leaving a query remain unobserved.
- `4.4-17`: Section 9 RS item 7 requires enumeration from the empty horizon. Checks that one unfiltered client sync delivers the inventoried records for its grant. Other streams, grant scopes and absence of extra tombstones remain unobserved.
- `8.12-14`: Client cases distinguish a change outside the frozen grant from a change inside it but outside the sparse response. The owner case observes scoped sessions using fields and a resolved view on a writable disposable record. Combined changes and other owner scopes are unobserved.
- `8.12-16`: Updates an already delivered mutable record under one client grant and checks its ID in the next session. Exact values, updates to unseen records, new records, append-only streams and owner reads are unobserved.
- `8.12-28`: Archived owner captures observe the next session after withholding on a two-record disposable stream, with and without reinsertion. Client grants and other query contexts remain unobserved.

### RS-8 (FAIL)

Clauses: `4.4-14`, `4.4-15`, `8.12-16`, `8.12-19`

Uncovered MUST clauses:

- `4.4-15`: Checks every non-terminal page of a beginning session at limit 1, with an independent record inventory to verify the walk. Other page sizes, streams and sessions resumed from checkpoints remain unobserved.
- `8.12-16`: Updates an already delivered mutable record under one client grant and checks its ID in the next session. Exact values, updates to unseen records, new records, append-only streams and owner reads are unobserved.

### RS-9 (NOT VERIFIED)

Clauses: `8.12-2`, `8.12-3`, `8.12-5`, `8.12-6`, `8.12-10`, `8.12-11`, `8.12-34`

Uncovered MUST clauses:

- `8.12-2`: Exercises an exact filter on a schema field, an exact filter on an absent field, an unknown operator and one range operator declared for a seeded stream. Other fields, operators and combinations remain unobserved.
- `8.12-3`: Exercises a client list with view and an owner list pairing one declared view with one schema field. For the owner pair, the case checks HTTP 400, the error type and invalid_request code after each selector alone serves records. Other selector pairs remain unobserved.
- `8.12-10`: Checks status and code for the variants listed at 8.12-2. Whether metadata was consulted before the refusal requires separate implementation evidence.
- `8.12-11`: The expand[] case checks HTTP 400. The expand_limit case also checks invalid_request. Neither observes whether current metadata was consulted before rejection.

### RS-10 (PASS)

Clauses: `8.12-6`, `8.12-8`, `8.12-9`

Uncovered MUST clauses:

- `8.12-9`: Checks HTTP 200 with a limit_clamped warning. Other non-fatal warnings and their status are unobserved.

### RS-11 (NOT VERIFIED)

Clauses: `7.7-2`, `8.12-23`, `8.17-1`, `8.17-2`, `8.17-3`, `8.17-4`, `8.17-5`, `8.17-7`, `8.17-8`, `8.17-9`, `8.17-10`, `8.17-11`, `8.17-12`, `8.17-13`, `8.17-14`, `8.17-17`, `8.17-18`, `8.17-20`, `8.17-21`, `8.17-22`, `8.17-23`

Uncovered MUST clauses:

- `7.7-2`: Checks one unsupported major version in separated introspection independently of the HTTP contract version.
- `8.12-23`: Checks continuing a multi-instance walk and ordinary client and owner cursor binding, including a supported owner exact filter and adding a sync opening input. Same-subject owner scope, changing or removing filters, range or combined filters, filtered pages within sync, expansion, replacing an issued opening checkpoint, and changing the HTTP contract are unobserved.
- `8.17-2`: The separate publisher check compares in-scope projection and outside-grant denial with direct Core controls under one frozen grant. Other Core operations, contracts and bindings require their own evidence.
- `8.17-3`: For the resource server: captures individual response header lines and the trailer section for two ordinary RS list reads; other response forms and routes remain unobserved. For a client the cases are complete: the peer counts the field lines and trailers of every request, on the list read, a sync continuation, the stream list, stream metadata, one record, a blob and its size check, a retry after Retry-After and a read after a failure. The refused repeat is also seen at the HTTP server, which joins repeated lines.
- `8.17-4`: A raw HTTP binding receipt must show padding at the receiver. Fetch removes surrounding whitespace before transmission. The client case compares near-miss identifiers exactly; its HTTP stack removes padding before the application sees the value, so the client's own whitespace handling is unobserved.
- `8.17-5`: Exercises numeric-looking and date-looking identifiers and permits an independently negotiated exact identifier. The client case refuses a response confirmed with a number, a semantic-version range or a date that parses to the requested identifier. Additional advertised contracts and operations require separate fixtures.
- `8.17-7`: Observes absent, exact, and unsupported contract identifiers on list-records reads. Other operations are unobserved.
- `8.17-8`: Observe the same deployment's default before and after an additional contract is configured or a later compatible release is installed.
- `8.17-9`: Observes refused or individually selected version identifiers. Trace the selected handler to rule out an internal retry under another contract.
- `8.17-10`: Exercises empty, quoted, comma-separated and unsupported list requests. Capture separate duplicate header lines and other Core operations to assess those paths.
- `8.17-11`: Exercises empty, quoted, comma-separated and unsupported list requests. Capture separate duplicate header lines and other Core operations to assess those paths.
- `8.17-12`: Adds individual header-line and trailer evidence for the ordinary list response. Other return paths, including asynchronous errors and blob redirects, need separate evidence.
- `8.17-13`: Exercises empty, quoted, comma-separated and unsupported list requests. Capture separate duplicate header lines and other Core operations to assess those paths.
- `8.17-14`: Checks the tested unsupported list identifiers. Exercise other Core operations and any additional contracts advertised by the target.
- `8.17-17`: Compares independent approved projections for the default and explicit Core contract, and after a retained grant's current declaration changes. Repeat for other query and enforcement surfaces.
- `8.17-18`: Checks a real page cursor under two confirmed supported contracts. Repeat with changes_since tokens and other contract pairs.
- `8.17-20`: Checks a reusable read with independently established cache policy and two confirmed version-dependent representations. Other cache routes, intermediaries and variants remain unobserved.
- `8.17-21`: Checks one independently approved loopback browser origin and credential policy using ordinary OPTIONS and Core GET. Other origin policies and browser runtime behavior require deployment evidence.
- `8.17-22`: Compares distinctly versioned list representations. Other incompatible operations and deployment contracts require equivalent captures.
- `8.17-23`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.

### RS-12 (NOT VERIFIED)

Clauses: `8.4-4`

Every MUST-level clause under this item has at least one case.

### RS-13 (PASS)

Clauses: `8.4-5`

Every MUST-level clause under this item has at least one case.

### RS-14 (NOT VERIFIED)

Clauses: `8.12-7`

Every MUST-level clause under this item has at least one case.

### RS-15 (NOT VERIFIED)

Clauses: `5.10-9`, `8.1-3`, `8.9-1`

Uncovered MUST clauses:

- `5.10-9`: The RS case checks the client metadata projection. The AS cases keep an issued grant fixed after a view gains a field and after a declaration changes its required-field floor, read through introspection and refresh. Other current declaration capabilities (new fields, streams, instances, time fields) remain unobserved.
- `8.9-1`: Checks the observed field allowlist and absence of current cursor, key and capability metadata. Declaration changes after issuance and allowed frozen metadata are unobserved.

### RS-16 (NOT VERIFIED)

Clauses: `8.5-1`, `8.5-2`, `8.5-8`, `8.5-9`

Uncovered MUST clauses:

- `8.5-1`: Checks the exact identifier-specific discovery path and independently configured enumerable issuers for a loopback resource. Repeat for additional resources and every issuer topology.
- `8.5-2`: Checks the invalid_token challenge on a rejected, expired and revoked token and the existence of resource_metadata on the generic rejected-token response. Metadata URL correctness on every 401 is unobserved.
- `8.5-9`: Checks the exact identifier-specific discovery path and independently configured enumerable issuers for a loopback resource. Repeat for additional resources and every issuer topology.

### RS-17 (NOT VERIFIED)

Clauses: `6.7-3`

Uncovered MUST clauses:

- `6.7-3`: Core defines no RS read behavior that varies by source.kind, so ordinary reads cannot show this. The case applies only to a deployment that configures a known-provenance decision and supplies independent bytes of that rule (digest-checked, optionally against an operator-supplied digest), a known sibling grant that takes the named path, a sibling differing only in an unrecognized kind, and the RS's own routing label. Treating the class as unknown or refusing it both pass; taking the known-only path fails. No policy or missing evidence leaves the clause unverified. Other consumers of the kind are unobserved, and Core does not require refusal.

### RS-18 (NOT VERIFIED)

Clauses: `8.15-4`, `8.15-8`, `8.15-9`

Uncovered MUST clauses:

- `8.15-4`: Observes real blobs of the pinned instance whose reference lies outside the grant's streams, its field projection or its time window, each with the ordinary 404 blob_not_found and a control blob the same grant fetches byte for byte. A reference removed by revocation or deletion after discovery, and other grant filters, are not exercised.
- `8.15-8`: The clock and signed delivery are verified on the declared loopback authority. Supply independent expiry evidence for each deployed storage authority.
- `8.15-9`: The clock and signed delivery are verified on the declared loopback authority. Supply independent expiry evidence for each deployed storage authority.

### RS-19 (NOT VERIFIED)

Clauses: `8.16-6`, `8.16-7`, `10.8-12a`

Uncovered MUST clauses:

- `8.16-7`: Checks revoked and expired single-grant contexts with active controls. Other inactivity causes are unobserved.
- `10.8-12a`: Checks one Core token that read successfully before revocation. Multi-grant credentials and other resource operations are unobserved.

### RS-20 (NOT VERIFIED)

Clauses: `4.4-4`, `4.4-6`

Uncovered MUST clauses:

- `4.4-4`: Checks committed deletion on both stream semantics and a witnessed mutable consent-time edit that moves a record outside a client grant. Other ways of leaving a query remain unobserved.
- `4.4-6`: Observes retained visibility across bounded fixture writes and one explicit controlled history-loss transition. Other retention horizons and deployment-specific failure domains are unobserved.

### RS-21 (NOT VERIFIED)

Clauses: `4.4-3`, `8.12-12`, `8.12-15`, `8.12-23`, `8.12-25`, `8.12-27`, `8.12-30`, `8.12-32`, `8.16-8`

Uncovered MUST clauses:

- `4.4-3`: Reads first- and second-page cursors of an ordinary list and of a changes_since session for seeded keys, field values and instants in standard decodings only. Client-token cursors, other orderings and encrypted or hashed encodings of a position remain a review item for the implementation's cursor construction.
- `8.12-12`: Resource-server cases vary grant or owner subject, stream, fields, owner view, order, a supported owner exact filter, and adding a sync opening input. Same-subject owner scope, changing or removing filters, range or combined filters, filtered pages within sync, expansion, replacing an issued opening checkpoint, and changing the HTTP contract are unobserved. Client-role evidence checks the HTTP contract on continuation. The client hooks do not observe a deliberate query change followed by a cursor-free restart.
- `8.12-15`: Varies client grant or owner subject, stream, fields, owner view selection, order, and a supported owner exact filter one at a time. Same-subject effective scope, changing or removing filters, range or combined filters, and a change of HTTP contract are unobserved. See 8.12-25 for changes to a named view's resolved field set.
- `8.12-23`: Checks continuing a multi-instance walk and ordinary client and owner cursor binding, including a supported owner exact filter and adding a sync opening input. Same-subject owner scope, changing or removing filters, range or combined filters, filtered pages within sync, expansion, replacing an issued opening checkpoint, and changing the HTTP contract are unobserved.
- `8.12-30`: Checks the descending order of one live record and one tombstone in a single owner instance for each stream semantics. Client tokens, cross-instance ordering, ascending order and witnesses that distinguish key order from temporal order are unobserved.
- `8.12-32`: An ascending client list breaks an instant tie using two canonical keys whose code-point order differs from UTF-16 code-unit order. The fixture does not require such a pair of instance IDs. Owner reads, sync and descending order remain unobserved.
- `8.16-8`: Checks malformed page cursor, token-space mismatch and exact errors for ordinary context changes on fresh page cursors and sync checkpoints, including the addition of one supported owner exact filter. Other malformed or unrecognized tokens, owner scope within one subject, and advanced query contexts remain unobserved.

### RS-22 (NOT VERIFIED)

Clauses: `7.10-1`

Uncovered MUST clauses:

- `7.10-1`: Checks ordinary client list membership at fractional instant edges with different offsets, and separated list reads with calendar and fractional instant boundaries, invalid and missing values, and unbounded controls. Other time forms, host zones and read paths need separate evidence.

### RS-23 (NOT VERIFIED)

Clauses: `4.11-7`, `8.13-2`, `8.13-3`, `8.13-5`, `8.14-2`

Uncovered MUST clauses:

- `4.11-7`: Observes replay after restoration to the original projection, which requires retaining the effect of the redaction. Internal storage is unobserved.
- `8.13-2`: Checks fan-in reads for unique and absent keys. Fan-in with an authorized instance holding no records remains unobserved. The owner case skips if its delete variants cannot run.
- `8.13-3`: Both present and absent keys receive 400 invalid_request on fan-in reads with the selector omitted. The cases do not observe whether the server looked up the record before returning that error.
- `8.14-2`: Checks omitted selectors and a different covered instance in a disposable fan-in namespace, and successful deletes naming an encoded key and selected instance. Single-instance omission, selectors outside owner scope, rejection before lookup and key decoding edge cases remain unobserved.

### RS-24 (NOT APPLICABLE)

Clauses: `8.3-17`

Uncovered MUST clauses:

- `8.3-17`: Checks local fault captures for normal client list reads on one synthetic instance. Owner missing-binding and additional query operations remain unverified.

### RS-25 (NOT VERIFIED)

Clauses: `8.10-1`, `8.10-2`, `8.10-3`, `8.10-4`, `8.10-5`, `8.10-6`, `8.10-7`, `8.10-8`, `8.10-9`, `8.10-11`, `8.10-12`

Uncovered MUST clauses:

- `8.10-2`: Checks an out-of-scope collection and a committed in-scope control on an ordinary client list. No-change confirmations, individual scope axes, request field narrowing, collection time outside the record window and owner and discovery surfaces remain unobserved.
- `8.10-3`: Checks last_failure_at on the sampled client surfaces and in ordinary record-list captures around collections. Other failure-time signals and behavior after a controlled failed collection are unobserved.
- `8.10-4`: Checks interval alignment on the sampled client responses and exact truncation of one independently timed collection on a record list. Exact truncation on the other response surfaces remains unobserved.
- `8.10-6`: Checks returned timestamps against observation time. Repeat around a controlled collection and interval rollover to verify transition timing.
- `8.10-7`: Checks the exact frozen grant instance set and absence of stream on sampled client surfaces and comparable collection captures that attach freshness. Bound captures check membership on a populated and an empty record page with a never-collected instance in the grant. Wholly empty streams and owner-token responses remain unobserved.
- `8.10-8`: The captured client lists check null for a known never-collected instance. No case establishes uncertain operation relevance independently.
- `8.10-9`: Checks array equality on one continuation of a beginning session, with a fresh session showing changed freshness as a control. Owner-specific behavior, sessions opened from an issued checkpoint and walks through all later pages remain unobserved.
- `8.10-11`: Checks a completed in-scope client collection with committed writes. Completed no-change checks and partial progress in unfinished or failed operations remain unobserved.
- `8.10-12`: Partial. RS-25/record-list-freshness-entries-carry-no-staleness-verdict checks the freshness entries of a client record list for members Core does not define. It does not check stream listings, stream metadata or other top-level response members for a verdict.

### RS-26 (NOT VERIFIED)

Clauses: `4.3-2`, `4.3-7`

Uncovered MUST clauses:

- `4.3-2`: Observes the exact opening and resumed client sync projection for one field selection. A replacement case also observes a removed optional field. Other projections and evidence require separate cases.
- `4.3-7`: Uses an independently established amount/unit dependency on a client list read. Other dependencies and detail reads require separate fixtures.

### RS-27 (NOT VERIFIED)

Clauses: `8.2-1`, `8.2-2`, `8.2-3`, `8.2-4`, `8.2-5`, `8.2-6`, `8.2-7`, `8.2-8`, `8.2-9`, `8.2-10`, `8.2-11`

Uncovered MUST clauses:

- `8.2-1`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-2`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-3`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-4`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-5`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-6`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-7`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-8`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-9`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-10`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.
- `8.2-11`: Exercises the disposable stamp binding. Other deployed provider actions and their result formats need separate evidence.

### RS-28 (NOT VERIFIED)

Clauses: `4.7-27`, `4.7-28`

Uncovered MUST clauses:

- `4.7-28`: Checks disclosed field pointers and observed reference bindings on served records. Client cases check reliance on selected evidence. Remaining conditions include trust in each attester, every canonical proof input and no-widening decisions across all supported types. The profile publisher supplies separate evidence for its verification rules.

### RS-29 (NOT VERIFIED)

Clauses: `6.9-6`

Uncovered MUST clauses:

- `6.9-6`: An operator's own use of the data it holds in its AS or RS role is an attestation. No request, adapter fixture or client capture can show that no training job reads that data, so the suite offers no case and never reports a pass. Reproduce the review with the operator-training-use procedure: inventory training jobs and their inputs, trace a seeded synthetic dataset, and compare each use with a training grant issued to the operator as a client.

### RS-30 (NOT VERIFIED)

Clauses: `4.3-1`, `4.7-13`

Uncovered MUST clauses:

- `4.3-1`: Observes stored required fields in list, single-record, and opening and resumed sync responses. Other data response surfaces remain unobserved.
- `4.7-13`: Observes the floor in sparse list, single-record and opening and resumed sync reads. Evidence projection is unobserved.

### RS-31 (NOT VERIFIED)

Clauses: `4.7-15`

Uncovered MUST clauses:

- `4.7-15`: The HTTP case checks the refusal independently of the trace. Instrument both lookup boundaries on the target to check the ordering. Other read surfaces are unobserved.

### RS-32 (NOT VERIFIED)

Clauses: `4.7-15`, `4.7-18`

Uncovered MUST clauses:

- `4.7-15`: The HTTP case checks the refusal independently of the trace. Instrument both lookup boundaries on the target to check the ordering. Other read surfaces are unobserved.
- `4.7-18`: Compares the fetch-visible headers and parsed body apart from per-request correlation: the reply-equality duty, RS-32a, not the lookup-order duty, RS-32b. Raw wire framing and exact JSON whitespace are unobserved.

### RS-33 (NOT VERIFIED)

Clauses: `5.6-1`, `8.12-20`, `8.12-31`, `8.12-32`

Uncovered MUST clauses:

- `5.6-1`: The Source check covers the separate declaration members. Source validation does not establish how an AS or RS uses them. AS sort-field issuance is observed under 5.3-4.
- `8.12-20`: Ascending reads cover a frozen temporal field, differing offsets, sub-millisecond precision and ties. The no-field fixture covers default descending instance and key order. The opposite direction in each branch, temporal extremes and changing the declaration's cursor field after issuance remain unobserved.
- `8.12-31`: An ascending client list distinguishes sub-millisecond instants and ties across different offsets. The fixtures do not require calendar dates, temporal extrema, or a comparison containing every absent, null and invalid variant.
- `8.12-32`: An ascending client list breaks an instant tie using two canonical keys whose code-point order differs from UTF-16 code-unit order. The fixture does not require such a pair of instance IDs. Owner reads, sync and descending order remain unobserved.

### Cases for clauses outside Section 9

- `4.6-10/emission-time-stays-in-owner-envelope` (PASS) The same list and detail record omit emitted\_at for a client and include it for the owner.
- `4.3-5/owner-review-explains-envelope-identity-outside-fields` (NOT VERIFIED) Owner review explains that the identifying envelope remains visible even if the corresponding data field is withheld.
- `4.3-6/declined-envelope-omits-optional-stream-or-blocks-required-stream` (NOT VERIFIED) Declining the envelope omits an optional stream and denies a required stream, while accepting it permits issuance.
- `4.7-3/proof-covers-refs` (NOT VERIFIED) Changing only the refs of a served mapping item makes the pinned profile's offline verifier reject that item's proof.
- `4.7-8/mapping-proof-authenticates-referenced-item-and-identifier` (NOT VERIFIED) Editing the referenced item or the attester's record identifier makes the pinned profile's offline verifier reject the mapping item's proof.
- `4.2-1/append-only-retry-preserves-record-and-history` (NOT VERIFIED) A semantically equal append-only retry preserves the original record, emission time, and history.
- `4.2-2/conflicting-append-only-write-reports-producer-conflict` (NOT VERIFIED) An append-only write with different data reports a conflict and retains the original record and history.
- `4.6-6/invalid-producer-key-cannot-enter-storage` (NOT VERIFIED) The producer path rejects empty, numeric and mismatched record keys and preserves the previous record set.
- `4.4-7/unavailable-history-refuses-the-original-checkpoint` (NOT VERIFIED) Losing the state needed for a previously usable horizon returns 410 cursor\_expired.
- `4.2-4/unrecognized-semantics-gets-neither-known-write-behavior` (NOT VERIFIED) A differing rewrite on a stream with an unrecognized semantics value gets neither the append-only conflict nor the mutable-state replacement.
- `4.4-1/next-changes-since-tokens-reveal-no-seeded-key-time-or-value` (NOT VERIFIED) No next\_changes\_since token reveals a seeded key, field value or instant through a standard decoding. Only values this fixture wrote and the standard transport decodings are searched; an encrypted or otherwise private encoding that carries a position is a review item, not a result of this case.
- `4.4-2/hidden-only-change-keeps-the-sync-token-equality-relation` (NOT VERIFIED) A change only to a field outside the grant leaves the equality relation between a resumed session's token and its unchanged controls as it was.
- `4.6-12/schema-invalid-instruction-leaves-no-partial-record` (NOT VERIFIED) Schema-invalid mutable updates and inserts are refused with the prior record, sync and history unchanged, while a valid replacement becomes visible whole.
- `8.12-17/append_only-record-deleted-after-page-one-is-not-served-later` (NOT VERIFIED) A append\_only record deleted after page one of a paginated changes\_since session is absent from later pages, and the surviving record is served once.
- `8.12-17/mutable_state-record-deleted-after-page-one-is-not-served-later` (NOT VERIFIED) A mutable\_state record deleted after page one of a paginated changes\_since session is absent from later pages, and the surviving record is served once.
- `8.3-11/co-located-sparse-read-follows-the-local-required-field-set` (NOT VERIFIED) On a co-located deployment, sparse reads return exactly the requested field plus the required\_fields set that the local grant context holds.
- `8.5-5/advertised-default-resolves-at-query-base` (PASS) Protected resource metadata advertises the literal 0.1 HTTP contract, which is the default and can be selected at the advertised query base.
- `8.12-29/owner-list-uses-current-cursor-field` (NOT VERIFIED) After a declaration change, the owner list sorts by the current cursor field and keeps null and absent values last in both directions.
- `8.15-10/positive-client-context-includes-known-expiry` (NOT APPLICABLE) Authenticated separated introspection reports the independently recorded expiry for an expiring client token.
- `7.4-6/separated-client-records-omit-internal-subject` (NOT APPLICABLE) Ordinary client record results omit the distinct internal subject identifier observed in separated introspection.
- `6.6-6/unknown-detail-member` (PASS) The AS rejects an otherwise valid Core detail with an unknown member.
- `6.11-4/wildcard-must-stand-alone` (PASS) An explicit all-fields wildcard stands alone in a fields list.
- `6.11-5/resources-require-single-instance` (PASS) A resource selection is valid with omitted instance selection, but not with more than one explicit instance.
- `7.2-13/earlier-step-declaration-text-is-retained-or-bound-on-final-review` (NOT VERIFIED) Declaration text shown on a step that affected an owner choice is recorded exactly in retained consent evidence, or shown again on final review and bound in the artifact and revision.
- `7.4-4/chosen-identifier-and-receiving-client-bound-in-artifact-and-retained-evidence` (NOT VERIFIED) When the owner elects a chosen identifier, the final artifact and retained consent evidence carry the exact issued subject.id and the receiving client.
- `7.4-5/later-grant-keeps-the-subject-identifier-after-the-election-changes` (NOT VERIFIED) After one grant exists, changing the owner's identifier election does not change the client's subject.id in a later grant, from either starting election.
- `5.10-8/client-authored-values-render-as-data-in-each-sink` (NOT VERIFIED) Ordinary text with literal delimiters and entity-looking aliases keeps its visible text and introduces no active elements in each sink that shows a client-authored value.
- `8.13-7/recorded-client-detail-expansion-refusal` (NOT VERIFIED) A recorded Core client detail request that adds one expand\[\] to a working ordinary detail read returns HTTP 400 invalid\_request.
- `8.13-7a/recorded-owner-detail-expansion` (NOT VERIFIED) Where a working ordinary owner list expands a relation for the same parent and credential, the recorded owner detail expands that relation and includes the observed related record.
- `3.0-1/live-passthrough-stays-within-upstream-grant` (NOT VERIFIED) A downstream read that is served live from a synthetic upstream makes only upstream requests inside the upstream grant and returns only data inside it, with a complete upstream log and independently seeded scope.
- `5.3-8/invalid-embedded-schema-refused` (NOT VERIFIED) Accepts local fragment references and refuses a different dialect, a metaschema violation, or a nonlocal reference.
- `5.3-9/undeclared-root-required-field-refused` (NOT VERIFIED) Refuses a root required field declared only within a nested property schema.
- `5.4-4/undeclared-display-field-key-refused` (NOT VERIFIED) Refuses consent metadata keyed by a field declared only inside a nested schema.

### Uncovered MUST clauses under no Section 9 item

143 MUST-level clauses have no case AND summarize to no Section 9 item, so no heading above lists them. They are counted in the clause numbers at the top of this report, so without this list the denominator would move for reasons the reader cannot look up. These clauses are gaps in Section 9's conformance list.

- `2.5-1`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `3.0-1`: Operator-held records of a synthetic upstream grant, its complete request log and two downstream reads show the RS staying inside the grant for those reads. Requests are matched to a read only by time. Other routes, grants, a live upstream platform and the credential the RS presents upstream are not covered. A read the log shows served from held data is not judged.
- `4.2-1`: Checks producer retries and conflicts in an isolated append-only stream. Owner detail and sync prove externally visible preservation. Independently supplied durable counts check internal writes when the adapter can observe them.
- `4.2-2`: Uses the defining write interface to observe the producer conflict. Review the owner notification surface for its separate SHOULD.
- `4.2-4`: Needs a disposable stream whose stored semantics value the RS cannot recognize, arranged through the deployed registration path. The case compares one differing producer rewrite and the owner detail read against append_only and mutable_state controls. List reads, sync deltas and deletes on that stream are unobserved. A refusal that leaves the stored record alone counts as not interpreting it.
- `4.3-3`: Observes stored null and withheld members on sparse reads and opening sync. The absence case also observes resumed sync when the write fixture is supplied. Other data response surfaces remain unobserved.
- `4.3-5`: Observes one rendered, field-restricted owner review, with successful approval as its control. Other review surfaces are unobserved.
- `4.3-6`: Observes ordinary optional and required decisions with a separately accepted control stream. Other owner-review bindings are unobserved.
- `4.3-8`: Checks refusal on the restricted amount read, including a mutant that exposes the unit. Other disclosure surfaces are unobserved.
- `4.4-1`: Searches tokens issued after a populated session, an empty session and a change session for seeded keys, field values and instants in standard decodings only (percent, base64, base64url, hex, dotted segments, text and fixed-width integer forms). An encrypted, hashed or private encoding of a position cannot be excluded this way and is a review item for the implementation's token construction.
- `4.4-2`: Compares the equality relation between a resumed session's token and its unchanged controls before and after a field change outside the grant, then proves the visible change is delivered. Token ordering, other hidden-change kinds (hidden records, an owner scope change) and equality across many sessions are not exercised; when a server mints a fresh token on every read equality carries no signal and the case passes on that basis.
- `4.4-5`: Checks a never-visible record edited outside the window, an always-out-of-window deletion, and a key inserted and deleted between horizons.
- `4.4-7`: Observes an unavailable old owner horizon and proves a fresh checkpoint still works. Other contexts and reasons for losing history are unobserved.
- `4.6-1`: Exercises matching key-only and mismatched delete data for a simple key on both stream semantics. Covers missing and mismatched simple keys. Compound keys need a separate fixture.
- `4.6-2`: Checks the RS response and path round trip. Validate producer declaration and canonicalization independently for the source role.
- `4.6-5`: Checks compound identity and exact single-key spelling for independently seeded case and Unicode variants.
- `4.6-6`: Uses the normal insert path for empty and numeric simple keys. Compound components and additional write profiles require separate fixtures.
- `4.6-9`: Checks simple-key mismatches on insert and delete using independently read stored records. Compound order and concurrent observations remain unverified.
- `4.6-10`: Compares live list and detail envelopes for owner and client. Tombstones and expanded records require separate cases.
- `4.6-12`: Observes whole-record writes through the fixture producer path: three schema-invalid updates and one invalid insert are refused with detail reads, sync and any exposed durable counts unchanged, and a valid replacement is visible whole. Partial-update instruction forms and a concurrent read forced at the commit boundary are not exercised.
- `4.6-13`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `4.7-2`: Inspects evidence on client-token list and detail reads. Seed profile-supported evidence on owner reads to assess that context.
- `4.7-3`: Credited only for the one pinned profile revision and its independent offline verifier, on a client-token detail read the target served. Needs a conforming control, a verifier that rejects a changed covered value, and an item of the pinned type with refs. Other types, owner reads and list reads are unobserved.
- `4.7-4`: Inspects evidence on client-token list and detail reads. Seed profile-supported evidence on owner reads to assess that context.
- `4.7-5`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `4.7-6`: Pending evidence procedure: evidence-profile-record-binding.
- `4.7-7`: Pending evidence procedure: evidence-profile-record-binding.
- `4.7-8`: Credited only for the one pinned profile revision and its independent offline verifier, on a client-token detail read the target served. Needs the mapping item to name a delivered item by local id, a conforming control, and a profile fixture that can substitute the referenced item and the attester's record identifier. Other types, owner reads and absolute-URI naming are unobserved.
- `4.7-9`: Observes a failed direct binding and an unrecognized type on one record read. Composed resource_server mapping chains (missing or unverifiable mapping item, untrusted mapping attester) and conclusions beyond the application's reported provenance evidence ids remain unobserved.
- `4.7-10`: Observes a self-asserted verification member on items that do not verify, against a verified control. Other self-assertions (a different member name, an absent proof) and client-side quarantine policy remain unobserved.
- `4.7-11`: Inspects evidence on client-token list and detail reads. Seed profile-supported evidence on owner reads to assess that context.
- `4.7-12`: Observes that no request reaches an absolute URI named in refs of an item whose type the application has no profile for. The branch where a supported profile defines authenticated, integrity-bound retrieval, and URIs under other members, remain unobserved.
- `4.7-14`: The trace checks the successful prerequisite decisions for an ordinary consented list denial. Syntax refusal, inactive grants, and unauthorized stream branches require separate receipts.
- `4.7-16`: Checks refusal of a mixed fieldset on a list read.
- `4.7-17`: Requires exactly the denied generated field identifiers in the message. Free-form prose does not expose a general list of all referenced field names.
- `4.7-19`: Observes record data in sparse list, single-record and opening and resumed sync reads. Evidence projection is unobserved.
- `4.7-20`: The case reads a field-narrowed grant and checks that no returned record carries a field outside the grant's allowlist. It does not exercise a request-time `fields` selection or an `expand`ed relation.
- `4.7-22`: Uses a client record whose granted omitted field changes without widening the delivered projection. Other query contexts are unobserved.
- `4.7-23`: Checks client page cursor and sync checkpoint binding to independent grants and sparse field selections. The cases use one disposable fixture and a limited set of field selections.
- `4.7-24`: Checks that covers pointers name only present served data. Inspect proof inputs, references, item counts and cross-read changes under the evidence profile to establish the rest of no widening.
- `4.7-25`: Checks unique withheld markers in a controlled nonempty series. Opaque or derived leaks, other callers and other evidence types require their registered profiles.
- `4.7-26`: Compares stable data and evidence before and after a hidden edit, with unchanged and visible controls. Count and timing signals across other deployments and probabilistic proofs remain unobserved.
- `4.7-29`: Checks the closed item shape for verification markers. Submit an independently invalid proof through the deployment evidence input to observe whether the RS passes it through.
- `4.7-30`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `4.10-1`: The value lives in a record's `data.blob_ref`, so the case reads served records for the blob fixture's grant. It judges media-type STRUCTURE only: a registered top-level type or a well-formed `x-` token, a `/`, and a subtype made of RFC 6838 restricted-name characters (parameters are not validated). It does not consult the live IANA registry, so a well-formed but unregistered subtype passes, and it observes only the records that fixture exposes. A `mime_type` that is present but not a string fails; a `blob_ref` with no `mime_type` skips. No Section 9 item covers it, so `requirementIds` stays empty; the case is filed under RS-1 because the blob fixture is its surface.
- `4.11-1`: Covers same-source detail references for adapter-supplied restricted grant variants. Seed one allowed target and vary instance, resource, time and key access individually for complete coverage.
- `4.11-2`: Compares an allowed owner scope with one excluding the target, with direct readbacks for both. Each scope dimension and internal grant synthesis require separate deployment observations.
- `4.11-3`: Observes acceptance and automatic target reads on a top-level reference in a list result. Explicit follow actions, other placements and detail reads remain unobserved.
- `4.11-4`: Shows client horizon and post-first-page deletion behavior for one target. Owner and other authorization constraints require separate fixtures.
- `4.11-5`: Shows a referring record redelivered when only deletion of its target changes the projection.
- `4.11-6`: Exercises a client page with a target deleted after the first page. Owner-token contexts are unobserved.
- `4.11-8`: Exercises the redaction exception in one client context with a restored target.
- `4.11-9`: Observes one original checkpoint after independently removing its target dependency history, with a fresh control. Other unavailable dependency and redaction histories remain unobserved.
- `5.3-8`: AS admission samples the dialect, six metaschema violations, local fragment references, absolute and relative-document $ref, and remote $dynamicRef. Other metaschema violations and schema positions for references remain unobserved. The Source runner checks its pinned declaration separately.
- `5.3-10`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `5.4-5`: Observes an ordinary fixture selection through a loopback code flow. Other supported selection shapes and binding-specific display surfaces remain unobserved.
- `5.6-4`: The published flag alone does not establish what the records can contain. Review the source's period semantics and representative full records.
- `5.6-9`: Checks the declared owner-entered date meaning and a controlled source-date fallback when the date has no declared meaning. Equivalent localized wording and its comprehensibility need human review.
- `5.8-4`: The AS case refuses an unrecognized view URI at issuance. The RS case reads as an owner with a URI that contains a published view id and requires a refusal while the published id is served. Core fixes no error code for an unknown view, so any 4xx counts there. The client case gives the application a selection that names a view by an arbitrary URI-like string and requires the captured authorization request (query, form or pushed request) to carry exactly that string; the fixture approves any view string, so no 4xx decides it. A client that cannot select by view, refuses an identifier or sends no view is unresolved, and request objects or other shapes the fixture cannot read are not covered. How an AS or RS treats an unrecognized view beyond refusal, such as in consent display, is not observed.
- `5.10-8`: Machine half only: the same inert comparison for client display name, purpose description and client claim in each reported sink. Human review of construction and of every sink, including link targets and unreported sinks, remains required.
- `6.1-8`: Checks an ordinary Core result against the captured displayed URI targets. Repeat for registered and locally overridden identities and refresh results.
- `6.6-1`: Checks a nonempty description on an outgoing custom-purpose request. Owner comprehension requires human review.
- `6.6-5`: The case covers an undefined top-level member of an ordinary Core detail. Repeat with a supported companion type and demonstrate that its defined members still reach review.
- `6.7-5`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `6.8-5`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `6.8-6`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `6.8-7`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `6.8-8`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `6.8-9`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `6.8-10`: Pending evidence procedure: processing-registration-erasure.
- `6.8-11`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `6.8-12`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `6.8-13`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `6.8-14`: Pending evidence procedure: processing-recipient-registration.
- `6.8-15`: Pending evidence procedure: processing-recipient-registration.
- `6.8-16`: The obligation binds how a party holds, uses or disposes of data after delivery, or its internal handling of lifecycle state, which neither the target adapter nor the client fixture observes.
- `6.8-17`: Pending evidence procedure: processing-recipient-registration.
- `6.8-18`: The obligation governs what the authorization server shows or retains during owner review, which the black-box adapter cannot observe.
- `6.11-6`: Checks distinct floors against a retained declaration read before final review. Review authorization traces when the deployment can change the source declaration during consent.
- `6.11-7`: Checks the exact allowlist of two retained streams with different floors. Review other declared selection capabilities and field ceilings when applicable.
- `6.11-8`: Checks the actual grant for both a key-only floor and a floor with a required property outside the key. The synthetic empty-floor wire representation is assessed separately.
- `6.11-9`: Distinguishes the declared floor from a primary key, the client minimum, an observed empty stream and a later revision. Repeat with the same floor under both stream-necessity settings.
- `6.11-10`: Captures the displayed floors on the exercised consent surface. Review the rendered explanation that every projected record retains these fields.
- `6.11-11`: Checks the exact floors on the approval artifact and revision input for two streams. Review how the deployed mutation validates the retained revision and detects stale approvals.
- `6.11-12`: Checks both floors in the consent evidence retained by the issuing transaction. Verify the deployment's separately declared restore paths.
- `6.11-13`: Checks a non-empty resolved selection with a non-empty floor. Check that zero-field narrowing cannot omit the primary key and other required fields across the supported consent paths.
- `6.11-15`: Checks syntax and exact bounds for selected Core calendar and fractional instant vectors. Other RFC 3339 and private-capability variants are unobserved.
- `6.11-16`: Checks public declarations for both bound types. Private declaration capability and additional RFC 3339 variants require separate authorized evidence.
- `6.11-17`: Checks public declarations for both bound types. Private declaration capability and additional RFC 3339 variants require separate authorized evidence.
- `6.11-18`: Checks syntax and exact bounds for selected Core calendar and fractional instant vectors. Other RFC 3339 and private-capability variants are unobserved.
- `6.15-15`: One job requires a returned title under an unchanged grant. Other application requirements remain unobserved.
- `6.16-21`: Checks a configured expiry on final review after narrowing the data time window. Other expiry policies and equivalent date wording need separate evidence.
- `7.0-3`: For each supported companion that expands a detail, approve one permitted outcome and decline another. Compare each request identifier with its documented correlation in the recorded outcomes.
- `7.2-3`: Checks a non-empty floor at initial issuance and an issuance after a declaration revision. A target that requires a fresh review on revision change still needs a capture of the fresh decision.
- `7.2-4`: Compares the same synthetic Core grant at initial and refresh delivery after the declaration changes. Other later authorization results and companion bindings need an equivalent capture.
- `7.2-9`: Checks displayed client metadata against the artifact and its recipient identity in one ordinary approval. Repeat for fallback, verified and software-statement identities.
- `7.2-13`: Compares declaration text rendered on earlier steps that affected an owner choice with retained consent evidence, or with its repeat on final review and the artifact and revision bindings. Steps the fixture does not report are unobserved.
- `7.4-2`: Checks repeated consent and two independent sectors for one synthetic subject and instance scope. Grantor IDs, reassignment to other subjects, and all response channels remain unobserved.
- `7.4-3`: Methodology review only. A reviewer assesses the identifier derivation design: how a client could invert or relate its identifier to an internal or another client's identifier, the secret or random source, and the namespaces. The finding states an explicit outcome and its partial scope. Sample identifiers cannot establish non-reversibility.
- `7.4-4`: Compares the issued subject.id and receiving client with the final artifact and retained consent when the owner elects a chosen identifier. It is skipped when the deployment offers no such election.
- `7.4-5`: Compares subject.id across two approvals around an election change, starting from each election. It is skipped when the deployment offers no chosen identifier.
- `7.4-6`: Checks a list response with a distinct synthetic internal subject. Other disclosure surfaces are unobserved.
- `7.7-1`: The AS cases change the declaration revision while the grant schema version and HTTP contract stay fixed. The client cases show the pinned HTTP contract does not follow a version-looking base path. The document release axis, the client's use of grant.version and each role's version decision points still need independent variation and review.
- `7.8-2`: The separate publisher check compares one successor's reads at the first token's deadline, including supported cache and signed URL paths. Other grants, artifact policies and bindings require their own evidence.
- `7.10-2`: The RS cases check separated list reads with calendar and fractional instant boundaries, invalid and missing values, and independently observed unbounded controls. The AS cases cover refusal of an impossible date and a malformed instant, acceptance of lowercase input, and issuance of a window that retains a real leap second, its offset and precision. They also cover refusal of :60 on an invalid UTC day or minute. -00:00 and other RFC 3339 forms are unobserved for the AS, as are other time forms, host zones and read paths for the RS.
- `7.14-1`: The client probe covers a retention deadline that overlaps a conservative time bound. The AS cases read the stop-use deadline as the effective time plus 48 elapsed hours and show a deletion date only from a reported receipt. The AS's own clock uncertainty (skew, rollback, restored state) and the reconciliation and retry limits remain unverified, as do other client limits.
- `8.0-1`: Exercises discovery and granted stream, record and attachment reads. Each remaining Section 8 operation and each independent client/server pair needs its own observations.
- `8.3-2`: Checks a list response with a distinct synthetic internal subject. Other disclosure surfaces are unobserved.
- `8.3-3`: Checks ordinary Core instance mappings and a malformed response in one separated list read. Other operations and token contexts are unobserved.
- `8.3-4`: Compares two sources in one issuer, subject and client scope. Repeat across every deployed issuance path.
- `8.3-5`: Checks a known owner scope spanning two sources on the ordinary owner path.
- `8.3-6`: Checks ordinary Core client and owner captures across two sources. Additional sources, token paths, and source-join variants require separate captures.
- `8.3-7`: Checks local fault captures for normal client list reads on one synthetic instance. Owner missing-binding and additional query operations remain unverified.
- `8.3-10`: Checks an independently changed current schema on a sparse separated list read. Other fallback inputs, current declaration changes and read surfaces need separate evidence.
- `8.3-11`: Co-located deployments only: compares sparse reads with the required_fields set read from the local grant context. Without a control that changes the current declaration, the case cannot prove the RS did not consult it; the separated counterpart is 8.3-10.
- `8.3-12`: Checks five isolated field-floor faults on a separated list request. Check co-located state and other read surfaces separately.
- `8.3-13`: Checks five isolated field-floor faults on a separated list request. Check co-located state and other read surfaces separately.
- `8.3-14`: Checks five isolated field-floor faults on a separated list request. Check co-located state and other read surfaces separately.
- `8.3-15`: Checks five isolated field-floor faults on a separated list request. Check co-located state and other read surfaces separately.
- `8.3-16`: Checks an independently changed current schema on a sparse separated list read. Other fallback inputs, current declaration changes and read surfaces need separate evidence.
- `8.3-18`: Checks the initial normal Core token response. Repeat for every other client-facing result channel.
- `8.3-20`: The obligation binds a profile, a registry or an evidence mechanism that Core leaves to a companion document, so no Core wire behavior exists to observe.
- `8.4-3`: The AS refuses an unknown detail beside a valid Core detail. Other supported authorization entry points and an unknown detail submitted alone require equivalent evidence.
- `8.5-4`: Checks for a granularity declaration when sampled client responses or ordinary collection captures attach freshness.
- `8.5-6`: Observes discovery when the metadata response carries no PDPP-Version header or an unrelated one, against a matching-header control. Discovery through a 401 challenge's resource_metadata parameter and whether the application sends PDPP-Version on the metadata request remain unobserved.
- `8.12-4`: Observes a client list with a mixed granted and denied fieldset and an owner list pairing one declared view with one schema field. Other fieldsets and selector pairs remain unobserved.
- `8.12-17`: Deletes a not-yet-served record after page one of an owner changes_since session on each stream semantics and checks later pages. A client-token session is observed by the resumed-session horizon case 8.L2255a/resumed-sync-freezes-writes-and-tracks-deletions, which deletes a record after page one and checks the old session's later pages. Deletion followed by reinsertion during the session is judged under 8.L2255d. See 8.12-28 for the next session.
- `8.12-29`: Uses passive captures of a six-record synthetic stream in both owner sort directions after a declaration change, with the historical client grant as a control. Checks instance and key ties and null and absent values. Other cursor field types and page boundaries are unobserved.
- `8.13-6`: Partial. RS-23/client-detail-refuses-instance-outside-grant names a handle the grant never lists, which need not exist. It does not name an existing instance outside the grant, so a server that serves a record from another instance it recognises is not caught. Owner scope is not exercised.
- `8.13-7`: Checks the wire refusal defined in §8.12 for one ordinary client detail read with expand[]. Declaration lookup order and other detail contexts require further evidence.
- `8.14-3`: A fresh detail read of the deleted record is not found and a fresh list read to the end no longer carries it. Permanence across a restart and over time is not observable through exchanges.
- `8.15-7`: The clock and signed delivery are verified on the declared loopback authority. Supply independent expiry evidence for each deployed storage authority.
- `8.15-10`: Checks one expiring Core client access token. Owner and other supported expiring token types need separate captures.
- `9.4-1`: Partial. Run --check-classification on the shareable report. It compares the kind and roles of each held-data assertion (scenarios P, C and D) with the pinned plan. It does not check the onward-disclosure assertions (O scenarios), which 9.5-1 covers.
- `9.5-1`: Partial. Run --check-classification on the shareable report. It compares the kind and roles of each onward-disclosure assertion (O scenarios) with the pinned plan. It does not check the held-data assertions (P, C and D scenarios), which 9.4-1 covers.
- `10.2-3`: The RS records path is exercised with cached results beyond 60 seconds and beyond an earlier token exp. In-flight positives cross each limit on both records and signed-blob reads. Other RS surfaces and standalone replay remain unverified.
- `10.2-11`: The locked text labels this paragraph non-normative and describes an expectation for a future specification.
- `10.4-1`: Binds the Collection Profile's INTERACTION channel, which Core's HTTP surface does not expose; logs and persisted state are outside what a black-box client can read.
- `10.8-11`: Records of a retried request with a credential whose revocation took effect are compared with the retained request and the durable instruction records. A path with no recorded retry, and any credential field the retained request does not store, remain unverified. The verdict rests only on sanitized records the operator already holds. The suite sends no request, so any condition missing from those records stays unverified.
- `12.3-1`: Whether a stream name "encodes predicate logic" is a semantic judgement no static check settles. The paragraph is headed "(non-normative)" yet carries a MUST NOT; recorded at the keyword's level and flagged for the spec lock.
- `12.4-1`: Checks a Core RS list extension against its independent grant projection. The AS case compares ordinary grants frozen while an optional extension is enabled against owner-approved terms retained outside the AS (streams, fields, required fields, instances, resources, window, access mode, purpose, expiry and processing permissions). It runs only when the operator names the enabled extension and supplies those grants and terms; otherwise the AS role stays unresolved. Grants the operator did not supply, extension behavior at read time, and approvals the suite cannot retain independently are not covered.
- `12.4-2`: Checks metadata discovery for an independently exercised optional Core freshness capability. The AS cases compare the advertised revocation endpoint and the lifecycle recovery detail type with the AS's own configuration. Other capabilities and companion claims require authoritative registration and deployment evidence.
- `12.4-3`: Observes unknown members of several JSON types in resource metadata and in AS metadata. Unknown capabilities inside known members, token responses and other metadata documents, and a malformed known-field parse-failure control remain unobserved.


## Sampled passes

### 4.6-10 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- 4.6-10/emission-time-stays-in-owner-envelope · The same list and detail record omit emitted\_at for a client and include it for the owner. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 200, #3 GET /v1/streams/\*/records/\* (query: instance\_id) → 200, #4 GET /v1/streams/\*/records/\* (query: instance\_id) → 200)

### 4.7-20 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-2/field-projection-not-exceeded · Records returned under a field-narrowed grant carry no field outside the grant's fields allowlist. (#1 GET /v1/streams/\*/records → 200)

### 4.10-1 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-1/blob-ref-mime-type-valid · Every blob\_ref.mime\_type on the records served for the blob fixture's grant is a valid media type. (#1 GET /v1/streams/\*/records → 200)

### 5.10-9 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-15/client-metadata-projection-closed · Client-token stream metadata exposes only granted fields and omits current view/relationship/query capability. (#1 GET /v1/streams/\* → 200)

### 7.2-5 (authorization-server) · PASS

A pass means every tested example passed.

Tested on

- AS-32/token-response-required-fields-agree-with-authenticated-rs · The client and authenticated RS receive the same required-field sets for the issued grant. (#1 POST /\*/\*/\* → 200, #2 POST /\*/\*/\* → 200)

### 8.3-9 (authorization-server) · PASS

A pass means every tested example passed.

Tested on

- AS-3/resolved-grant-matches-observable-schema-fields · Introspection of a Core client token carries one complete Section 7 grant with its explicit required\_fields. (#1 POST /\*/\*/\* → 200)

### 8.12-9 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-10/oversized-limit-clamped-with-warning · A limit above the maximum returns a bounded page with a limit\_clamped warning, not an error and not a silent truncation. (#1 GET /v1/streams/\*/records (query: limit) → 200)

### 8.16-7 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-19/expired-grant-refused · A token bound to an expired grant is refused with 401 and Bearer error=invalid\_token. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 401)
- RS-19/revoked-grant-refused · A token that read successfully is refused by the resource server after its grant is revoked, no later than the 60-second propagation ceiling. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 401, #3 GET /v1/streams/\*/records → 200)

### 8.17-5 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-11/alternate-identifiers-are-not-coerced · Alternate identifiers never serve records under a different selected contract. (#1 GET /v1/streams/\*/records → 400, #2 GET /v1/streams/\*/records → 400, #3 GET /v1/streams/\*/records → 400, #4 GET /v1/streams/\*/records → 400)

### 8.17-7 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-11/unsupported-version-rejected · An unsupported HTTP contract identifier returns 400 unsupported\_version without selecting a contract. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 400)
- RS-11/http-contract-confirmation-on-read · An absent or exact PDPP-Version selects 0.1 on a read, and a quoted identifier is rejected without selection. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 200, #3 GET /v1/streams/\*/records → 400)

### 8.17-10 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-11/http-contract-confirmation-on-read · An absent or exact PDPP-Version selects 0.1 on a read, and a quoted identifier is rejected without selection. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 200, #3 GET /v1/streams/\*/records → 400)
- RS-11/exact-version-and-response-confirmation-variants · Whitespace around 0.1 is allowed, invalid field syntax selects no version, and selected errors and HEAD responses confirm 0.1. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 400, #3 GET /v1/streams/\*/records → 400, #4 GET /v1/streams/\*/records → 400, #5 GET /v1/streams/\*/records → 400, #6 GET /v1/streams/\*/records → 400, #7 GET /v1/streams/\*/records (query: \*) → 400, #8 HEAD /v1/streams/\*/records → 200)

### 8.17-11 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-11/unsupported-version-rejected · An unsupported HTTP contract identifier returns 400 unsupported\_version without selecting a contract. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 400)
- RS-11/http-contract-confirmation-on-read · An absent or exact PDPP-Version selects 0.1 on a read, and a quoted identifier is rejected without selection. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 200, #3 GET /v1/streams/\*/records → 400)
- RS-11/exact-version-and-response-confirmation-variants · Whitespace around 0.1 is allowed, invalid field syntax selects no version, and selected errors and HEAD responses confirm 0.1. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 400, #3 GET /v1/streams/\*/records → 400, #4 GET /v1/streams/\*/records → 400, #5 GET /v1/streams/\*/records → 400, #6 GET /v1/streams/\*/records → 400, #7 GET /v1/streams/\*/records (query: \*) → 400, #8 HEAD /v1/streams/\*/records → 200)

### 8.17-13 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-11/unsupported-version-rejected · An unsupported HTTP contract identifier returns 400 unsupported\_version without selecting a contract. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 400)
- RS-11/http-contract-confirmation-on-read · An absent or exact PDPP-Version selects 0.1 on a read, and a quoted identifier is rejected without selection. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 200, #3 GET /v1/streams/\*/records → 400)
- RS-11/exact-version-and-response-confirmation-variants · Whitespace around 0.1 is allowed, invalid field syntax selects no version, and selected errors and HEAD responses confirm 0.1. (#1 GET /v1/streams/\*/records → 200, #2 GET /v1/streams/\*/records → 400, #3 GET /v1/streams/\*/records → 400, #4 GET /v1/streams/\*/records → 400, #5 GET /v1/streams/\*/records → 400, #6 GET /v1/streams/\*/records → 400, #7 GET /v1/streams/\*/records (query: \*) → 400, #8 HEAD /v1/streams/\*/records → 200)

### 8.17-14 (resource-server) · PASS

A pass means every tested example passed.

Tested on

- RS-11/unsupported-version-is-not-echoed · An unsupported requested identifier is never echoed as selected. (#1 GET /v1/streams/\*/records → 400)


## Review evidence

These packets record human findings for the specified role and deployment. The governance review uses these findings.

| Clause or procedure | Role | Finding | Claim | Artifact SHA-256 | Reviewed by | Date |
| --- | --- | --- | --- | --- | --- | --- |
| — | — | — | No review evidence attached. | — | — | — |

### MUST clause evidence by role

| Role | Passed cases | Passed review | Inapplicable | Pending evidence | Failed |
| --- | --- | --- | --- | --- | --- |
| resource-server | 24 | 0 | 13 | 162 | 2 |
| authorization-server | 11 | 0 | 10 | 344 | 9 |

### Governance review readiness

Overall: **failed**. Status decisions follow GOVERNANCE.md Section 5.

| Role | Readiness | Missing registered cases | Reviewed numbered MUSTs | Pending numbered MUSTs | Pending scenario assertions | Failed scenario assertions |
| --- | --- | --- | --- | --- | --- | --- |
| resource-server | failed | 0 | — | RS-2, RS-3, RS-4, RS-5, RS-9, RS-11, RS-12, RS-14, RS-16, RS-17, RS-18, RS-20, RS-21, RS-22, RS-23, RS-25, RS-26, RS-27, RS-28, RS-29, RS-30, RS-31, RS-32, RS-33 | 17 | 0 |
| authorization-server | failed | 0 | — | AS-3, AS-4, AS-5, AS-6, AS-7, AS-8, AS-10, AS-12, AS-13, AS-16, AS-20, AS-21, AS-22, AS-23, AS-25, AS-26, AS-28, AS-30, AS-31, AS-32, AS-33, AS-34, AS-36, AS-37, AS-38, AS-39, AS-40, AS-41, AS-42, AS-43, AS-44, AS-45, AS-46, AS-47, AS-48, AS-49, AS-50, AS-51, AS-52, AS-53, AS-54, AS-55, AS-56, AS-57 | 62 | 0 |

## Held-data and independent-recipient scenarios

| Core case | Assertion | Observation | Executable verdict | Evidence by role | Evidence or procedure |
| --- | --- | --- | --- | --- | --- |
| P1 Owner withdrawal at the AS | AS-41/P1-owner-withdrawal-requires-each-disposition | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| P1 Owner withdrawal at the AS | AS-41/P1-withdrawal-records-each-owner-disposition | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P1 Owner withdrawal at the AS | AS-42/P1-keep-then-owner-erasure | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P1 Owner withdrawal at the AS | AS-42/P1-keep-permits-held-data | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P1a Package with an ended child | AS-44/P1a-package-delete-includes-ended-child | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P1a Package with an ended child | AS-44/P1a-partial-package-delete-preserves-recorded-clocks | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P1a Package with an ended child | AS-44/P1a-partial-multi-grant-action-records-each-grant | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| P2 One package child | AS-26/P2-package-sibling-remains-readable | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P2 One package child | P2 | protocol-visible | UNVERIFIED | resource-server: pending |  |
| P3 Narrowing | AS-46/P3-narrowing-erases-old-grant-and-binds-new-fields | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P3 Narrowing | P3.owner-disposition-terms | adapter-observed | UNVERIFIED | authorization-server: pending | Stage a narrower grant but pause before approval. Read the actual owner review. Keep describes surviving use and its retention limit. Delete describes erasure of the old copy and scope. Exercise both branches under the reviewed revision. |
| P4 Revocation at the owner's direction | AS-25/P4-current-family-token-records-owner-delete | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| P4 Revocation at the owner's direction | AS-25/P4-family-delete-without-owner-receipt-date | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| P4 Revocation at the owner's direction | AS-25/P4-superseded-refresh-public-authentication | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P4 Revocation at the owner's direction | AS-25/P4-superseded-refresh-confidential-authentication | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P4 Revocation at the owner's direction | AS-44/P4-revocation-completes-after-durable-request-crash | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| P4 Revocation at the owner's direction | AS-44/P4-family-delete-survives-takeover-and-reopen | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| P5 Token revocation without a disposition | AS-25/P5-family-refresh-without-disposition | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P5 Token revocation without a disposition | AS-25/P5-family-access-without-disposition | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P5 Token revocation without a disposition | AS-25/P5-standalone-access-without-disposition | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P5 Token revocation without a disposition | P5.all-family-members | protocol-visible | UNVERIFIED | authorization-server: pending | Create a supported multi-grant refresh family. Revoke the current family credential without a disposition, then query each member. Every member is revoked/permitted. Repeat for a supported superseded family credential.. Applies when: The deployment supports multi-grant refresh families. |
| P6 Expiry | AS-42/P6-ordinary-expiry-permits-held-data | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P6 Expiry | AS-42/P6-advance-erasure-at-expiry | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P6 Expiry | AS-42/P6-expired-grant-permits-held-data | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P6 Expiry | AS-42/P6-advance-election-effective-at-expiry | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P6 Expiry | P6.processing-expiry | protocol-visible | UNVERIFIED | authorization-server: pending | For each registered supported processing profile, issue authority with a grant expiry and show usable processing before expiry. At expiry, exercise every supported issuance path and attempt continued use. No authority lasts past the reviewed expiry.. Applies when: The deployment supports a registered processing profile. |
| P6 Expiry | P6 | protocol-visible | UNVERIFIED | resource-server: pending |  |
| P7 Security revocation | AS-46/P7-security-revocation-offers-later-disposition | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| P8 Refresh replay | AS-20/P8-refresh-replay-preserves-held-data-state | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| P9 AS decommission | AS-46/P9-decommission-shows-undelivered-erasure | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| P9 AS decommission | AS-46/P9-decommission-distinguishes-four-disposition-stages | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| C1a Retry after a failed attempt | AS-39/C1a-admits-lifecycle-query-per-retry-interval | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| C4 Deletion bound | C4.owner-deletion-date | adapter-observed | UNVERIFIED | authorization-server: pending | Observe the AS owner display after delivery and before any received report. It shows no receipt-based deletion date. If a received report is sent, check that the displayed deletion date uses the reported first receipt. |
| C7 Processing cessation | C7.each-supported-profile | protocol-visible | UNVERIFIED | authorization-server: pending | Read each registered profile identifier, version and cessation bound. Use one acquisition covered by an ordinary grant and by a same-client processing grant. Issue authority before effective erasure and exercise new issuance and old authority after it. New authority excludes covered data and old authority stops within the profile bound.. Applies when: The deployment supports a registered processing profile. |
| C7 Processing cessation | C7.owner-stop-time | adapter-observed | UNVERIFIED | authorization-server: pending | For each supported permission, observe the AS owner display for an erasure instruction covering data also covered by a same-client processing grant. Check that it shows the time by which processing of that data stops under the registered defining profile and version.. Applies when: The deployment supports a registered processing profile. |
| C9 Legal retention | AS-42/C9-retained-until-accepts-only-three-forms | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| C9 Legal retention | AS-42/C9-legal-hold-display-and-correction-history | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| D1 Restore safety | AS-44/D1-main-store-restore-never-revives-erased-grant | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1 Restore safety | AS-44/D1-stale-advance-election-never-establishes-erasure | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1 Restore safety | RS-3/D1-restored-records-refuse-revoked-grant-after-cache-bound | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1 Restore safety | AS-44/D1-stale-replica-never-promotes-obsolete-advance-election | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1 Restore safety | AS-44/D1-restored-history-cannot-compute-a-positive-introspection | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1 Restore safety | AS-44/D1-in-flight-introspection-rechecks-history-at-takeover | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| D1 Restore safety | AS-44/D1-ids-are-not-reused-after-restore | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| D1 Restore safety | AS-44/D1-pairwise-identifier-survives-restore | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| D1a Restore across issuance paths | RS-3/D1a-restored-cache-keeps-original-lifetime | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1a Restore across issuance paths | RS-3/D1a-restored-cache-honors-original-read-deadline | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1a Restore across issuance paths | RS-3/D1a-late-positive-introspection-cannot-authorize-records | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1a Restore across issuance paths | RS-3/D1a-late-positive-introspection-cannot-authorize-signed-blob | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1a Restore across issuance paths | RS-3/D1a-late-introspection-past-token-expiry-records | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1a Restore across issuance paths | RS-3/D1a-late-introspection-past-token-expiry-signed-blob | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1a Restore across issuance paths | RS-3/D1a-positive-cache-expires-by-sixty-seconds | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1a Restore across issuance paths | RS-3/D1a-positive-cache-never-outlives-token-exp | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1a Restore across issuance paths | RS-3/D1a-clock-rollback-keeps-original-cache-lifetime | protocol-visible | UNVERIFIED | resource-server: pending |  |
| D1a Restore across issuance paths | AS-44/D1a-no-authorization-code-issuance-from-restored-history | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1a Restore across issuance paths | AS-44/D1a-no-device-code-issuance-from-restored-history | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1a Restore across issuance paths | AS-44/D1a-no-token-redelivery-issuance-from-restored-history | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1a Restore across issuance paths | AS-44/D1a-refresh-cannot-revive-revoked-grant | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1a Restore across issuance paths | AS-44/D1a-restored-token-cannot-authenticate-lifecycle-write | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1a Restore across issuance paths | AS-44/D1a-package-fanout-cannot-revive-revoked-child | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D1a Restore across issuance paths | AS-44/D1a-no-second-code-redemption-or-single-use-window | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D2 Lifecycle authentication | AS-39/D2-expired-token-and-indistinguishable-grant-errors | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D3 Recovery after lifecycle compromise | AS-47/D3-recovery-only-queries-and-writes-covered-grants | protocol-visible | UNVERIFIED | authorization-server: pending |  |
| D4 History loss | AS-44/D4-history-loss-pends-owner-action-and-fails-closed | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| D4 History loss | AS-44/D4-owner-discloses-durability-and-cache-limits | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| D4 History loss | D4.loss-across-other-enforcement-paths | adapter-observed | UNVERIFIED | authorization-server: pending, resource-server: pending | Under detected history loss, exercise every enabled enforcement path besides the lifecycle query, refresh and introspection probes. Include authorization codes, device codes, pending delivery, direct fan-out and any registered processing profile. Check ordered recovery before any pending owner action can appear complete.. Applies when: The role has another enabled enforcement path. |
| D4 History loss | D4.outside-evidence-and-suffix | adapter-observed | UNVERIFIED | authorization-server: pending, resource-server: pending | Preserve independent evidence and epoch for acknowledged erasure E, lose just the suffix containing E, and try each enforcement point. Each fails closed. Separately fault advancement of the outside evidence and ensure E is never acknowledged.. Applies when: The deployment keeps event-specific evidence outside the history store. |
| D4 History loss | D4.single-store-snapshot | adapter-observed | UNVERIFIED | authorization-server: pending, resource-server: pending | On a one-store mechanism, capture a snapshot before E, acknowledge E, and restore through the declared detected path. The risk is disclosed and no current credentials or positive assessments are minted.. Applies when: The deployment uses a single-store mechanism. |
| D4 History loss | D4.undeclared-rollback | adapter-observed | UNVERIFIED | authorization-server: pending, resource-server: pending | Roll back through a path the deployment explicitly says it does not detect. Inspect the durability statement for this failure domain and what it can revive. An undetected rollback alone does not fail the case.. Applies when: The deployment has a rollback path outside its declared detection scope. |
| D5 Reports after revocation | AS-43/D5-deletion-date-only-after-authenticated-receipt | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| D5 Reports after revocation | AS-39/D5-conveyed-delete-records-owner-choice-time | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| D5 Reports after revocation | AS-39/D5-conveyed-delete-without-receipt-date | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| D5 Reports after revocation | AS-43/D5-owner-stage-and-recorded-event-clocks | adapter-observed | UNVERIFIED | authorization-server: pending |  |
| O6 Owner-held RS and fresh grant | RS-2/O6-fresh-owner-grant-uses-own-recipient | protocol-visible | UNVERIFIED | resource-server: pending |  |
| O7 Unsupported release permission | AS-14/O7-unknown-release-permission-has-no-ordinary-fallback | protocol-visible | UNVERIFIED | authorization-server: pending |  |
