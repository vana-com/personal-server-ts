# Reading the Vana report

Report: `assessment.json` and `assessment.md` (per record), `report.json` and `report.md` (per case), one run of
`conformance/run.sh` on 2026-12-08 at the pins in `provenance.json`: the Vana Personal Server (`scripts/vana-target.sh`,
personal-server-ts `31958b7054fc6f023ce714453452943aa7e005d7`, v1.52.1) as authorization server and resource server, with
Vana Account (`scripts/vana-account.sh`, unity-surfaces `dd18fd5b78`) as the owner's consent surface in front of it,
assessed with suite `f7067a38b2` (PDP-Connect/pdpp, `lane/final-candidate-1208z`).

PDPP has no reference implementation. A Fail is a result about this product at this commit, not about PDPP.

Counts: in scope 1278; pass 238; fail 24 (23 required, 1 recommended: 8.L2052a, a SHOULD); not applicable 28; not
verified 916 (target 884, suite 32); optional 69; not tested 2; other party 1.

| Role                 | Pass | Fail | Not applicable | Not verified |
| -------------------- | ---: | ---: | -------------: | -----------: |
| authorization-server |  100 |   21 |             21 |          598 |
| resource-server      |  138 |    3 |              7 |          290 |
| source-declaration   |    0 |    0 |              0 |           28 |

## What changed against the previous report

The previous report in this directory was the same Personal Server and Account commits at suite `2be10ba81a` (237 pass,
36 fail, 27 not applicable, 906 not verified). This run changes two things: the suite pin (22 suite commits, case and
verdict fixes) and the target adapter, which now takes each app's instance handle from its token response.

The adapter change moves no outcome. On v1.52.1 the owner token's introspection carries no `pdpp_instance_bindings`, so a
client handle still maps to the cast instance only where its binding's `rs_instance` equals the owner's handle, as
before; and in every grant of this run the handles in the token response equalled the handles the server's
introspection binds (no case reports the adapter's handle-mismatch failure). So the served handles are the ones the old
adapter computed, and all 26 moved records below come from the suite.

No record moved to Fail. The same 1278 records are in scope.

- **Fail to Pass (4).** Each was the suite judging wrongly before.
  - 4.4-3 (a page cursor reveals no readable position): the old check matched a short value inside the opaque cursor by
    chance. It now decodes the cursor several ways and matches a short value only as a whole word; the cursor carries
    nothing readable.
  - 4.7-14a (syntax before stream authorization): the old probe sent a dotted field name, which Core gives no syntax
    rule, so the server's 403 was a fair answer. The probe now sends `fields` with `view` (mutually exclusive, Core 2223,
    2414), and the server answers 400 `invalid_request`.
  - 6.16-9 (the final review shows the purpose): now read from the final owner review, which shows the requested
    purpose.
  - 8.L2223c (top-level field names only): a dotted name refused with 403 `field_not_granted` refuses it as a top-level
    name outside the grant; the suite now accepts that as well as 400.
- **Fail to Not verified (8).** The suite now fails a record only on evidence that covers it, and names what is missing.
  - AS-28a, AS-28c, AS-28d: the time explanation of the final owner review for a time-bounded continuous request.
  - AS-31a: the retained consent evidence. AS-31c: the rendered final owner review.
  - 6.16-11 (retention in the final review): the review shows the requested retention (case pass), but the record also
    needs an owner review control that sets the grant expiry, which Account does not forward.
  - AS-12: an exact read-back of the retained declaration; the server keeps one but publishes no route that returns it.
  - AS-29e: the `subject_id` the resource server receives through introspection, to compare with the client's token
    body.
- **Pass to Not verified (8).** The old passes rested on evidence that does not cover the record.
  - 6.R1090-5a, 6.R1090-5b, 6.R1091-2, AS-6b (a purpose outside Appendix A): now need the rendered final owner review,
    the page the owner sees. The consent page opens only from a Context Gateway flow, outside this deployment.
  - 7-1403-5 (`resources` only with one instance handle): needs two independently observed eligible instances; this
    server keeps one instance per source.
  - 8.12-7 (advanced query power declared under `query`): the target declares no query power, so the comparison never
    ran.
  - 8.L2498c (PDPP-Version 0.1 selects Core 0.1): the alias probes show only that other identifiers do not select 0.1,
    not the whole HTTP contract served under 0.1.
  - RS-21b (session order and opaque tokens): now also judged by the incremental-sync continuation leg. The server
    expired the session's continuation page with 410 `cursor_expired`, which Core allows (lines 321, 2599), so no later
    page was observed.
- **Not verified to Pass (5).** 7.4-1, 7.4-2 (pairwise identifiers): now judged by the authorization-family case
  (AS-29a) on grants to two clients, not the separated-deployment case. 8.L1959b, 8.L1962a (grant enforcement): the case's
  legs are now judged one by one, so the legs that ran stand without the second-instance leg. 8.3-18 (no
  `pdpp_instance_bindings` to a client): now judged by the token-family introspection case; the token response carries
  none and the introspection endpoint refuses the client's own credential.
- **Not verified to Not applicable (1).** 8.3-10: a condition for a separated resource server; the co-located deployment
  shows it does not apply.

## The 24 Fails

Each is the server's answer on the run's seeded fixture. The groups marked "code" were checked again against the
v1.52.1 source for this report; the others were read on the wire for an earlier report of this commit and recur here
with the same detail.

- **Owner reads (resource server, 2 required).** Code. 8.L2416a: an owner read that names a field absent from the
  schema answers 200; Core 2236 says unknown fields "return HTTP 400", and the server's records route never emits
  `unknown_field`. 8.L2236b: an owner sparse read (`fields=body`) returns `body` without the schema-required fields; Core
  449 makes an owner's projection the requested fields "plus schema-required fields", and the server's owner read scope
  sets no schema-required floor.
- **No `resource_name` (8.L2052a, recommended).** The protected-resource metadata lacks it. Core 2052 makes it a SHOULD,
  so this Fail is a missed recommendation and does not decide the verdict.
- **Required fields not frozen into every grant (AS-51a, AS-51b).** Code. Core 1398 makes `required_fields` required in
  every StreamGrant; at v1.52.1 the grant carries it only on candidate grants (`StreamGrant.required_fields?`).
- **A consent time field of the wrong type is admitted (AS-27a).** Code. The declaration check refuses a
  `consent_time_field` the schema does not declare, but admits an integer field with a date annotation.
- **Canonical resource keys (AS-11a, AS-11c).** Of the three malformed keys the case sends, the noncanonical spelling and
  the wrong component type are refused at public validation (code); the wrong-arity key is checked only later, against
  the declaration, so it is not refused with `invalid_authorization_details`. That is the likeliest of the three to have
  failed; the run's evidence does not say which.
- **Invalid requests accepted at the authorize step (AS-2a, AS-27b, 6.11-17, 6.R1202-1, 6.11-14, and the `minimum` group
  AS-53: 6.14-1, 6.15-1, 6.15-2, 6.15-3, 6.15-7, 6.15-9, 6.15-16, 6.15-17).** Requests Core makes publicly invalid open
  an owner session (the played authorize step answers with the redirect to owner review) instead of being refused with
  `invalid_authorization_details`. For AS-53 the detail names the whole check, not the failing request.
- **No grant-lifecycle type (AS-33, 7.22-1).** The metadata does not advertise `https://pdpp.dev/grant-lifecycle`. Core
  1804: "Every AS MUST support this type and advertise it in `authorization_details_types_supported`."
- **The final approval artifact (7.2-7)** does not carry every resolved term Core 1411 lists.

## Limits of this run

- **One run, on a loaded host.** The host's load average was about 50 during the run. Timing-sensitive outcomes (RS-21b's
  continuation page expiring with 410) may differ on a quieter host. The run was not repeated.
- **The client entry is played by the run.** The server's advertised `authorization_endpoint` answers a client `GET` with
  404. In Vana's deployment Context Gateway takes the client's request, and the owner's consent surface opens the server
  session (`POST /pdpp/v1/authorize` with the owner token). Context Gateway is outside this deployment, so the run plays
  that step with the client's own parameters. Evidence labelled "Owner-session authorize route" is that step.
- **What Account does not exercise.** Privy sign-in is replaced by one Account session row in a disposable database. The
  owner's Personal Server token is minted from the boot credential, not a wallet signature. The consent page is not
  rendered: it opens only from a Context Gateway flow. The review is read from the route the page calls.
- **One instance per source.** The server derives one instance handle per source, so the cases that need a second stored
  instance read Not verified; the adapter declines to request such a grant before sending anything.
- **Fixture declarations.** The declarations the server boots with are fixtures the launcher writes, not declarations
  Vana publishes, so the source-declaration records are all Not verified.
- **Co-located AS and RS.** Records written for a separated resource server, and the RS-to-AS introspection captures,
  cannot be observed in one process.

## What stays Not verified, and why

| Records | Missing input                                              | Why the deployment cannot supply it                                         |
| ------: | ---------------------------------------------------------- | --------------------------------------------------------------------------- |
|     122 | Isolated lifecycle deployment and failure domains          | no crash, restart or clock control                                          |
|      47 | Owner-ending and erasure-history operation                 | the run supplies no owner ending that records an erasure history            |
|      38 | An owner review of the request                             | the server refused the request before owner interaction, or the review 400s |
|      24 | Isolated requester metadata and trust control              | no such control                                                             |
| 24 + 22 | RS-to-AS introspection capture; separated resource fixture | AS and RS are co-located in one process                                     |
|      20 | A source declaration the deployment's publisher ships      | the run's declarations are launcher fixtures                                |
|      20 | Owner choices on the consent surface                       | Account forwards only instance choices and the review digest                |
|      20 | A client response that carries freshness                   | not observed in this run                                                    |
|      17 | Approved client grant for the case's synthetic selection   | the selection names a second instance, which this server cannot store       |
|      16 | Owner narrowing control                                    | Account's consent routes forward instance choices only                      |
|      13 | Isolated owner eligibility control                         | no such control                                                             |
|      12 | Rendered owner disclosure                                  | the consent page opens only from Context Gateway                            |
|      12 | Representative sessions                                    | none                                                                        |
|      11 | Exact retained declaration read-back                       | the server publishes no route returning the accepted document               |
|      11 | Owner language choice                                      | Account's consent routes take none                                          |
|      10 | Provider-action binding                                    | no disposable provider action with independent permission                   |

The 32 suite-caused Not verified are the suite's: records written for a separated AS and RS whose planned Core condition
the co-located topology does not decide, and records a case reaches without the comparison that decides them.

The reports hold no credentials: the launchers' per-boot tokens stay in their state directories, which `stop` removes.
