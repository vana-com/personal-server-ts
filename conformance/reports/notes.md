# Reading the Vana report

Report: `assessment.json` and `assessment.md` (per record), `report.json` and `report.md` (per case), one run of
`conformance/run.sh` on 2026-12-08 at the pins in `provenance.json`: the Vana Personal Server (`scripts/vana-target.sh`,
personal-server-ts `31958b7054fc6f023ce714453452943aa7e005d7`, v1.52.1) as authorization server and resource server, with
Vana Account (`scripts/vana-account.sh`, commit `dd18fd5b78`) as the owner's consent surface in front of it,
assessed with suite `3fe23437519666be62f6d5fdee0cf8c992261e48` (PDP-Connect/pdpp, PR #459, squashed head).

PDPP has no reference implementation. A Fail is a result about this product at this commit, not about PDPP.

Counts: in scope 1278; pass 238; fail 11 (10 required, 1 recommended: 8.L2052a, a SHOULD); not applicable 28; not
verified 929 (target 859, suite 70); optional 69; not tested 2; other party 1. Exit code 1.

| Role                 | Pass | Fail | Not applicable | Not verified |
| -------------------- | ---: | ---: | -------------: | -----------: |
| authorization-server |  100 |    8 |             21 |          611 |
| resource-server      |  138 |    3 |              7 |          290 |
| source-declaration   |    0 |    0 |              0 |           28 |

## What changed against the previous report

The previous report in this directory was the same Personal Server and Account commits at suite `f7067a38b2` (238 pass,
24 fail, 28 not applicable, 916 not verified: target 884, suite 32). The suite pin is the change this report reflects. The same
1278 records are in scope, and no record moved to Fail or to Pass. The pass count is the same 238 records.

- **Fail to Not verified (13).** The Personal Server keeps a source's declaration acceptance per owner (the run declares
  this as `declarationAcceptance` scope `owner`). Under this suite, a check that depends on that declaration fails only
  on a violation a client can see: a declaration error beside an accepted matched control that shares the capability, or
  a nonempty code issued for the invalid selection. Otherwise it reads Not verified, never Pass. The Personal Server
  defers to owner review and issues no code for these requests, so none of the 13 shows a violation.
  - 12 name the target, and each `missingInputs` entry says what is missing:
    - 6.11-14, 6.11-17, 6.R1202-1, AS-27b: privacy equivalence with an ordinary owner decline. The owner review of the
      pending request answered 400, so no entry point was observed.
    - 6.14-1, 6.15-1, 6.15-2, 6.15-3, 6.15-7, 6.15-9, 6.15-16: an owner review of the pending request (answered 400).
      6.14-1 and 6.15-16 also need owner choices the fixture's consent surface does not exercise.
    - 6.15-17: paired chronological owner and client captures from an ordinary interactive authorization, and owner
      choices the consent surface does not exercise.
  - **A limit of this repo's adapter.** The "review answered 400" input comes from `vana-ps-families.ts` (`reviewFrom`),
    which turns an ordinary refusal at owner review into a missing input. So these records read Not verified in part
    because of how the adapter reports the refusal, not only because of what the server did. 6.15-6 and 6.15-8 were
    already Not verified and now name the same input, moving from the suite to the target.
  - AS-2a names the suite: every request the case sends is invalid only through the source declaration, whose acceptance
    is private owner state (Core 1214, 2515), so a public probe does not decide it.
- **Not verified, now named for the suite (39 more, 40 with AS-2a).** The suite now attributes to itself inputs that no
  target adapter can supply through the suite's interface. These records were Not verified before, on the target. Each
  `missingInputs` entry names one of:
  - a restore fixture (a backup restored, or a terminal-event history restored with a lost suffix): AS-44a, AS-44d,
    AS-44e, D1-1, D1-2, D1-4, D1a-1, D1a-2, D1a-3, D1a-4, D1a-6, D1a-8, D4-1, D4-3, D4-6, D4-7, D4-8, D4-9, D4-10.
  - a fixture that takes the terminal-event history out of service during an owner revocation, disposition or erasure
    request: 7.23-22b, 7.23-23b, AS-44g, D4-4.
  - the AS's published durability statement, to compare with a history-loss fixture: 7.23-2, 7.23-30, 7.23-31, 7.23-32,
    D4-2.
  - an owner receipt view showing the receipt time of an erasure instruction: P4-3, P4-4, S10-revocation-15.
  - owner-approved grants that share one credential, with one ended by owner action: AS-26, S10-revocation-7.
  - inspection of the AS's token store (7-1718-0), a processing stop time the owner was shown (7-1822-0), a control that
    compacts the resolved history (7.23-36b), an owner action that ends several grants at once (AS-44h), a durable event
    store observed before each response (AS-44b), a matching retry that carries a new scope with a revoked credential
    (S10-revocation-19).
  Whether this server would pass these is not known from this run.
- **Suite to target (2).** 6.15-6 and 6.15-8, described above.
- **Totals.** Not verified moves from 916 to 929. Target-caused: 884, minus 39 now named for the suite, plus 12 from
  Fail, plus 2 from the suite, is 859. Suite-caused: 32, plus 39, plus AS-2a, minus 2, is 70.

## The 11 Fails

Each is the server's answer on the run's seeded fixture. The groups marked "code" were checked against the v1.52.1
source for an earlier report of this commit; the others were read on the wire and recur here with the same detail. The
13 declaration-dependent Fails of the previous report are not Fails now (above).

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
  `consent_time_field` the schema does not declare, but admits an integer field with a date annotation. The case's own
  detail says the same.
- **Canonical resource keys (AS-11a, AS-11c).** Of the three malformed keys the case sends, the noncanonical spelling and
  the wrong component type are refused at public validation (code); the wrong-arity key is checked only later, against
  the declaration, so it is not refused with `invalid_authorization_details`. That is the likeliest of the three to have
  failed; the run's evidence does not say which.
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
|     126 | Isolated lifecycle deployment and failure domains          | no crash, restart or clock control                                          |
|      53 | An owner review of the request                             | the server refused the request before owner interaction, or the review 400s |
|      47 | Owner-ending and erasure-history operation                 | the run supplies no owner ending that records an erasure history            |
|      28 | Owner choices on the consent surface                       | Account forwards only instance choices and the review digest                |
|      24 | Isolated requester metadata and trust control              | no such control                                                             |
| 24 + 22 | RS-to-AS introspection capture; separated resource fixture | AS and RS are co-located in one process                                     |
|      20 | A source declaration the deployment's publisher ships      | the run's declarations are launcher fixtures                                |
|      20 | A client response that carries freshness                   | not observed in this run                                                    |
|      18 | Approved client grant for the case's synthetic selection   | the selection names a second instance, which this server cannot store       |
|      16 | Owner narrowing control                                    | Account's consent routes forward instance choices only                      |
|      13 | Isolated owner eligibility control                         | no such control                                                             |
|      12 | Rendered owner disclosure                                  | the consent page opens only from Context Gateway                            |
|      12 | Representative sessions                                    | none                                                                        |
|      12 | Owner language choice                                      | Account's consent routes take none                                          |
|      11 | Exact retained declaration read-back                       | the server publishes no route returning the accepted document               |
|      10 | Provider-action binding                                    | no disposable provider action with independent permission                   |

The counts overlap: one record can name several missing inputs. The 70 suite-caused Not verified are the suite's:
records written for a separated AS and RS whose planned Core condition the co-located topology does not decide; records
a case reaches without the comparison that decides them; and 40 records that need a restore, history-loss, token-store,
owner-receipt or shared-credential fixture that the suite's interface gives no target a way to supply (listed above).

The reports hold no credentials: the launchers' per-boot tokens stay in their state directories, which `stop` removes.
