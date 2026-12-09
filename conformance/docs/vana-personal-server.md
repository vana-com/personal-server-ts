# Vana Personal Server: what the case families can observe

Product: the Vana Personal Server, `vana-com/personal-server-ts`, pinned at
`31958b7054fc6f023ce714453452943aa7e005d7` (its `main`, which carries both
PDPP halves; the pin is `PERSONAL_SERVER_COMMIT` in `conformance/suite.env`). Its hooks come from the first
Vana adapter, folded in unchanged except for a compile repair.

## Roles claimed

Resource server and authorization server, co-located on one origin. The server
runs its own AS (`/pdpp/v1/*`) and RS (`/v1/*`), so both are assessed.

The target is the composed Vana deployment: the Personal Server is the AS and
the RS, and Vana Account (`apps/account` in vana-com/unity-surfaces) is the
owner's consent surface in front of the AS (`docs/account.md`, option
b). When `scripts/vana-account.sh` has run, every owner review, approval and
denial goes through Account's `/api/pdpp-consent/:session/{review,approve,deny}`
routes, which authenticate the Account owner and forward to the server. Without
it, the family uses the server's own owner routes; the outcomes are the same
(compared run for run), because Account forwards and never decides.

Co-location is declared from evidence, not by name: `vana-target.sh` exports
the boot file it generated as `PDPP_VANA_ROLE_MANIFEST`, and the target reads
it, checks that it creates exactly one PDPP-enabled server, and hashes it into
a `role-manifest` topology declaration. Records written only for a separated
AS and RS then read Not applicable.
Client-role records are out of scope: a Personal Server is not a Core client, so
the held-data family (`heldData`) is not supplied.

The server boots only with declarations the launcher writes, and it publishes
no route that returns a declaration it accepted. Those files are suite
fixtures, not declarations Vana publishes, so the `source-declaration` records
read Not verified and name "a source declaration the deployment's publisher
ships". The fixtures name the suite (`https://pdpp.dev/conformance-suite`) as
their publisher.

## Boot needs no secret and no hosted service

`conformance/run.sh` runs both launchers, then the suite, then stops both.
`scripts/vana-target.sh up` checks the pinned commit out into a private detached
worktree, installs, builds, boots on `127.0.0.1`, and seeds. The master-key
signature and operator token are fixed throwaway values for that process; the
owner token is minted per boot. Nothing is read from outside the checkout.

Account is optional and needs no secret store:
`scripts/vana-account.sh up` (with `PDPP_VANA_ACCOUNT_CHECKOUT` set to an
installed unity-surfaces checkout at `ACCOUNT_COMMIT`, a commit on that repository's
`main`) starts a disposable Postgres container, runs Account's own migrations,
starts `next dev` under Node 24 with only the environment names the script lists
(no Doppler), starts the Gateway fake, and writes one user, one wallet and one
session row for a synthetic owner. It fails if `/pdpp/authorize` sends that owner to
`/login`. No secret value exists to print. `eval "$(scripts/vana-account.sh env)"`
exports `PDPP_VANA_ACCOUNT_URL` and `PDPP_VANA_ACCOUNT_SESSION`;
`scripts/vana-account.sh stop` removes the process and the container.

The owner's review and decision run on Account's own page. The target pushes the
client's request to Account (`POST /api/pdpp/par`), opens `/pdpp/authorize` in headless
Chromium (never a visible window; Playwright from Account's install) with a wallet
signer for the run's own owner wallet, reads what the page renders and clicks its
controls (`src/vana-ps-page.ts`; what the page says is read in `src/vana-ps-page-read.ts`).
The server boots with that wallet as its owner (`scripts/vana-target.sh` signs the
master-key message with a key made for the boot), so the server verifies a real owner
signature at `/pdpp/v1/owner/token`. Each review's rendered HTML and screenshot, and
`pages/index.json` (which path each review used and any difference between the page and the
server's review), are written to the run's output directory.

The page supplies: `renderedHtml` and `displayedAccessMode`; the review terms the page
shows (requester, purpose, trust badge, expiry, the "After access ends" and "Sharing with
others" statements, the time-window sentence); approve and deny; and the stream, field and
time-bound choices it offers. It offers no control for the grant's expiry, the owner's
language or choosing among instances, so a record that needs one reads Not verified naming
it (Core 1250 makes narrowing and Core 1280 expiry choice a MAY). A review the page cannot
show (a request Account's pushed-request route does not take) takes the JSON route and is
marked `json-fallback` in `pages/index.json`.

What the Account composition does not exercise, stated in the report's limits:
Account's sign-in (Privy) is replaced by the session row. The client's request still
opens a session on the JSON route first, so the server's own answer to it is what the
entry records read; the page then opens a second session for the same parameters.

## Per family: what the server supplies

What each family control is backed by, as built.

### `tokens` (RFC 7662/7009 lifecycle)

| Control                                                 | Source                                                                                                                  | Status                                                       |
| ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `client`                                                | pre-registered `music_recommendations` + exact redirect                                                                 | supplied                                                     |
| `metadataUrl`                                           | `/.well-known/oauth-authorization-server/pdpp/v1` (RFC 8414)                                                            | supplied                                                     |
| `introspect`                                            | `POST /pdpp/v1/introspect` with an owner bearer (co-located)                                                            | supplied                                                     |
| `introspectAsClient`                                    | `POST /pdpp/v1/introspect` with the token and `client_id`, no bearer: the client's own call (AS-18b judges this answer) | supplied                                                     |
| `read`                                                  | `GET /v1/streams/top_artists/records` with the token                                                                    | supplied                                                     |
| `ordinaryDetail`                                        | `data-access` detail over `top_artists`                                                                                 | supplied                                                     |
| `controls.endGrant` (`keep`)                            | `POST /pdpp/v1/revoke` with the owner bearer and `grant_id`                                                             | supplied                                                     |
| `controls.endGrant` (`delete`)                          | none: the revoke route takes no disposition                                                                             | missing: "An owner ending that records a delete disposition" |
| `approve`                                               | the owner review and approval (through Account when configured)                                                         | supplied                                                     |
| `controls.advanceTo`                                    | none: no injectable clock (`expiring_widget` expires in real seconds)                                                   | missing: "Controlled clock ..."                              |
| `controls.crash`, `restart`, `crashAfterNextRevocation` | none from the server itself                                                                                             | missing                                                      |
| PAR (`pushed_authorization_request_endpoint`)           | not published; the journey is authorize, review, approve, PKCE                                                          | missing: named by the cases that reach it                    |

### `authorization`

| Control                                                              | Source                                                                                                                                                                                                                                                                                                                                                                                                                                   | Status                                                                                                                                                                                                                          |
| -------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `client`, `metadataUrl`, `introspect`                                | as above                                                                                                                                                                                                                                                                                                                                                                                                                                 | supplied                                                                                                                                                                                                                        |
| `request`                                                            | plain `fetch`. A client `GET` goes to the advertised `authorization_endpoint` first. When that answers 404 or 405 (clients enter through Vana's Context Gateway, outside this deployment), the family plays the step the way Account's consent client does (`POST /pdpp/v1/authorize` with the owner bearer and the same parameters) and answers with a redirect to the owner review. A request the server refuses is returned unchanged | supplied, entry stated as `authorizationEntry: "direct"`; played exchanges are labelled "Owner-session authorize route", and AS-1 reads Not verified naming "A client-reachable authorization entry in the assessed deployment" |
| `review`                                                             | Account's consent routes (or the server's owner routes); approve sends the review digest, deny sends nothing                                                                                                                                                                                                                                                                                                                             | supplied                                                                                                                                                                                                                        |
| `review` with an owner narrowing, expiry or language choice          | none: Account forwards only instance choices and the review digest                                                                                                                                                                                                                                                                                                                                                                       | missing, named per choice                                                                                                                                                                                                       |
| `representativeSessions`                                             | none                                                                                                                                                                                                                                                                                                                                                                                                                                     | missing                                                                                                                                                                                                                         |
| `otherClient`                                                        | a second registered client, `music_recommendations_other`                                                                                                                                                                                                                                                                                                                                                                                | supplied                                                                                                                                                                                                                        |
| `declarations.admit`                                                 | `POST /pdpp/declarations` with the operator credential                                                                                                                                                                                                                                                                                                                                                                                   | supplied; the boot trusts connector `conformance:source:admission`, the source the admission cases offer                                                                                                                        |
| `declarations.read`, `declarations.fetch`                            | none: the server retains a snapshot and publishes no route returning the accepted document                                                                                                                                                                                                                                                                                                                                               | missing: "Exact retained declaration read-back"                                                                                                                                                                                 |
| `controls.*` (eligibility, identity names, clock, state loader, ...) | synthetic-fixture controls                                                                                                                                                                                                                                                                                                                                                                                                               | missing                                                                                                                                                                                                                         |
| `controls.setClientIdentityNames`                                    | none: the client registry holds no name or trust field, and the owner review never reads one                                                                                                                                                                                                                                                                                                                                             | missing: a product gap. Its 24 records read Not run with that reason                                                                                                                                                            |
| `hostedClients`, `privacyReport`, `entryPoints`                      | none                                                                                                                                                                                                                                                                                                                                                                                                                                     | missing                                                                                                                                                                                                                         |

The authorization cases ask for the suite's own synthetic selection source,
never a product source. `src/vana-ps-selection.ts` writes it as a Core
SourceDeclaration (`conformance-selection.json`, beside the others, one scope
row per stream) and seeds one record per stream before the run. The legacy
`selectionFixture` hook drives the same server session for the cases that use
it. The declaration is written in Core's shape (`selection_presets[].id`,
per-stream `views[].id`); where the server reads another shape, the cases read
its real answer.

### `resources`

Supplied (`src/vana-ps-resources.ts`). The cases read every stream,
instance, record and expected order from `family.fixture.cast`, so the family
seeds the stand-in's cast (`notes`, `folders`, `tags`, `moments`, `days`;
records `n1` to `n7`) through the server's own routes and reads it back through
ordinary client grants.

| Control                                                         | Source                                                                                                                                                                                                                                                                                                                                                  | Status                                                                                                                                                                                                |
| --------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Source declaration                                              | `scripts/vana-target.sh` writes `conformance-notes.json` from `vanaResourcesDeclaration()` beside the Spotify one and holds one scope row per stream; the server's own `parseDeclaration` accepts it                                                                                                                                                    | supplied (boot input, not a server hook)                                                                                                                                                              |
| `fixture.cast.instances.first`                                  | the one handle the server's grant review publishes for the source (`<connector>:<owner>`, read from a real review)                                                                                                                                                                                                                                      | supplied                                                                                                                                                                                              |
| records                                                         | `POST /v1/streams/:stream/records/ingest` with the owner bearer                                                                                                                                                                                                                                                                                         | supplied                                                                                                                                                                                              |
| `fixture.blobs`, the blobbed record's `blob_ref`                | `POST /v1/blobs/ingest`; the server mints the blob id, which the seeded record then carries. `bytes` are the bytes the family sent, never read back                                                                                                                                                                                                     | supplied                                                                                                                                                                                              |
| `grant(selections)`                                             | authorize, review, approve and PKCE exchange as the pre-registered client, with `instance_ids`, `resources` and `time_range` as requested. The grant's `handles` name the pairwise handle the client is served (Core 1429), read from the token response's `authorization_details[].grant.streams[].instance_ids` (Core 1398). Each stream's handles must equal the ones the server's own introspection binds for that grant (`pdpp_instance_bindings`, Core 2002); a difference is a Fail. A handle maps to a cast instance through its binding's `rs_instance`, joined to the owner's handle through the owner token's own bindings; this server's owner introspection carries none, so there `rs_instance` must equal the owner's handle exactly | supplied; a selection the server refuses reads Not verified ("A client grant the server issues for this selection"); a selection that names the second instance reads Not verified before any request |
| `controls.write`                                                | `upsert` and `patch` through ingest (a patch reads the record with the owner bearer, without `instance_id`, and re-ingests the merge); `remove` through ingest `op: "delete"`                                                                                                                                                                           | supplied                                                                                                                                                                                              |
| `ownerToken`                                                    | `POST /pdpp/v1/owner/token`                                                                                                                                                                                                                                                                                                                             | supplied                                                                                                                                                                                              |
| `queryBase`, `resource`, `protectedUrl`                         | the server origin, `/v1`, `/v1/streams`                                                                                                                                                                                                                                                                                                                 | supplied                                                                                                                                                                                              |
| `fixture.cast.instances.second` and the records held only there | none: this server derives one instance handle per source (`singleInstanceInventory` in `packages/server/src/pdpp/deployment.ts`) and its owner read covers that one handle                                                                                                                                                                              | missing                                                                                                                                                                                               |

The family restores the seeded store before every case (`beforeCase`: it
re-ingests the fixture and deletes the records earlier cases added), because the
cases run one after another against one store and several of them delete or add
records. A grant never restores the store, so a case that writes records and
then asks for a grant reads its own writes.

The server serves each client pairwise instance handles (`pwi_...`), while the
owner reads the owner's handle. A client read names the instance by the grant's
handle, and the cases compare client rows with that handle.

What the missing second instance does to the cases: a selection that names the
second instance is never sent: the adapter refuses it before any request, so
the cases that grant it read Not verified with the grant input named. The family declares
`fixture.storedInstances` as the one handle. Two things follow. The owner
self-export case (RS-13) looks for the second instance's records only when the
store holds one, so a one-instance server can Pass it. A case that is not about
`instance_id` leaves the parameter out of a single-record read or delete, which
Core 2336 makes OPTIONAL when the query context covers one instance; this
server's record read refuses the parameter (`KNOWN_QUERY_PARAMS.getRecord` is
`["fields"]`), and the cases that test the parameter itself still send it.

### `sourceArtifacts`

Offered only to name the missing input: every record reads Not verified with
"A source declaration the deployment's publisher ships". The declarations the
server boots with are suite fixtures written by `scripts/vana-target.sh`.

### `heldData`

Not supplied (client role).

## Core records out of scope for this role

Records whose role is `client` (277), `profile-publisher`,
`conformance-report-publisher`, `collection-runtime`, `registry-maintainer` and
`specification-publisher` are out of scope: the server claims neither the
client role nor those actors.

## Honest reading

Most in-scope records are Not verified, for two causes the report separates:
`suite` (no case yet asserts the record) and `target` (an input the server or
the family fixture lacks, named per record). A Fail in this report is the
server's answer to a case whose arrangement the server could run.
