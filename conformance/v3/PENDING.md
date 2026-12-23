# Version 3 kit: what is written but not yet in effect

`declaration.json`, `parameters.base.json` and `parts/*.json` are written for the suite's `adapter-declaration-3` and
`adapter-parameters-3` schemas. The suite assembles `parameters.base.json` and `parts/*.json` into one parameters
document at the start of a run (`README.md` in this folder). The kit-form check (`validateKit`) was last recorded as
passing at suite commit 375d7d2a98; `suite.env` now pins the suite at 5d18a6bd4d, and that check has not been recorded
again here. They are the target of the kit-thinning plan (`~/.local/state/pdpp-conformance/after-vana/GREEDY-PLAN-1215.md`).
The items below are written as the contract says but do not work yet. Each names what closes it.

1. **Crash.** The suite crashes an instance by killing the launcher's process group. `vana-target.sh` starts the
   server in its own session (`spawn_detached`), so the server outlives that kill. Closes when the server is started
   in `up`'s process group (plan row 44).
2. **Lifetimes.** Declared for `accessToken` only (the main boot reads `pdpp.accessTokenTtlSeconds`, vana-target.sh). Refresh
   token, authorization code, pending request and grant lifetimes have no setting on the main boot, so `launch up` exits 3 for
   them. A grant that ends soon comes from the registered client `lifecycle_expiry` (parameters `clients[expiry]`). `clock` is
   not bound.
3. **Owner credential on owner routes.** `identities.owner` is the boot's owner credential. The server issues
   record-write tokens per source (`POST /pdpp/v1/owner/token`), so `ingest`, `ingestDelete` and `ownerGrants` may be
   refused with it. Closes with the trunk's source-scoped owner token; `ownerTokenMint` is already bound for it.
4. **Two copies of four routes.** `declarationSubmit`, `ingest`, `ingestDelete` and `ownerTokenMint` are written in
   both `parameters.base.json` and `parts/res.json` with different bodies (the part's `ingest` sends
   `method={sourceMethod}` and `{instanceId}`, the base's `method={sourceAlias}` and `{instance}`). Which copy the
   suite's assembly keeps is the suite's rule and is not written in this repository. Closes when that rule is checked
   (the suite's `assemble v3` prints the assembled document) and the copy it drops is deleted.
5. **Owner token on Account's consent routes.** Closed. `reviewRead` and `reviewDecision` in `parts/auth.json` put
   `{ownerToken}` in `x-pdpp-owner-token`; the suite mints that token through `ownerTokenMint` with the owner's boot
   credential, for the request's source (suite `docs/adapter-contract.md` 6.2). Account's session cookie still comes from
   the page session (`parts/pages.json`). Before this, Account answered every direct review read 503
   `transport_unavailable` ("no personal server owner credential is available", proxy-handler.ts `resolveProxy`).
6. **Client redirect.** `music_recommendations` and `music_recommendations_other` are registered at boot with the
   kit's fixed redirect URI. The contract puts redirect URIs on the suite's client peer (`PDPP_PEER_CLIENT_URL`).
   Closes when the boot registers the peer's redirect URI.
7. **The `narrow` page task** clicks `input[type=checkbox][value='{decision.dropStream}']` after the customize
   button. The selector has not been checked against the Account page.
8. **Account checkout.** `launch up` takes the installed Account checkout from `VANA_ACCOUNT_CHECKOUT` (passed by
   the caller with `--pass-env`) or the cache `vana-account.sh fetch` fills. Closes when `prepare` fetches and installs Account at `ACCOUNT_COMMIT`.
9. **Not written yet:** `contractDocument` (the server's contract document path), subject `anchors` (no release tag;
   results print C2), and configuration `introspectionPeer` (the server is co-located).

10. **Passive records (part `parts/passive.json`).** The suite now sends the setup requests of the expansion, owner-delete
    and withheld-record cases itself. `parts/passive.json` adds `passive.instanceIdPrefix`; the `instanceRegister` route it
    relies on (PUT of a `conn_`-shaped handle, which the server requires) is in `parts/res.json`. It relies on
    `ownerTokenMint` and `ingest` above, so items 3 and 4 close it too: the owner credential must be accepted on the
    connection route, and the source names sent must be the ones the server wants.

11. **Disclosure statements (`disclosure`, `parts/pages.json`).** The `show` task captures Account's held-data and onward
    disclosure regions in `content` mode and the kit says which wording states which facet. The suite reads `disclosure`
    and the `content` capture mode from branch `conf/r1-evidence-1218` (commits 7a2f98d57e and 640be80ed2) or later; the
    suite pin (`parameters.base.json`, `suite.env`) must move to a commit that holds them, or intake refuses the kit. Closes
    when the pin moves.

12. **Introspection route (`introspect`, `parts/auth.json`).** The token and grant-observation cases ask the server through
    `POST {as}/introspect` (form body `token=`, an owner token minted for the source as bearer). The suite reads the route name
    from branch `conf/r3-introsp-1218` (commit 42f090d08e) or later; the suite pin must move to a commit that holds it, or
    intake refuses the kit. Not closed by this: the RS-to-AS capture cases (8.3-12 to 8.3-15, 8.3-19, 8.L1959a, 8.L1961a,
    8.L2014b/c, 8.L2016e, 8.L2426a, RS-3c, RS-30a/b, 4.7-14b, the 60-second cache cases) need a cooperating authorization
    server or a product control that edits the stored grant context; Core 2008 binds a co-located RS too, so they are not
    not-applicable.

13. **Owner review routes and decoders (`parts/owner-views.json`).** The part declares `ownerOffer` and `ownerDecommission`
    (the owner's reads of one grant's disposition offer and of the decommission review) and the decoders for the grant
    list, the offer and the decommission view. The suite reads both routes from commit d5828abc74 of `conf/r3-lifecycle2-1218`
    or later; the suite pin (`parameters.base.json`, `suite.env`) must move to a commit that holds them, or intake refuses
    the kit. The grant list carries no stored instruction ledger: no Personal Server route returns the report ledger
    (`GET /pdpp/v1/owner/lifecycle/history` is history currency), so `ownerHistory.instruction` stays unserved and the cases
    that need the ledger itself (retained-report corrections) stay `not-run`.
