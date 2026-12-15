# Version 3 kit: what is written but not yet in effect

`declaration.json` and `parameters.json` are valid against the suite's `adapter-declaration-3` and
`adapter-parameters-3` schemas and pass the suite's kit-form check (`validateKit`), at suite commit 375d7d2a98.
They are the target of the kit-thinning plan (`~/.local/state/pdpp-conformance/after-vana/GREEDY-PLAN-1215.md`).
The items below are written as the contract says but do not work yet. Each names what closes it.

1. **Crash.** The suite crashes an instance by killing the launcher's process group. `vana-target.sh` starts the
   server in its own session (`spawn_detached`), so the server outlives that kill. Closes when the server is started
   in `up`'s process group (plan row 44).
2. **Lifetimes.** `launch up` exits 3 for `lifetimes`: the boot applies token and grant lifetimes only on its
   clock-process path. Closes when the main boot reads them (plan row 42). Until then the expiry cases are `not-run`.
   `clock` is not bound for the same reason.
3. **Owner credential on owner routes.** `identities.owner` is the boot's owner credential. The server issues
   record-write tokens per source (`POST /pdpp/v1/owner/token`), so `ingest`, `ingestDelete` and `ownerGrants` may be
   refused with it. Closes with the trunk's source-scoped owner token; `ownerTokenMint` is already bound for it.
4. **Source names.** `ownerTokenMint` and `ingest` send `{sourceAlias}` where the server wants its connector name.
   `sourceAliases` is left out until the suite's source ids for the seed are fixed; the first run settles it.
5. **Owner on the consent page.** Account's page needs the owner's Account session cookie
   (`vana_account_session`) and signs the approval with the owner's wallet. An actor has one presentation, and the
   owner's is the bearer used on the routes. Closes with plan ability M2.
6. **Client redirect.** `music_recommendations` and `music_recommendations_other` are registered at boot with the
   kit's fixed redirect URI. The contract puts redirect URIs on the suite's client peer (`PDPP_PEER_CLIENT_URL`).
   Closes when the boot registers the peer's redirect URI.
7. **The `narrow` page task** clicks `input[type=checkbox][value='{decision.dropStream}']` after the customize
   button. The selector has not been checked against the Account page.
8. **Account checkout.** `launch up` takes the installed Account checkout from `VANA_ACCOUNT_CHECKOUT` (passed by
   the caller with `--pass-env`) or the cache `vana-account.sh fetch` fills. Closes when `prepare` fetches and installs Account at `ACCOUNT_COMMIT`.
9. **Not written yet:** `blobUpload` (the contract does not define a raw-bytes body), `contractDocument` (the server's
   contract document path), `statements` (the signed statements live outside this folder), subject `anchors` (no
   release tag; results print C2), configurations `storeFault` and `introspectionPeer` (the server is co-located and
   has no fault switch the contract names).

10. **Passive records (part `parts/passive.json`).** The suite now sends the setup requests of the expansion, owner-delete
    and withheld-record cases itself. The part adds `instanceRegister` (PUT of a `conn_`-shaped handle, which the server
    requires) and `passive.instanceIdPrefix`. It relies on `ownerTokenMint` and `ingest` above, so items 3 and 4 close it
    too: the owner credential must be accepted on the connection route, and `{sourceAlias}` must be the connector name.
