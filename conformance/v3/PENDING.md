# Version 3 kit: what is written but not yet in effect

`declaration.json` and `parameters.json` are valid against the suite's `adapter-declaration-3` and
`adapter-parameters-3` schemas and pass the suite's kit-form check (`validateKit`), at suite commit feedf320d9 (its intake reads them with conditions C1, C2, C3 and C5 and no gap).
They are the target of the kit-thinning plan (`~/.local/state/pdpp-conformance/after-vana/GREEDY-PLAN-1215.md`).
The items below are written as the contract says but do not work yet. Each names what closes it.

1. **Crash.** Kit side closed: under a suite that writes the env file, `launch` sets `PDPP_VANA_SERVER_IN_CALLER_GROUP=1`
   and `vana-target.sh` starts the server in `up`'s process group, so killing that group crashes it. Under the suite
   as it is today `up` must return, so the server still starts in a session of its own. Unproved until the suite's
   step 4 runs a crash case.
2. **Lifetimes.** Closed for what the product can set: the main boot reads an access-token lifetime
   (`pdpp.accessTokenTtlSeconds`) and a grant lifetime for `music_recommendations` and `music_recommendations_other`.
   `launch` answers exit 3 for a `lifetimes` value the product has no setting for: the authorization code lives 60 s
   (`AUTHORIZATION_CODE_TTL_SECONDS`), Account keeps a pending request 1200 s (`PAR_TTL_SECONDS`), and a refresh token
   lives as long as its grant. The suite's default configuration asks 60 s for a pending request, so its lifetimes
   cases stay not-offered until Account's pending-request lifetime can be set. `clock` is still not bound.
3. **Owner credential on owner routes.** `identities.owner` is the boot's owner credential. The server issues
   record-write tokens per source (`POST /pdpp/v1/owner/token`), so `ingest`, `ingestDelete` and `ownerGrants` may be
   refused with it. Closes with the trunk's source-scoped owner token; `ownerTokenMint` is already bound for it.
4. **Source names.** `ownerTokenMint` and `ingest` send `{sourceAlias}` where the server wants its connector name.
   `sourceAliases` is left out until the suite's source ids for the seed are fixed; the first run settles it.
5. **Owner on the consent page.** Account's page needs the owner's Account session cookie
   (`vana_account_session`) and signs the approval with the owner's wallet. An actor has one presentation, and the
   owner's is the bearer used on the routes. Closes with plan ability M2.
6. **Client redirect.** Kit side closed: when the run names a client peer (`PDPP_PEER_CLIENT_URL`), the boot registers
   `<peer>/callback` for `music_recommendations` and `music_recommendations_other` beside the fixed redirect URI. The
   suite does not start a client peer for a launcher yet (its authorization journey listens on its own port), and the
   contract names no callback path; `/callback` is the path the suite's journey uses.
7. **The `narrow` page task.** Checked against Account at `ACCOUNT_COMMIT` (`pdpp-consent-review.tsx`) and fixed: the
   stream checkbox has no `value`; it is `data-testid="pdpp-stream-keep-<stream>"`, shown once the
   `pdpp-customize` disclosure is open, and the task opens it by its `summary`. Not yet run in a case: the suite's
   generic target is what drives page tasks.
8. **Account checkout.** Closed: `launch prepare` installs Account at `ACCOUNT_COMMIT` (`scripts/vana-account.sh
   install`, which `run.sh` uses too) and `up` takes that install (`vana-account.sh checkout`), with no network.
9. **Not written yet:** `blobUpload` (the contract does not define a raw-bytes body), `contractDocument` (the server's
   contract document path), `statements` (the signed statements live outside this folder), subject `anchors` (no
   release tag; results print C2), configurations `storeFault` and `introspectionPeer` (the server is co-located and
   has no fault switch the contract names).

**Interim, until the suite's trunk step 4.** The trunk sets no `PDPP_ENV_FILE`, judges `up` by its exit, and gives a
target module only `PDPP_RUN_CONTEXT`. With no `PDPP_ENV_FILE`, `up` returns once both answer and writes the boot's
`PDPP_VANA_*` values to `$VANA_RUN_BRIDGE/<HTTP port>.json`; `src/vana-run-context.ts` reads them and builds the
target `run.sh` runs. A run started from this folder:

    pdpp-conformance run --product conformance/v3 --out OUT --executor suite \
      --target conformance/src/vana-run-context.ts --pass-env VANA_RUN_BRIDGE ...

The suite passes no runner variable named `PDPP_*`, so an operator's settings for one run (`PDPP_VANA_REF`,
`PDPP_SUITE_CACHE`, Account's slot, the page folder) go in `$VANA_RUN_BRIDGE/operator.json`, which `launch` reads.

`pushedRequest` sends RFC 9126's form body: the contract gives the flow routes `{authorizationDetailsJson}` but no path
into it, and Account's form parser reads the source from `authorization_details[0].source.id`. The values go into the
body unencoded, so a stream or source name with `&`, `+`, `=` or `%` would break it.
