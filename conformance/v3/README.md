# The version 3 conformance kit

This folder is what the PDPP conformance suite reads to assess the Personal Server (`run --product conformance/v3`,
see `../README.md`). A product team can copy it as a model: the files marked CHANGE describe this product and are
rewritten for another one; the files marked KEEP are suite fixtures and are copied unchanged.

| File or folder                   | What it is for                                                                                                                      |        |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------ |
| `declaration.json`               | What the product offers: roles, topology and the answer to each optional feature, with its evidence.                                | CHANGE |
| `parameters.base.json`           | How to reach the product: pins, launcher, configurations, listeners, addresses, identities, clients, routes and timings.            | CHANGE |
| `parts/auth.json`                | The consent-review address and the review, decision and token-exchange routes.                                                      | CHANGE |
| `parts/decl.json`                | The statements folder, operator declaration submission, and owner readback of the retained document.                                | CHANGE |
| `parts/disclosure-template.json` | The exact sentences the final review uses for each held-data facet, for the suite's wording rules (Core 6.16).                      | CHANGE |
| `parts/operator.json`            | Where the Personal Server's reply to a submitted record states the producer's decision (accepted, unchanged, append-only conflict). | CHANGE |
| `parts/hosted.json`              | Clients registered by metadata document and the hosted-client offer.                                                                | CHANGE |
| `parts/life.json`                | The stored-state builds `historyLoss` and `storeFault`.                                                                             | CHANGE |
| `parts/owner-views.json`         | The owner offer/decommission routes and the owner lifecycle view decoders (grant list, offer, decommission).                        | CHANGE |
| `parts/pages.json`               | The consent and grants page tasks the suite's browser runs, and the owner's page session and signer key.                            | CHANGE |
| `parts/passive.json`             | The connection-handle prefix the passive-record cases use.                                                                          | CHANGE |
| `parts/res.json`                 | Source and connection aliases, the foreign seed record and the resource routes.                                                     | CHANGE |
| `launch`                         | The launcher the suite runs (`up`, `down`, `release`); writes the env file named by `launcher.envNames`.                            | CHANGE |
| `hooks/life/`                    | `state-fault.mjs`, the stored-state faults made on a stopped server, and its notes.                                                 | CHANGE |
| `hooks/pages/NEEDS.md`           | What the launcher and the kit still owe the page cases.                                                                             | CHANGE |
| `hooks/res/`                     | `operator-receipt.mjs` and `stream-completion.mjs`, the resource steps the launcher runs.                                           | CHANGE |
| `server-declarations/`           | The fixture source declarations the boot loads, matching the suite's seeded streams.                                                | KEEP   |
| `statements/`                    | Signed declaration items, verified against the pins in `parameters.base.json`.                                                      | CHANGE |
| `PENDING.md`                     | What is written here but not yet in effect, each with what closes it.                                                               | CHANGE |
| `README.md`                      | This page.                                                                                                                          | CHANGE |

## How the parameters are assembled

The kit has no assembly step of its own. The suite reads `parameters.base.json` and every `parts/*.json` at the start
of a run and merges them into one parameters document; the suite's `assemble v3` prints the result. Arrays in a part are
appended to the base's arrays (`hooks/pages/NEEDS.md`), so `configurations.builds` and `launcher.envNames` hold the base's
entries and the parts' entries together.

Four routes are written in both `parameters.base.json` and `parts/res.json` with different bodies: `declarationSubmit`,
`ingest`, `ingestDelete` and `ownerTokenMint`. Which copy the assembled document keeps is the suite's merge rule, which is
not written in this repository, so both copies stay until that rule is checked (`PENDING.md`, item 4); then the copy
the suite drops is the one to delete. `declarationDocumentSubmit` in `parts/decl.json` posts to the same URL as
`declarationSubmit` but is a separate route with its own name, so both are live.

The declaration readback uses the same AS origin as authorization. The owner-authenticated
`GET /pdpp/v1/owner/declarations/:source` returns the current registry document as
`artifact`, preserving its bytes inside the JSON response, plus that document's
`declaration_version`. The suite's `routes.declarationRead` uses `{source}`,
not the submitted fixture or the operator route's summary. It must still read
the same artifact independently for its before/after comparison.

The existing owner-authenticated form POST in `parts/auth.json` matches the
product's co-located introspection route. At suite revision
`0e9c4739de34824233da15b14876eacd1223fd47`, `localResourceResolution` is an
internal `HttpTargetConfig` input, not an accepted v3 parameters property.
The suite's built-in target needs to bind that input from independent
deployment evidence before it offers the local resource observations. The
product evidence is
`repo:packages/core/src/pdpp-http/pdpp-records.ts#L1131`
(local token resolution) and
`repo:packages/core/src/pdpp-http/pdpp-auth.ts#L2224-L2307`
(owner-authenticated introspection). Do not invent an RS-to-AS network receipt
or add an invalid parameters key to substitute for that suite wiring.

## Targeted checks and known non-offers

| First reason in the published baseline                      | Records | What this kit can observe                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ----------------------------------------------------------- | ------: | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `control:representativeSessions`                            |      13 | Not offered. This AS approves with the authenticated owner credential, not an independently authorized representative (product `packages/core/src/pdpp-http/pdpp-auth.ts:1734–1800`). Keep `representative-approval: false` and the existing `owner-review.approve-as-grantor` non-offer. A second owner is not a representative.                                                                                                                                                                                                                                              |
| `control:openProviderAction`                                |      10 | Not offered. The deployed RS advertises owner/client data tokens and its query surface (`packages/core/src/pdpp-http/pdpp-well-known.ts:20–43`, `packages/core/contracts/routes.json`), not a provider action and separate action authority. Do not use ingestion or connection controls as the provider-action fixture.                                                                                                                                                                                                                                                       |
| `control:declarations.fetch`                                |      10 | Not offered. The AS accepts supplied document bytes on an operator route (`packages/server/src/routes/pdpp-declarations.ts:61–81`) and loads local declarations; neither is fetching a pointer supplied by a client. The suite requires an independent listener observation to decide the absence, and the pinned built-in target has no kit binding for that pointer probe. Keep `declaration-retrieval: false` and leave the undecided records visible.                                                                                                                      |
| `control:resources.introspection.answer.exp-soon`           |       4 | Wired as a targeted profile below. It asks the real AS to issue a client access token with a 120-second lifetime and the existing kit introspection route observes it.                                                                                                                                                                                                                                                                                                                                                                                                         |
| `control:lifecycleDeployment.open.stageIssuance`            |       3 | Not offered on the PDPP AS. Discovery advertises only `authorization_code` and `refresh_token` grants (product `packages/core/src/pdpp-http/pdpp-auth.ts:709`); the Personal Server device login (`packages/server/src/routes/auth-device.ts`) is a separate CLI flow, not staged PDPP issuance with a declared snapshot. Token re-delivery is not offered either: a second exchange of one authorization code is refused (`packages/core/src/pdpp/tokens.ts:227-238`). `parts/life.json` declares both variants absent; the suite confirms discovery and the actual refusals. |
| `control:tokens.openOwnerLifecycle.ownerHistory.inventory`  |       3 | Not offered. No Personal Server route returns the stored instruction/report ledger (`PENDING.md` item 13; `GET /pdpp/v1/owner/lifecycle/history` is history currency), so `ownerHistory.instruction` stays unserved. Do not substitute the history-currency response for the ledger inventory.                                                                                                                                                                                                                                                                                 |
| `control:evidenceBindingFixture`                            |       1 | Not offered. `evidence-profiles: false` in `declaration.json` (product `packages/core/src/api/pdpp-records-list.ts:144-186`); there is no served record with composed evidence of a pinned profile revision to bind.                                                                                                                                                                                                                                                                                                                                                           |
| `control:reviewReceipts.separatedSignedBlobDeadline`        |       1 | Not offered in this deployment. Topology is `co-located` with `separated-topology: false` and `signed-blob-redirect: false` in `declaration.json` (product `packages/core/src/pdpp-http/pdpp-blobs.ts:660-666`), so there are no separated-role send/receive/expiry tuples to record.                                                                                                                                                                                                                                                                                          |
| `control:lifecycleDeployment.open.systemClock`              |       1 | Not offered. `clock` is not bound (`PENDING.md` item 2); this deployment has no operator-settable system clock on a throwaway machine to set back outside the product.                                                                                                                                                                                                                                                                                                                                                                                                         |
| `control:capability:rate-limit`                             |       2 | Offered, above the probe. The measured server keeps the product default per-grant read limit (burst 1000, 100/second, owner reads exempt; product `packages/core/src/schemas/server-config.ts:112-116`, wired `packages/server/src/app.ts:727-734`), so 150 admitted reads do not decide it and a no-limit declaration would be false. A disposable clock-state boot can lower the budget through the launcher (`conformance/scripts/vana-target.sh:1101-1110`); the suite must use that binding or a probe above the declared burst.                                          |
| `control:openCollectionTimeline`                            |       2 | Not bound. No disposable collection producer is declared in `v3/` and `clock` is not bound (`PENDING.md` item 2), so there is no independently controllable clock to bind; the suite/deployment must supply both or mark it not applicable with that reason.                                                                                                                                                                                                                                                                                                                   |
| `control:controls.declareEmptyRequiredFloor`                |       2 | Product preserves an explicit empty floor: declaration intake maps `schema.required` to `required_fields` keeping `[]` (`packages/core/src/pdpp/declaration.ts:243`). The kit template binds `schema.required` from the suite-supplied stream, so the suite must supply `required: []` explicitly; omitting it is not the same observation and the template must not silently optionalize the floor.                                                                                                                                                                           |
| `control:kit.pages`                                         |       1 | Account/suite selector contract. `choose-accounts` checks `[data-testid="pdpp-instance-{p.stream}-{p.instance}"]` (`parts/pages.json:30-45`); when the suite-supplied stream value holds selector-changing characters the suite refuses the selector before the page opens. The kit cannot sanitize a testid it does not own: Account must offer a stable, selector-safe instance testid (or the suite must escape substituted values). Dropping `choose-accounts` would lose the instance picks, so it stays.                                                                 |
| `control:identifierElectionReceipt.initial` / `.continuity` |     1+1 | No kit receipt binding. Pairwise subjects exist in the AS (`packages/core/src/pdpp-http/pdpp-auth.ts:80`, `withPairwiseSubject`) but the owner identifier choice and its retained consent receipt are Account surface (`WORKLIST.md` AS-29d: with no owner choice two clients received the same subject.id); the kit has no witnessed choice/grant/approval tuple to bind until Account offers that choice and the suite witnesses it.                                                                                                                                         |
| `control:privacyStatusChannels`                             |       1 | Inventory published, unverified. `parts/privacy.json` records the pushed entry point with status `unverified`: timing is in-process only and the consent broker (Account) is not observed, so the client-visible channel inventory cannot be decided from this kit alone; Account must publish its broker observables.                                                                                                                                                                                                                                                         |
| `control:lifecycleDeployment.open.freezeLifecycleReplica`   |       4 | Not offered in this deployment. `parts/life.json` records absence of the independently serviceable lifecycle replica, scoped to this replica-disabled boot. The suite still checks metadata and can require separate evidence. This is not a claim about backup/restore or the product's replica-enabled configurations.                                                                                                                                                                                                                                                       |
| `fixture:approved-authorization-code`                       |       7 | Already bound through the browser owner task, the suite's preregistered callback and the actual AS code exchange. These rows reached a callback without an approved code; do not create one in a fixture. Diagnose the product answer before changing the binding.                                                                                                                                                                                                                                                                                                             |
| `fixture:authorization-callback`                            |       5 | Already bound through the same real flow. The suite did not receive a terminal callback in these rows. Diagnose the exact review/decision/return before replacing the browser path; a callback URL or code provided by the kit is not evidence.                                                                                                                                                                                                                                                                                                                                |

For the expiry case only, run the same pins and kit with a fresh result directory. From `packages/conformance-suite`
in the pinned suite checkout, with the usual Account checkout setup:

```sh
VANA_CONFORMANCE_ACCESS_PROFILE=cache-bound node --import tsx src/cli.ts run \
  --product "$kit/conformance/v3" --executor suite --out "$out" \
  --pass-env VANA_ACCOUNT_CHECKOUT --pass-env VANA_CONFORMANCE_ACCESS_PROFILE \
  --select 8.L1957b/rs-cached-introspection-ages-out
```

The AS still issues the credentials and determines their expiry; the suite waits in real time and measures the real
resource response. At issuance 120 seconds permits both the first leg (enough lifetime to distinguish the 60-second
bound) and the expiry leg (the suite can wait until `exp` is 12 seconds away). Do not set this profile for ordinary
full-suite runs: other cases need the normal lifetime, and a targeted run is partial rather than a replacement for
the published baseline. A changed cause, incomplete run, or missing deciding observation is not a pass.

### Profiles in a full run

`.github/workflows/conformance-full-run.yml` runs the cases of both profiles in slices of their own, each with its
profile, and leaves them out of every other slice. The targeted commands here are for a local check.

### Bounded read profile for the two rate-limit records

Use a fresh disposable result directory and the usual Account checkout. Set
`VANA_CONFORMANCE_READ_PROFILE=bounded-reads` and pass it through the suite launcher
with `--pass-env VANA_CONFORMANCE_READ_PROFILE`. Select
`rate-limit-exhaustion-refusal` and `rate-limit-refusal-retry-after` on this
profile only. It sets a four-read burst and one read per second on the actual
record-read handler. It does not change normal runs or the suite's separate
clock-controlled configuration. The suite still has to observe an actual 429
and Retry-After behavior; the configuration alone proves neither.

## What stays outside this folder

`launch` still runs `../scripts/vana-target.sh` and `../scripts/vana-account.sh` and reads `../suite.env` for the
suite, Personal Server and Account commits. Those files are outside `v3/` and are not part of the kit a product team
copies; another change removes the scripts.
