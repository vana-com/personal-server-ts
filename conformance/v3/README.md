# The version 3 conformance kit

This folder is what the PDPP conformance suite reads to assess the Personal Server (`run --product conformance/v3`,
see `../README.md`). A product team can copy it as a model: the files marked CHANGE describe this product and are
rewritten for another one; the files marked KEEP are suite fixtures and are copied unchanged.

| File or folder | What it is for | |
|---|---|---|
| `declaration.json` | What the product offers: roles, topology and the answer to each optional feature, with its evidence. | CHANGE |
| `parameters.base.json` | How to reach the product: pins, launcher, configurations, listeners, addresses, identities, clients, routes and timings. | CHANGE |
| `parts/auth.json` | The consent-review address and the review, decision and token-exchange routes. | CHANGE |
| `parts/decl.json` | The statements folder and the declaration-document route. | CHANGE |
| `parts/disclosure-template.json` | The exact sentences the final review uses for each held-data facet, for the suite's wording rules (Core 6.16). | CHANGE |
| `parts/operator.json` | Where the Personal Server's reply to a submitted record states the producer's decision (accepted, unchanged, append-only conflict). | CHANGE |
| `parts/hosted.json` | Clients registered by metadata document and the hosted-client offer. | CHANGE |
| `parts/life.json` | The stored-state builds `historyLoss` and `storeFault`. | CHANGE |
| `parts/owner-views.json` | The owner offer/decommission routes and the owner lifecycle view decoders (grant list, offer, decommission). | CHANGE |
| `parts/pages.json` | The consent and grants page tasks the suite's browser runs, and the owner's page session and signer key. | CHANGE |
| `parts/passive.json` | The connection-handle prefix the passive-record cases use. | CHANGE |
| `parts/res.json` | Source and connection aliases, the foreign seed record and the resource routes. | CHANGE |
| `launch` | The launcher the suite runs (`up`, `down`, `release`); writes the env file named by `launcher.envNames`. | CHANGE |
| `hooks/life/` | `state-fault.mjs`, the stored-state faults made on a stopped server, and its notes. | CHANGE |
| `hooks/pages/NEEDS.md`, `hooks/res/README.md` | What the launcher and the kit still owe the page and resource cases. | CHANGE |
| `server-declarations/` | The fixture source declarations the boot loads, matching the suite's seeded streams. | KEEP |
| `statements/` | Signed declaration items, verified against the pins in `parameters.base.json`. | CHANGE |
| `PENDING.md` | What is written here but not yet in effect, each with what closes it. | CHANGE |
| `README.md` | This page. | CHANGE |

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

## Targeted checks and known non-offers

| First reason in the published baseline | Records | What this kit can observe |
|---|---:|---|
| `control:representativeSessions` | 13 | Not offered. This AS approves with the authenticated owner credential, not an independently authorized representative (product `packages/core/src/pdpp-http/pdpp-auth.ts:1734–1800`). Keep `representative-approval: false` and the existing `owner-review.approve-as-grantor` non-offer. A second owner is not a representative. |
| `control:openProviderAction` | 10 | Not offered. The deployed RS advertises owner/client data tokens and its query surface (`packages/core/src/pdpp-http/pdpp-well-known.ts:20–43`, `packages/core/contracts/routes.json`), not a provider action and separate action authority. Do not use ingestion or connection controls as the provider-action fixture. |
| `control:declarations.fetch` | 10 | Not offered. The AS accepts supplied document bytes on an operator route (`packages/server/src/routes/pdpp-declarations.ts:61–81`) and loads local declarations; neither is fetching a pointer supplied by a client. The suite requires an independent listener observation to decide the absence, and the pinned built-in target has no kit binding for that pointer probe. Keep `declaration-retrieval: false` and leave the undecided records visible. |
| `control:resources.introspection.answer.exp-soon` | 4 | Wired as a targeted profile below. It asks the real AS to issue a client access token with a 120-second lifetime and the existing kit introspection route observes it. |
| `control:lifecycleDeployment.open.freezeLifecycleReplica` | 4 | Not offered in this deployment. `parts/life.json` records absence of the independently serviceable lifecycle replica, scoped to this replica-disabled boot. The suite still checks metadata and can require separate evidence. This is not a claim about backup/restore or the product's replica-enabled configurations. |
| `fixture:approved-authorization-code` | 7 | Already bound through the browser owner task, the suite's preregistered callback and the actual AS code exchange. These rows reached a callback without an approved code; do not create one in a fixture. Diagnose the product answer before changing the binding. |
| `fixture:authorization-callback` | 5 | Already bound through the same real flow. The suite did not receive a terminal callback in these rows. Diagnose the exact review/decision/return before replacing the browser path; a callback URL or code provided by the kit is not evidence. |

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

## What stays outside this folder

`launch` still runs `../scripts/vana-target.sh` and `../scripts/vana-account.sh` and reads `../suite.env` for the
suite, Personal Server and Account commits. Those files are outside `v3/` and are not part of the kit a product team
copies; another change removes the scripts.
