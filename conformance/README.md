# PDPP conformance for the Vana Personal Server

This directory assesses the Personal Server as a PDPP authorization server and resource server with the public PDPP
conformance suite ([PDP-Connect/pdpp](https://github.com/PDP-Connect/pdpp), `packages/conformance-suite`). The
Personal Server runs its own AS (`/pdpp/v1/*`) and RS (`/v1/*`) on one origin. Vana Account
(`apps/account` in [vana-com/unity-surfaces](https://github.com/vana-com/unity-surfaces)) is the owner's consent
screen in front of the AS, so the run boots both.

PDPP has no reference implementation. The Personal Server is a product under assessment, and a Fail here is a
result about the product, not about PDPP.

## What each side owns

This directory holds what the Personal Server owns: the target module that drives it over HTTP, the launchers that
boot it and Account, its plan (`docs/`), and the reports. The suite owns the cases, the stand-in peers, the target
interface and the report format. Its `docs/targets/README.md` describes that split.

## Run it

From a clean checkout of this repository:

```sh
conformance/run.sh --out /absolute/path/to/empty/out
```

It writes `assessment.json` and `assessment.md` (the per-record assessment), `report.json` and `report.md` (the
per-case report), `provenance.json` (the suite, Personal Server and Account commits) and the suite's console output
into the out directory. Exit codes: 0 complete pass, 1 a failure, 2 incomplete evidence, 64 usage, 70 setup.

It needs git, Node with pnpm (corepack) and npm, Node 24 for Account (on PATH or installed by mise), docker, openssl,
flock, curl and python3. It needs no Doppler and no secret: Account runs on its own with a disposable database.

Run this directory's own tests, or typecheck it, against the same suite:

```sh
conformance/test.sh            # all of test/*.test.ts
conformance/test.sh --tsc
```

## Measure one group

`conformance/measure.sh` runs one group of cases (or `--full`) against a scratch copy of this checkout and says which
outcomes moved. It builds the server from the scratch copy's HEAD (`PDPP_VANA_REF=self`), not from the pin in
`suite.env`, so the lifecycle tests that need this branch's test clock can run.

```sh
conformance/measure.sh --out DIR (--group FILE | --full) [--suite-ref REF] [--suite-patch FILE] \
  [--kit-ref REF] [--kit-patch FILE] [--before DIR]
```

`FILE` lists case ids (`legacy:<caseId>`, `family:<caseId>`), comma or line separated. The suite and the kit run in
scratch worktrees (`~/code/pdpp/.worktrees/measure-<pid>`, `.worktrees/measure-<pid>` here) that the script removes;
a patch is applied to the scratch copy only. It prints `id  before -> after  reason-code` per test and the counts
that moved between unfinished (not-run, inconclusive, error) and finished (pass, fail, warning, not-applicable), and
writes `DIR/measure.json`. If the commit the run built (`provenance.json`) is not the scratch HEAD it prints
`VOID: built <x>, expected <y>` and exits 65. One measurement runs at a time (a lock names the holder; exit 75).

## How it fits together

- `suite.env` pins three commits: the suite (`PDPP_SUITE_COMMIT`), the Personal Server under test
  (`PERSONAL_SERVER_COMMIT`) and Account (`ACCOUNT_COMMIT`). To change one, edit it, run the assessment again and
  commit the report difference in `reports/` in the same commit. `scripts/move-pin.sh <40-hex commit>` sets
  `PDPP_SUITE_COMMIT` and changes no other line.
- `scripts/suite.sh` fetches the suite once (`git fetch --depth 1`) into `~/.cache/pdpp-conformance/<commit>`
  (override with `PDPP_SUITE_CACHE`), installs its dependencies with pnpm, and links
  `node_modules/@pdpp/conformance-suite` here to its `packages/conformance-suite`. Git ignores the link. `src/` and
  `test/` import the suite only by that package name, its public entry point. Pass `--suite DIR` to use a PDPP
  checkout you already have (add `--allow-unpinned` to `run.sh` if it is at another commit).
- `run.sh` fetches Account once into the same cache and installs it (or takes `--account DIR`), then runs
  `scripts/vana-target.sh up`, `scripts/vana-account.sh up`, the suite's CLI with
  `--target conformance/src/vana-personal-server.ts`, and stops both launchers on exit.
- `scripts/vana-target.sh` builds `PERSONAL_SERVER_COMMIT` from this clone's objects in a private detached worktree
  under its state directory (it never writes to this checkout), generates the boot file, boots the server on
  `127.0.0.1:8420`, seeds every stream and blob over HTTP, and on `stop` ends only the PID it recorded.
- `scripts/vana-account.sh` starts a disposable Postgres container, runs Account's migrations, starts `next dev`
  under Node 24 with only the environment names it lists, starts the Gateway fake (`scripts/vana-gateway-fake.mjs`,
  the one answer Account asks a Gateway: which server the owner has), and writes the rows a sign-in leaves behind: a
  user, a wallet and a session (Account keeps the SHA-256 digest of the session token). It fails if `/pdpp/authorize`
  redirects the owner to `/login`. Account's sign-in (Privy) is the one step it replaces.
- `vana-personal-server.target.json` is the target configuration. Per-boot credentials are `${NAME}` placeholders
  that the launchers export at run time.
- `src/vana-ps-page.ts` drives Account's `/pdpp/authorize` page in headless Chromium for the owner's reviews and
  decisions, and `src/vana-ps-page-read.ts` reads what the page says (statements, trust badge, expiry, access mode).
  The server boots with a wallet the launcher makes for the run as its owner, and the page signs for that wallet.
  `pages/index.json` in the output says which path each review used.
- `src/vana-personal-server.ts` is the target module. `src/vana-ps-adapter.ts` drives the server's routes for the
  legacy cases; `src/vana-ps-families.ts`, `src/vana-ps-resources.ts`, `src/vana-ps-selection.ts` and
  `src/vana-ps-owner.ts` supply the case families.
- `docs/vana-personal-server.md` is the assessment plan: what each family can observe and the inputs the server
  lacks. `docs/account.md` records why Account is the consent screen in front of the AS rather than a target alone.
- `reports/` holds the run at the pins in `suite.env`: `assessment.json`, `assessment.md`, `report.json`,
  `report.md`, `provenance.json`, and `notes.md`, which explains the outcomes. Regenerate them with
  `conformance/run.sh --out DIR` and copy those files from `DIR`.

## Owner endings on Account's screen: what is covered and what is not

In an Account run the owner's endings, narrowings and erasure requests are pressed on Account's screen where it has the
control, and the ledger `pages/owner-action-paths.jsonl` records for each action whether it went by `screen`, an Account
route or a server route, with the reason for a route (`src/vana-owner-action-path.ts`, `WHY`) and, for a screen action, how
long it took (`ms`, which includes opening the page) or what stopped it (`failed`). What this does and does not cover:

- **What proves a press.** The product's reply to the request that press caused. The kit waits for the control, takes the
  position in the page's requests, and presses with no further wait; the press's request is the FIRST one the page then starts
  that is a POST to the page's own server, to a path that equals the ending path (a trailing slash or a query is fine; a longer
  path is not), and whose JSON body names the press's target in the member Account's control puts it in: `client_id` with no
  `grant_ids` for the app's "End access", `grant_ids` equal to the grants for a grant's own control and for "End and ask for less",
  `grant_id` for the two erasure controls. A quoted string elsewhere in the body is not a name. Its reply is waited for (60 s answer
  limit); a request that starts later and is answered sooner never replaces it. A second matching request is counted in the ledger
  line (`requests`), not judged. The dialog's outcome element is the page's own statement: it must be shown now and agree with that
  reply (200 done, 202 pending, 503 partly saved). A hidden element revealed after a real reply is done; one shown with no request
  behind it is a finding after the answer limit. Nothing else on the server is read back to prove that grants the case did not
  name were left alone.
- **What this adapter is written for.** Account's ending control as built: a POST with a JSON body, answered 200 (complete), 202
  (pending) or 503 (partly saved). An Account build that ends by another method, body form, status or redirect is reported as a
  finding (no matching request, or an answer the screen does not agree with), never as a pass.
- **Cases that time their request.** A case that holds a request or stages a code with an age limit keeps that server's endings on
  their route while it does so (`src/vana-timed-window.ts`). The window is keyed by the server (scheme, host and port; the machine's
  own names are one host), so two cases on the same server share it: one case's held request routes the other's ending, and the
  ledger says `case-times-or-faults-the-request` for it. It ends on release or first exchange, at the fixture's teardown, or by
  itself (35 s for a held request, the code's age minus a margin for a staged code); a hold that outlives its limit sends the next
  ending to the screen.
- **Grants that end soon, or at an unknown time.** A grant that ends within 180 s (`SCREEN_WINDOW_MS`) stays on the route. So does an
  ending whose grant list does not answer 200, does not list the grant, or gives an end time that cannot be read (`expiryUnknown`).
- **Missing controls.** For "End access" a missing control is a finding (the page is built to have it). For "End and ask for less"
  and the two erasure controls it is not: when Account does not offer a control on its grants screen for the state the grant is in (for example the keep-or-delete choice is still offered, or a deletion is already on record), the action stays on its route, labelled `account-does-not-offer-this-on-screen-for-the-grants-state`, with the state the page showed in the ledger line's `state`. That is not a failed press and writes no `failed` line.
- **Races the kit does not close.** (1) The press's position is taken after the control is waited for and just before the click
  is sent; a request the page starts by itself in the few milliseconds between that position and the click being dispatched
  (moving the pointer, scrolling the control into view) still qualifies if it is a POST to the ending path naming this press's
  target. (2) The window of a case is checked just before confirm is pressed, but a window that opens between that check and the
  click still lets the press through. (3) The add-source step counts the row, then fills and presses; a row that shows between the
  count and the press gets a second press. The field and the row each get the answer limit (60 s), so the step can wait up to 120 s on a page that never takes over; each press waits longer than the one before (2, 4, 8, then 10 s) so that a slow page is not reloaded again before it is ready.
  (4) An outcome element that is already shown when the press is sent (left from an earlier press on the same page) is not told
  apart from this press's own; it proves nothing alone, since the press's reply must also agree with it, but a stale element
  that agrees with a real reply to the right request is accepted. Each kit page is opened fresh for a press, which keeps this to
  a page that shows an outcome before any press.
- **Time.** The first Account page of a server start takes about 9 s to compile; a later one about 1 s. A screen ending's `ms`
  includes that.

## Sign the operator's statements

Some requirements only the operator can state. After a run, `conformance/sign-statements.sh --run RUNDIR` lets a named
responsible person review each ready statement (accept, skip or quit), signs the accepted ones with an Ed25519 key kept under
`~/.config/pdpp-conformance` (mode 0600, created on first use, never in a repository), and checks them with the suite's own
screening against the run's report. The run records the SHA-256 of the Personal Server build, the Account build and the
configuration in `RUNDIR/subject-pins.json`; a statement is signed for exactly those pins, so a different build voids it and
the command offers the same review again. Pass the output directory to `run.sh --statements-dir DIR`: a verified statement is
listed as attested, never as a pass, and changes no measured result. `--dry-run` signs with a throwaway key it deletes. The
statement texts are in `statements/slots/`.

A judged reading of the product's own words is also a statement. When a case cannot decide a rule from a product reply (for
example whether the owner's delete notice states the stop-use duty), it reports "statement pending" and keeps the exact words
it captured with their SHA-256. `sign-statements.sh` reads them from the run's joined report (`--report`), shows each text and
the question asked of it, and signs one statement per text and question, carrying the digest. The statement closes the record as
"attested" only for those exact words: if the product serves other words, the digest differs and the statement closes nothing.
Nothing is read for you: with no joined report there are no reading statements to sign.

The same review covers the "not offered" PICS answers as declaration items (`statements/declarations/`, made from the
declaration table by `scripts/declaration-slots.mjs --table FILE`). A signed item says "Vana's Personal Server does not offer
<feature> on this deployment" and lists the tests it closes as does-not-apply; it goes to `DIR/declarations.json`, apart
from `statements.json`. `node scripts/sign-statements.mjs --verify-declarations DIR --run RUNDIR` prints `{test id: feature}`
for every test closed by a validly signed item for that run's pins, and `{}` for anything unsigned, void, expired or edited.
When earlier signatures are void only because the pins changed, items whose shown text and evidence are byte-identical are
re-signed after one confirmation; changed and new items are shown one at a time.

A declaration item may close only a test the pinned suite ties to its feature, and never a test the run recorded a pass or a
fail for. The signing command refuses the whole step, and signs and writes nothing, when an item lists a test that is not tied
or that has a recorded pass or fail; it prints each refused test with its feature and the reason. The suite ties a test to a
feature through the Core record it cites: the record's trigger must be one that `scripts/declaration-ties.mjs` lists for the
feature (its table maps this kit's feature names to the suite's trigger names; a feature with no entry is refused, and a
feature is never read from a test id). `--verify-declarations` applies the same check, so it needs the suite: pass `--suite DIR`
(or set `PDPP_SUITE_DIR`), or it closes nothing.

## Moving the Personal Server pin to this checkout

`PERSONAL_SERVER_COMMIT` pins `31958b7054` (v1.52.1), the commit the suite's earlier in-repository target assessed,
so this report is comparable with that one. To assess the code beside this directory instead, set
`PERSONAL_SERVER_COMMIT=self` in `suite.env`: `run.sh` then builds this checkout's `HEAD`, so commit first.
Uncommitted changes are not under test. Read each moved outcome before committing the new report: a new Fail is a
product finding, and a new Not verified names an input the launcher or target no longer supplies.

This code came from the PDPP repository, where it was Apache-2.0 licensed. Each file keeps its notice.
