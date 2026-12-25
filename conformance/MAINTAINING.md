# Keeping the published conformance result true

The published result measures one Personal Server build, through one Account build, against one PDPP suite release.
A change in any of those pins requires a new measurement before making a conformance claim for the new build.

## Check the published build

Run `node conformance/scripts/published-result.mjs` from a Git checkout. It compares `subject.pins.product` in the
suite's published `conformance/reports/run.json` with the checked-out commit's product: the sha256 digest of the files
`v3/product-paths` names, as `launch prepare` computes it. A commit that changes only the kit keeps that digest, so a
result can be published in a commit of its own. An older result that names a commit is compared with the commit. The
script requires the companion `assessment.json`, a finished measurement
status and confirmed cleanup. It does not fall back to `suite.env` or `v3/parameters.base.json`: those select inputs for a
measurement, not what an already published result recorded.

Pull requests targeting `main` warn against the PR head. Pushes of `v*` tags are strict, and manual runs can select
`strict`. Strict mode exits 1 for a missing, incomplete or mismatching result. No secrets, downloads, or local suite
checkout are needed. Run the focused unit tests with `node --test conformance/test/published-result.test.mjs`.

A result that names its Personal Server only in an older `reports/provenance.json` (the pre-v3 form) is reported as
legacy, never as a current thin-kit result. The check only compares the recorded product identity; it does not verify
signature validity, the published page, the Account or suite pins, or whether the assessment passed. Review those
independently before making any claim.

A tag that `semantic-release` pushes using `GITHUB_TOKEN` does not start a tag workflow. If maintainers want to block
that release path, they must add the strict check to the release job itself. This workflow does not change that job.

## Continuous checks

The scheduled and manually dispatched full run measure the pinned kit and Account in parallel. The reusable workflow
also accepts an Account revision from Unity Surfaces and checks that checkout with the same suite. Each measurement
starts a temporary public HTTPS host for synthetic client metadata and stops it afterward. The jobs are unsigned;
only the staged reports are uploaded, never launcher logs, evidence packs, or screenshots.

CI compares the joined result with `reports/assessment.json`. A known Fail is not a new regression, but a new Fail,
a baseline pass that regresses, or a missing baseline pass needs attention. Every planned slice must finish before
the workflow will compare results. At most 100 findings are rerun once. FLAKY means the targeted retry passed; the
retry runs only the tests behind the changed records, together in a fresh Account, so FLAKY also covers a test that
fails only after the other tests of its slice. A record that is FLAKY in several runs needs the same attention as a
regression. IMPROVED means a previously non-passing record now passes. Update the published result using the steps
below after an intended change; CI does not update it for you.

## Re-measuring

1. Check the three intended suite, Personal Server, and Account commits. See the README for the `suite.env` and v3 pins.
2. Run the suite's `run --product conformance/v3` as documented in the README. It writes `run.json`, `assessment.json`,
   evidence, and `subject-pins.json`. The hosted full-run workflow sends its report as an artifact and does not sign.
3. Compare the new assessment with the previous one. A rule that passed before and now fails is a product finding,
   not something to close with a signed statement.
   Signed statements count only when `launch prepare` names the build: the Personal Server pin is a full commit id and
   Account runs from the clean checkout that `scripts/vana-account.sh fetch` installed (the default).
4. Sign the statements that require a person using `conformance/sign-statements.sh --run RUNDIR`, then use the suite's
   `run --statements-dir DIR` to screen them for the same subject pins. See [Who signs](#who-signs).
5. A maintainer explicitly publishing that measurement should place the unchanged `run.json` and `assessment.json`
   from the same result folder in `conformance/reports/`. A run split into parts (`--instances`, or slices run on
   several machines) is one result folder after the suite's `run join --out DIR PART...`. For a split run, also write
   `conformance/reports/groups.json`: the suite revision and each part's `select` list from its `run.json`, in part
   order. CI measures in those groups, so a changed record means a changed product, not a changed grouping. Do not copy launch
   credentials or private logs. Confirm the reported product, Account, and suite commits against the intended release
   and run the identity check in strict mode.


## Who signs

A statement is signed by an accountable person at Vana, for the pins of that run, using a key that stays on that person's
machine under `~/.config/pdpp-conformance`. The signing command shows each statement and its evidence and asks that person to
accept or skip it. No automated process signs, and the key never goes into a repository, a workflow or a secret. A workflow in
this repository may measure; it never signs.

`scripts/statement-signer-core.mjs` is product-neutral and intended to move into the suite, so other kits can reuse it without copying this wrapper.
The wrapper keeps this product’s party, slot paths, build labels, run layout, and additional reading slots; the core keeps the existing confirmation, key handling, payload, and screening.

A signature is for exact pins. A different Personal Server or Account build voids it, and the command offers the same review
again. Items whose shown text and evidence are byte-identical can be re-signed after one confirmation; changed and new items
are reviewed one at a time.

## How a rule moves between treatments

The report treats each required rule in one of four ways. The suite decides which, from what the run recorded and what is
signed. Nobody sets it by hand.

| Treatment | Meaning | How a rule gets here |
|---|---|---|
| Measured | A test ran against the product and passed or failed. | The default for every rule the PICS answers select. |
| Attested | The test cannot decide it; a named person states it. Listed as attested, never as a pass. | A signed statement for this run's pins (including a signed reading of the product's own words, bound to their digest). |
| Declared not offered | The product does not offer the optional feature, so the tests tied to it do not apply. | A "not offered" PICS answer in `vana-personal-server.target.json` and a signed declaration item (`statements/declarations/`), for tests the suite ties to that feature. |
| Not applicable | The rule is for the other role, or the PICS answers make it not apply. | The suite, from the PICS answers and the role under test. |

Rules for moves:

- A measured failure is never overridden by a statement or a declaration. The signing command refuses a declaration item that
  lists a test with a recorded pass or fail, and refuses one that lists a test the suite does not tie to the feature.
- A statement closes a record only as attested and changes no measured result.
- A judged reading closes the record only for the exact words it was signed over. If the product serves other words, the
  digest differs and the statement closes nothing.
- A declaration that expired, was edited, or was signed for other pins closes nothing; the tests are not-run again and count
  against the result.

## Adding a feature the product now offers

1. Change the answer in `conformance/DECLARATION.md` (from "Not offered" to "Offered", with the product evidence as
   `file:line`) and in the `pics` items of `conformance/vana-personal-server.target.json` (`"answer": true`).
2. Delete its declaration item from `conformance/statements/declarations/`. Without it nothing closes the feature's tests as
   does-not-apply, so the suite selects and measures them.
3. If the kit has no case for the newly selected tests, they report not-run or not-verified and count as not proven. Add the
   case, or leave them visibly open; do not sign a statement to hide them.
4. Re-measure (above). If the feature is off in the shipped configuration but implemented, keep it offered and measure it in a
   second configuration with it switched on: add an entry to `conformance/second-configurations.json` and the result carries
   that label on the page.

The reverse (a feature removed) is a declaration: change the answer to "Not offered", add the declaration item with its
evidence, and have the accountable person sign it.

## The commands, in one place

| Need | Command |
|---|---|
| Does the published result still describe this code? | `node conformance/scripts/published-result.mjs` (add `--strict` to exit non-zero, `--json` for data) |
| Run the kit's tests | `SUITE_DIR/scripts/kit-test.sh conformance` (add `--tsc` for the type check) |
| Measure | the suite's `run` (README) |
| Sign the statements | `conformance/sign-statements.sh --run RUNDIR` |
| Page data from a run | `conformance/page-data.sh ...` |
| Update the page | `pnpm pdpp:refresh --report-dir OUTDIR ...` in `vana-website` |

What is not in the kit yet: the join of the shard packs into one page view, and the count (`headline.json`). Both are
workstation scripts. Until they move here, step 5 cannot be redone from this repository alone.
