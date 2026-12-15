# The signing gate: what it guarantees and what it does not

Repo: vana-com/personal-server-ts, branch `conf/signing-gate-1214`, folder `conformance/gate/` (read the code at the head of the branch).
Suite checkout for the table test: pdpp `lane/conf-product-1214`, read-only. Reader's job: try to break the claim below. Run
nothing that signs. Read the code, not this account of it.

## The procedure (the only one this folder supports)

Run from the kit checkout, for each of the three signed runs (the one-hour pack is linked into the run as `RUN-s99`, with
`RUN.oneHourSlot`, before step 1). The settings are `PDPP_GATE_V`, `PDPP_GATE_PLAN`, `PDPP_GATE_CACHE` and nothing else (README.md).

1. Resolve the gate and keep its digest: `python3 -I conformance/gate/gate.py RUN > answer.json` (exit 3 and a reason on a refusal; the line `"digest"` is the answer's identity).
2. Join the page: `bash conformance/gate/pagejoin.sh RUN` (writes `RUN.page.json`, `.private.json`, `.unrun-family.json`, `.page.txt` in the official V).
3. Write the admissions tally: `python3 -I conformance/gate/admit_run.py RUN /absolute/path/tally-RUN.txt` (exit 0 only when it wrote the file).
4. Close with a verify: `python3 -I conformance/gate/gate.py RUN --verify DIGEST` (DIGEST from step 1; exit 0 only when nothing the answer covered has changed).

The deps tree (the gate's `DEPS`) is built by one script, never by hand: `bash conformance/gate/build-deps-tree.sh SUITE_COMMIT DEST` (DEST must not exist).
It extracts the suite commit's `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml` and the workspace folders the lockfile links (the conformance suite and
what it depends on, and the root's own workspace dependencies), checks that pnpm is the version the commit's `packageManager` names, and runs
`pnpm install --frozen-lockfile --offline --ignore-scripts --filter '@pdpp/conformance-suite...'` (pnpm isolated layout, from the local pnpm store; a package
missing from the store fails the install and `install.log` in DEST says which). It never prunes: a dangling workspace link or a workspace folder without a
`package.json` stops it with pnpm's own output, and DEST is left for the owner to read. It then writes `built-from.json` (suite commit, lockfile blob id and sha256,
pnpm version) and runs the gate's own `deps_digest` over the result, printing the digest or the refusal. A tree built twice, at two paths, from one suite commit gave
one digest. Build one tree per suite commit the signed runs use; a run whose suite commit has another lockfile is refused (round 7).

Operator step before step 1, which the gate cannot check: the signing and the revocations were pulled fresh for this run.
An isolated control (the rows file) counts only if it started within 72 h of the run's start (before or after) and ran at the run's suite and kit heads or at
heads where no frozen file changed: record controls again after a change to `src/harness/` of the suite or to the frozen kit files. The gate
refuses a signed folder that is newer than its marker or than the run, but it has no lower bound on how old the signing is (see
"Known limits").

Removed from this folder because the procedure does not need them (each was surface for a hole): `final-check.py` and its inputs
(`branches.txt`, `bdone.tsv`, `PDPP_GATE_LEAD`, `PDPP_GATE_TOOL`, `PDPP_GATE_FINAL_OUT`); the scratch mode of the page join and of
the admission (no `V`, `OUTD`, `PAGEJOIN_CACHE`, `PAGEJOIN_CARRIED`, `PAGEJOIN_DEPS`, `PDPP_GATE_TSX`, `JOIN` settings: the deps tree and
the loader are the gate's); the interim (short run laid over a full run) tally and the "unchanged" shortcut of the tally.

## Threat model (read first)

The gate protects against **accident, staleness, mixing and partial state**: a wrong, missing, stale, voided, foreign, reused or
half-written input, with an honest operator. It decides whether a run's numbers may be counted and says why not when they may not.

It does **not** defend against an operator who forges files. Anyone who can write the run folder, the signed folder, the
caches, the deps tree or the operator's own scripts can make the gate agree. Findings that matter only for forgery are under
"Not defended". The settings that name trust anchors (signed folder, public key, signed-at marker, noise-floor list, kit and
suite checkouts, deps tree) are fixed paths under the passwd entry's home; moving one, or running with another `$HOME`, needs an
explicit test flag, and the answer is then a **test run** that no consumer counts.

## What must hold

A run counts only when it is **signed** (an unsigned run is a rehearsal: it can be joined, the tally refuses it), every input is
present, belongs to this run and these pins, is of the right age, and nothing was voided. Any doubt refuses (`Refused`, CLI exit 3);
the gate never falls back to another mode. Every consumer reads a run through `gate.resolve`, binds what it reads to the answer's
digest, and stops on refusal or on a changed answer. The private signing key is never opened (only the public key is read).

### The gate answer and how it binds a consumer

`resolve(RUN)` returns one answer. Its `digest` is the sha256 of a canonical statement of what was checked: run, mode, test-run
flag, heads (suite, kit, PS commit, PS tree), every shard dir with the sha256 of its `measure.json`, `product.txt`, plan file,
`subject-pins.json`, `report.json`, `results.json` and `assessment.json`, the carried pack's origin, the signed files (with
`revocations.json` or its absence), the public key text, the signed-at text and the noise-floor list, the subject-pin digest, the git
tree ids of the kit and suite caches, a digest of the deps tree (the `package.json` of every package installed under `.pnpm`, the link string and the
`package.json` hash of the folder each package entry of the three `node_modules` folders the join reads resolves to, where every entry must be a link into
the deps tree and a real folder, an outside target or a linked scope refuses, and the tsx loader's entry file) and the sha256 of every script of this folder. The deps digest also covers `built-from.json` (suite commit, lockfile blob
and sha256, pnpm version of the build) and the git tree id of every workspace folder the `node_modules` links lead to (`DEPS/packages/x`, bound to the
run suite's own `packages/x`); the answer lists `depsBuiltFrom`.
`verify(RUN, digest)` recomputes it. The answer also says `countable`: signed and no test run.

- The page join marks both pages (`gateAnswer`: `scratch: false`, run, digest, mode); the public page also names the private page's
  sha256. `page_pair_ok` accepts a pair only when both marks are this answer's (run, digest, mode) and the pair is one join.
  The join fails when the suite's `registeredCheck` cannot be written. It verifies the answer before the join, merges the shard
  reports (covered by the digest), and verifies again; a failed join removes what it wrote.
- `admit_write.write` refuses an uncountable run, checks the page pair, runs `run.sh`, verifies the answer and the pair again,
  and only then writes the tally. Its header carries the gate line (run, mode, heads, shard-list hash, signed dir, digest), the
  page's sha256 and the isolated controls' inputs hash (every file the control judge read, with its hash).
- `admit-gate.sh` (inside `run.sh`) resolves the shard by its physical path, compares the caller's digest, refuses a test run,
  requires the shard to be one the gate accepted in the official V, the kit and the suite cache to be the gate's, and takes the shard
  list (JSON), the statements dir and the loader from the gate.
- Every gate input is a regular file, not a link, and inside the folder it belongs to. Whatever fails to parse, time out or read is a
  refusal, never an exception.

### Remaining window (stated, not closed)

The gate cannot make a read and its check one step. A write that is made after a consumer read an input and **undone before the
next verify** is not seen. The window is the time between a consumer's read and its closing `verify` (the join; `run.sh` inside the
tally; step 4 of the procedure). This needs an operator who writes into the run folder during a read: see "Not defended".

## State table (input -> where it is checked -> rule)

States tested per input: right, absent, empty, wrong-subject, other-run, stale-rerun; every state but `right` refuses. Single
exception: `signed-at.txt` absent or blank **and** no signed folder at all -> mode "unsigned" (uncountable). `signed-at.txt` absent
or blank beside any signed path -> refuse.

| Input | Checked in `gate.py` | Rule |
| --- | --- | --- |
| path settings, `$HOME` | `official` | V, PLAN, CACHE required, absolute, no whitespace, physical paths; a fixed-path override, or a `$HOME` that is not the passwd entry's, refuses without `PDPP_GATE_TEST_MODE=1` (then `testRun`). A link anywhere in the path of a fixed anchor (signed folder, public key, signed-at, noise-floor list, the two repos, deps tree) refuses, test mode or not: a symlinked dotfiles layout must be unlinked or run as a test. The kit checkout (`PSR`) is the one that holds the real gate folder, however the gate was started |
| run name `...-MMDDHHMM` | `_counted`, `_run_start` | real calendar date; the year is the one that puts the start minute within 2 h before the first shard's start |
| `RUN.nshards` | `_shard_ids` | one integer >= 1; exact set s0..sN-1; extra `RUN-sK` dir refuses (also a leading-zero spelling such as `RUN-s01`); s99 only beside `RUN.oneHourSlot`; N > 99 with a slot refuses |
| shard dirs | `_check_shard` | real dir (s99: a link into V to a real pack dir); a missing or void shard refuses |
| `measure.json` | `_check_shard` | `void` is false; product equals `product.txt`, which is one line and a full match of the product format, and a kit or suite it names is the one `measure.json` records; group equals the plan file (sorted lists); `startedAt` within 2 h and `finishedAt` within 6 h of the run start; parsed UTC stamps only |
| `results.json`, `assessment.json` | `_bound` | group, kit head, case windows (a case ends no earlier than it starts), file mtimes not before the measure start; assessment cases a subset of results cases, and at least one case ran |
| suite, kit, product, subject across s0..sN-1 | `_counted` | equal |
| carried pack (s99) | `_check_carried` | same product and subject as the run; not one of the run's shards; started within 72 h before the run and not after it (the **carry window**), and finished before the run's end window; at the run's suite and kit commits, or at ones whose difference (`git diff --no-renames`, so a rename counts under both names) touches no file of `CARRY_FROZEN` (the suite's own carry rule for the one-hour case: the list `longtest-carries.sh` reads, copied into `gate.py`); origin recorded in `carried` |
| `subject-pins.json` | `_artifacts`, `_signed` | identical on all shards; kit `subject-pins.mjs --same-subject` exit 0 |
| `signed-at.txt` | `_signed_at`, `_signed` | one UTC stamp, before the run start minute; no signed file is newer than it (10 s slack) or at or after the run start |
| signed files | `_signed` | `statements.json`, `trust-root.json`, `subject.json`, and `revocations.json` when present: regular files, JSON, same age rules; the revocations file's presence or absence is in the digest; the tally applies it exactly as the join does |
| trust root vs public key | `_signed` | every signer equals the public key text |
| void marker | `_signed` | a shard's `run/statements-void.txt` refuses |
| `subjectPinDigest` | `_signed` | same 64-hex on every shard; equals the digest of the signed subject |
| noise-floor list | `_stable` | first line carries whole hex tokens "kit X", "suite X", "PS X" (8 to 40 hex, each a prefix of the head); lists no rule; its hash is in the digest. Read in signed mode only: an unsigned run never counts |
| kit and suite caches | `verify_cache`, `_check_node_modules` | git tree ids equal the commit's; extra or missing files refuse; `.ok` alone proves nothing; their `node_modules` are exactly the join's links (suite: the two links into the gate's deps tree; kit: the suite link of this run, and the optional types link) |
| deps tree and tsx loader | `deps_digest` | named by the gate (`DEPS`), a pnpm `node_modules`; its digest is in the answer: the `package.json` of every package installed under `.pnpm` (a package folder, scoped or not, without one refuses; a dot-named entry without one refuses unless pnpm leaves it: `.bin`, `.pnpm`, `.modules.yaml`, the workspace state files), and, for every package entry of `DEPS/node_modules`, `DEPS/packages/conformance-suite/node_modules` and the hoisted `.pnpm/node_modules` (scoped members included), the link string and the sha256 of the `package.json` of the folder its real path is (a chain of links is followed to its end; scoped members one level into a real `@scope` folder), and the loader's entry file. Every such entry must be a link whose real path is a folder of the deps tree (a `.pnpm` package or a workspace folder such as `DEPS/packages/x`) that holds a `package.json`; a real folder, a file, a link to a folder outside the deps tree (also through a link), a dangling link (its folder could appear later), a link to a folder without `package.json` and a scope name that is a link refuse, naming the path and saying the gate needs a pnpm isolated install. The only entries that are not bound are the names pnpm leaves that are not packages (`NOT_PACKAGES` in `gate.py`: `.bin`, `.pnpm`, `.modules.yaml`, the workspace state files), recorded by name; nothing resolves a package from them and no consumer runs `.bin`. What is bound is the `package.json` of each resolved folder, not every file inside it (P2-E), except a workspace folder (its source runs in the join): its whole git tree id is bound and must equal the run suite commit's own folder (`git rev-parse SUITE:packages/x`; a folder the suite does not have, an added or changed file, or a changed executable bit refuses). `built-from.json` (a regular file of the tree, written by `build-deps-tree.sh`) must hold `{suite, lockfileBlob, lockfileSha256, pnpm}`; the blob must be the run suite commit's `pnpm-lock.yaml` (`git rev-parse SUITE:pnpm-lock.yaml`), else the gate says the tree was built from another lockfile and to rebuild it with the script. About 0.1 s warm on the real tree (1 GB) |
| `node_modules` above the caches | `_no_outer_node_modules` | none in the cache folder or any folder above it (node would resolve packages from it) |
| isolated controls | `isolated-controls.mts` (checks 7), `gate.py --carries` | the control run (its run id stamp, bound by the log digest) started within the carry window of the counted run's start, before or after it (a control is recorded after a run as often as before); its suite and kit heads (the digest-bound log line and the assessment's `suite.revision`, which must agree) are the counted run's or carry under the same rule as the one-hour pack; without the run's start and heads from the gate no control is admitted |
| scripts of this folder | `gate_scripts` | every `.py`, `.sh` and `.mts` that is not a test is hashed into the answer |
| node children | `node-env.sh` | allow-listed environment: PATH, HOME, LANG, TMPDIR, forced dummy values for the target's settings, the four subject variables from `static-rows-env.sh` |
| PS checkout for static rows | `static-rows-env.sh` | an existing checkout is not a link, is at the PS commit, is clean, and its `packages` tree is the PS tree |

Table test: `conformance/gate/test_gate_table.py`. Command in `README.md`. Last run: gate 357 pass / 0 fail / 5 n/a (339 before round 7, 327 before round 6, 314 before round 5); the 4 suite
rows were not run in the last run (no suite checkout with their test files), 4 pass / 0 fail before. The 4 suite rows that count n/a in that run are closed on the suite side, on `origin/conf/trust-1214`
(2e7ecbb194), where their test files are (`na-agree-declaration-1212`, `p7-715-4-not-run-reason-1212`); the table was not run against
that branch.

## Findings

Round 1 (earlier read): F1 signed folder beside a missing signed-at ran as unsigned (fixed: refuses); F2 New Year date handling
(parsed stamps); F3 the page join lost the gate's exit status; F4 an inherited statements dir popped too late; F5 a second gate call
could disagree (now compared in full; the final-check consumer is removed); F6 stale control-judge unit tests (cell requires >= 11 tests).

Round 2 (read at 73a7c52a1): P1-1 page binding, P1-2 carried pack, P1-3 environment, P1-4 caches, P1-5 time window, P1-6
check-then-read, P2-7 malformed input, P2-8 links, P2-11 whitespace and shard list, P2-12 child environment, P2-13 noise-floor tokens,
P2-14 PS checkout, P2-16 same-second stamp: fixed, with the cells named `P1-1: ...` to `P2-16: ...` in the table; round 3 closes what
those left open.

Round 3 (read at 1fb25849c). Cell names are the table's row prefixes.

| ID | Finding | Result | Cells |
| --- | --- | --- | --- |
| P1-A | revocations neither gated nor applied by the tally | **fixed**: `revocations.json` is a signed file (same rules, in the digest); `admit.mts` passes it as the join does | "P1-A: ..." (5 gate cells), "P1-6: verify ...: a revocations.json appears / is removed", source audit "the tally (admit.mts) builds its attestation context with the revocations" (a source read, not a run) |
| P1-B | trust anchors move with `$HOME`; TSX and deps unfixed; lead folders movable | **fixed**: home is the passwd entry's, a different `$HOME` refuses (test mode: test run); deps tree and loader are the gate's (`DEPS`, test-mode override only), no `PDPP_GATE_TSX` or `PAGEJOIN_DEPS`; the lead, tool and final-out settings are removed with `final-check.py` | "P1-B: ..." (5), "P1-3: PDPP_GATE_DEPS overridden ..." (2) |
| P1-C | code that runs unbound: node_modules, the suite cache handed to run.sh, the folder's own scripts | **fixed**: cache `node_modules` are exactly the expected links; deps digest in the answer; `admit-gate.sh` requires the gate's suite cache; script hashes in the answer | "P1-C: ..." (5), "P1-6: verify ...: a package of the deps tree changed version / the tsx loader was swapped", the "consumer: admit (run.sh via admit-gate.sh)" cells (gate-cache and shard checks) |
| P1-D | carried pack: no age, foreign heads, self-carry | **fixed**: window 72 h, not a shard of the run, heads equal or carried by `CARRY_FROZEN` | "P1-D: ..." (6) |
| P1-E | consumers go on ungated; refusal lost as exit 0; crashes | **fixed**: no scratch mode, physical path, `admit_run.py` exits 1 on a refusal, timeouts and I/O errors are refusals | "P1-E: ..." (3), "consumer: status admit (admit_run.py -> admit_write.write)", "consumer: admit (run.sh via admit-gate.sh)" |
| P1-F | final-check GO on skipped branch rows | **removed** with `final-check.py` | none (the code is gone) |
| P2-A | digest misses inputs consumers read | **fixed**: plan, pins, `report.json`, deps, scripts in the digest; the controls file and every file the control judge reads are recorded with their hashes in the tally header (links read as absent) | "P1-6: verify ...: a shard report.json appears / the subject pins changed", unit tests "every file the control judge read is recorded ...", "a rows file that is a link counts as absent" |
| P2-B | page binding is mark-only | **fixed**: mark mode checked; public page names the private page's hash; the join fails without `registeredCheck` | "P2-B: ..." (2 tally cells), "consumer: page join, official page carries the gate answer digest, the public page names the private page", source audit "an official join fails when registeredCheck cannot be written" (a source read) |
| P2-C | unsigned counts; empty assessment; product.txt search | **fixed**: only a signed, non-test run counts; an assessment with no case that ran refuses; `product.txt` is a full match | "P2-C: ..." (5) |

Round 4 (read at be0c23152). The third read's finding numbers; cell names are row prefixes.

| ID | Finding | Result | Cells |
| --- | --- | --- | --- |
| R4-1 | carried pack: a rename of a frozen file evades; a pack that started after the run carries | **fixed**: `git diff --no-renames`; a pack that started after the run refuses | "P1-D: carried pack at a kit commit that moved a frozen file (a rename)", "... suite commit that moved a frozen file into harness/ (a rename)", "P1-D: carried pack that started after the run did", "P1-4: gate.py --carries: a kit commit that moved a frozen file" |
| R4-2 | deps digest ignores scoped link targets, the kit `@types` target, packages without `package.json` | **fixed**: link targets one level into `@scope` folders for both `node_modules` and the hoisted `.pnpm/node_modules`; a package folder without `package.json` refuses | "P1-6: verify ...: a scoped link moved to another installed version (P1-2)", "... a hoisted @types entry moved ...", "P1-C: an installed package folder without package.json" |
| R4-3 | a link in the path of a trust anchor; the kit checkout follows how the gate was started | **fixed**: a link in a fixed anchor's path refuses; the gate folder is resolved to its real path, so `PSR` is the checkout that holds it | "P1-3: the signed folder / the deps tree / signed-at.txt reached through a link in its path", "P1-3: gate.py reached through a link to its folder judges against the checkout that holds the real folder" |
| R4-4 | isolated controls have no age or instrument bound | **fixed**: age and heads as for the one-hour pack, supplied by the gate | "P1-4: an isolated control older than the carry window, or run at heads that do not carry, is not admitted (unit tests)", "P1-4: admit-gate.sh hands the control judge the run's start, heads, carry window and gate.py", "P1-4: gate.py --carries: ..." (4) |
| R4-5 | `pagejoin.sh` refused every real join: `gate.py --heads` printed 6 fields, the join read 7 (the table stub printed 7) | **fixed**: `--heads` prints the deps folder before the test flag; a cell reads the real gate's output with `pagejoin.sh`'s own `read` line | "P2-A: gate.py --heads, read by pagejoin.sh's own read line: DEPS and the test flag land in their variables" |
| R4-6 | P2s | **fixed**: node resolution above the caches; `product.txt` kit/suite suffix; a case that ends before it starts; `RUN-s01` spelling; page join timeout; the tally names the page hashed before `run.sh` read it | "P2-A: a node_modules folder above the cache folder ...", "... product.txt names another kit than measure.json", "... a case run that ends before it starts", "... a shard folder spelled RUN-s01 ...", source audits "the page join runs its node child under a timeout", "the tally names the page hashed before the admissions check read it" (source reads, not runs) |

Round 5 (fourth read, at be52011e3).

| ID | Finding | Result | Cells (each shown red with its fix removed) |
| --- | --- | --- | --- |
| R5-1 (P1) | a package that is a real folder in `DEPS/node_modules`, a scope folder, the suite workspace `node_modules` or the hoisted `.pnpm/node_modules` was recorded as `[name, None]` and its `package.json` never hashed: the folder could be replaced or edited with the digest unchanged | **fixed**: every entry of those folders must be a link, except `NOT_PACKAGES`; anything else refuses with its path | "R5-1: a package entry of ... that is a real folder" (5 places), "a file that is not a link among the entries", "a real-folder package of ... has its package.json replaced after the answer" (4: refused at resolve, or at verify), "the entries pnpm leaves that are not packages ... are accepted" |
| R5-2 (P2) | a dot-named folder without `package.json` under `.pnpm/*/node_modules` was skipped by its dot, not by name; no cell for a scoped package without `package.json` | **fixed**: skipped only when on `NOT_PACKAGES`; a scope name that is not a folder refuses | "R5-2: a dot-named folder without package.json under .pnpm that pnpm does not leave", "R5-2: a scoped installed package folder without package.json" |
| R5-3 (P2) | `isolated-controls.mts` read the run id stamp with `Date.UTC`, which rolls an impossible date (hour 25, month 13) into a real one | **fixed**: the stamp must round-trip as a UTC date and time, else the control is refused | unit test "a run id stamp that is not a real date is refused ..." (counted by the table's unit-test cell, which now requires 16 tests) |

The real deps tree (`~/.local/state/pdpp-conformance/pagejoin-deps`) was listed before the round 5 change: no real-folder package in any of the three
folders (non-link entries: `.bin`, `.modules.yaml`, `.pnpm`, `.pnpm-workspace-state-v1.json`), and its deps digest was the same before and after that change.

Round 6 (fifth read, at 3fdcc668fe).

| ID | Finding | Result | Cells (each shown red with its fix removed) |
| --- | --- | --- | --- |
| R6-1 (P1) | `_links` bound the link string only: a linked `@scope` folder (members never listed), a link to a folder outside the deps tree or through another link, and a workspace link (`DEPS/packages/x`) had no `package.json` hashed, so what node resolves could change under an unchanged digest | **fixed**: each package entry's real path must be a folder of the deps tree with a `package.json`, whose sha256 is recorded; a linked scope refuses (pnpm makes real scope folders, and the real tree has none) | "R6-1: a link of DEPS/node_modules / the suite workspace node_modules / the hoisted .pnpm/node_modules to a folder outside the deps tree", "a link to a link that ends outside", "a scope name of DEPS/node_modules that is a link", "a link to a folder of the deps tree that has no package.json / does not exist", "R6-1: ... has its package.json replaced after the answer" (outside link, link chain, linked-scope member, workspace link), "a workspace link ... is accepted" |
| R6-2 (P2) | a hoisted or copied layout refused without saying why | **fixed**: the refusal says the gate needs a pnpm isolated install | the R5-1 cells now require that text |
| R6-3 (P3) | the entries of `NOT_PACKAGES`, and a `.pnpm` entry without a `node_modules` level, are not bound | **recorded** in code comments: node resolves no package from them and no consumer runs `.bin` | none |

The real deps tree (`pagejoin-deps`) was checked with the round 6 digest before that commit: it is refused on 8 entries (7 workspace links whose folder is missing, and
`@pdpp/conformance-suite`, whose folder has no `package.json`). The tree was wrong, not the gate; round 7 builds a new tree (below).

Did the 8 entries expose the signed run? No (owner's check, recorded here in the owner's words): `~/.local/state/pdpp-conformance/pagejoin-deps/packages/conformance-suite`
holds only `node_modules`, its folder time is 12-12 22:36 (before the signed run of 12-14), and from inside it both `require.resolve('@pdpp/conformance-suite')` and
`import('@pdpp/conformance-suite')` fail (MODULE_NOT_FOUND). The other 7 links dangle. So no unnamed code could load through the 8 entries in the signed run: past
answers stand. Commands, run from that folder and repeated by this author: `node -e "try{require.resolve('@pdpp/conformance-suite');console.log('found')}catch(e){console.log(e.code)}"`
prints `MODULE_NOT_FOUND`; `node -e "import('@pdpp/conformance-suite').then(()=>console.log('found'),e=>console.log(e.code))"` prints `ERR_MODULE_NOT_FOUND` (the ESM spelling of the same error).

Round 7 (owner's ruling after round 6: the rule stays, no "absent" case; the tree is rebuilt, and the build is a script).

| ID | Finding | Result | Cells (each shown red with its fix removed) |
| --- | --- | --- | --- |
| R7-1 | the deps tree had no recorded origin: nothing said which suite commit or lockfile it was installed from, and a tree hand-built or hand-pruned looked like any other | **fixed**: `build-deps-tree.sh SUITE DEST` builds it (frozen, offline, filtered pnpm isolated install; fails instead of pruning) and writes `built-from.json`; the gate requires that file (regular, inside the tree, the four fields well formed), puts it in the deps digest and lists it in the answer as `depsBuiltFrom` | "R7-1: built-from.json of the deps tree is absent / is not JSON / is a link / is a folder / has a suite that is not 40 hex / a lockfile blob that is not 40 hex / a lockfile sha256 that is not 64 hex / no pnpm version", "R7-4: the answer records the suite commit, lockfile blob and sha256 and pnpm version ...", "the deps digest changes when built-from.json changes", "built-from.json replaced after the answer", "build-deps-tree.sh is one of the gate scripts the answer hashes" |
| R7-2 | a tree built from one lockfile could be used for a run whose suite commit has another | **fixed**: the lockfile blob in `built-from.json` must be `git rev-parse SUITE:pnpm-lock.yaml` of the run's suite commit | "R7-2: a deps tree built from another lockfile than the run suite's refuses" |
| R7-3 | the source of a workspace folder (`DEPS/packages/x`) runs in the join, but only its `package.json` was bound (P2-E) | **fixed**: the git tree id of each workspace folder the links lead to is in the digest and must equal the run suite's own folder | "R7-3: a workspace folder ... with a file added to it / a source file changed / its executable bit set ...", "... that the run suite does not have refuses", "a source file of a workspace folder replaced after the answer" |

Real tree. `bash conformance/gate/build-deps-tree.sh 7ee0819c21e8dbe52bb5f1b222417b610caf52d7 ~/.local/state/pdpp-conformance/pagejoin-deps-r7` (suite commit of the signed
run `final-12142151`) succeeded offline from the local pnpm store with `--ignore-scripts` (pnpm 12.6.0, the version the commit's `packageManager` names; 361 packages) and the
gate's `deps_digest` over it is `c68aadf81ca7d43133ef5c1e1f17d11e8d4c7cbad3df535ec46c298f88064cb7`. The same build at a second path gave the same digest. Every link of the tree is
accepted by the round 6 rule (319 links, 0 refused). With the filter, pnpm still installs the workspace root (its dev dependencies give `node_modules/tsx`) and links the
root's workspace dependency `@pdpp/brand`; the script therefore also extracts `packages/pdpp-brand`, and the tree holds source folders for the conformance suite and the three packages
it and the root link to. Whether the results depend on the tree: the page join of `final-12142151` replayed into a scratch folder with the new tree gave the same
page data as published, byte for byte except one wall-clock stamp of the join run (`attestationScreenedAt`); the page facts built from it were identical to the published report.

## Known limits (recorded, not fixed)

- P2-D: case-by-case equality of results and assessment against the plan is not checked by the gate (real packs do not map one to one); join and admissions recompute it downstream.
- P2-E remainder: the deps digest names the installed packages and the loader, not every file of a 1 GB tree; a changed file inside an installed (`.pnpm`) package that keeps its `package.json` is not seen (a workspace folder is bound by its whole git tree since round 7). `built-from.json` is written by the build script and cross-checked against the lockfile blob of the run's suite commit; it does not prove the install matches the lockfile (pnpm's frozen install does that when the script runs). The build uses `--ignore-scripts`, so a package's install script has not run. The cache is derived data written before the full answer exists; it is verified before every use.
- R4 (P2-C): `CARRY_FROZEN` is a copy of the lead's frozen list, with no drift check against the suite's own list (that list lives in operator state outside this repository).
- R4 (P2-F): `PATH`, `HOME` and `TMPDIR` are inherited by the node children, so a stale `node` or `git` on `PATH` is not bound.
- P2-F: whitespace is refused in gate paths only; `PATH`, `HOME` and `TMPDIR` are inherited by the node children; `ADMIT_DEBUG`, `ADMIT_SUMMARY`, `ADMIT_MISSIDS` pass through `run.sh`; a git-ignored file in the static-rows checkout is not seen; the tally stamp is the page's full hash but is not searched or compared by any later reader; `isolated-controls.tsv` is a fixed operator file (its content is hashed into the tally header, not signed; each row's control is bound by digest, age and heads).
- The signed-at stamp has no lower bound: a year-old signing with a matching subject digest resolves, and a signed folder without `revocations.json` cannot be told from a stale one. The operator step before step 1 (pull the signing and the revocations fresh) is what closes this; the gate cannot check it.
- Timestamps are compared in whole seconds (sub-second truncation of case finish times: a case may end under one second outside the measured window).
- The carry window (72 h) and `CARRY_FROZEN` (a copy of the lead's frozen list, not a read of it) are constants in `gate.py`.

## Not defended

- An operator who writes the run folder, the signed folder, the caches, the deps tree or these scripts and forges every file coherently.
- A hostile `PATH`, `BASH_ENV` or interpreter startup file.
- A swap that is undone before the closing `verify` (the remaining window).
- The suite's statement screening and signing itself.

## Questions for a hostile reader

1. Find a run that counts although its pages were not joined from the gated shards, or although a statement it relies on is revoked.
2. Find a way to make the answer a non-test run while a trust anchor, the home folder, the deps tree or the loader is moved.
3. Find code that runs in the join or the admission that the answer does not name (cache, deps, scripts, static rows).
4. Find a carried pack that counts although it is old, is the run's own shard, or differs from the run by a frozen file.
5. Find a consumer path that runs without the gate (a spelling of the shard path, a scratch dir, an exit status read as success).
