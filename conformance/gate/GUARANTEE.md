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
pnpm version, and since round 10 the pnpm path and its sha256) and runs the gate's own `deps_digest` over the result, printing the digest or the refusal. The suite checkout it reads is the gate's fixed anchor
(`_FIXED['PDPP']` in `gate.py`); no setting changes it, and a failing `git` or parser inside the script stops it. A tree serves one suite commit: `built-from.json`
must name the run's suite commit, so build one tree per suite commit the signed runs use (offline, about one second).

How a built tree becomes the tree the gate judges (one step, and the gate shows it): the gate judges the folder `_FIXED['DEPS']` in `gate.py`, a constant of this
folder (in this branch `~/.local/state/pdpp-conformance/pagejoin-deps-r7`, with its `DEPS_DIGEST`; an environment variable moves it only in test mode, and then the answer is a test run).
Building a tree at another path changes nothing by itself. To make a built tree the judged one, change that one default to the tree's path **and `DEPS_DIGEST` to the digest the build printed** in one commit (this changes
the hash of `gate.py` in every answer; the gate refuses a tree whose digest is not `DEPS_DIGEST`: a tree that is changed or rebuilt after the commit is refused), then check `python3 -I conformance/gate/gate.py RUN --heads`: its sixth field is the deps folder the gate will judge. The answer
carries it as `deps`, with `depsBuiltFrom`. Until then the gate judges the old path; it cannot judge a tree other than the one it names.
The digest names the tree as it is on disk, files included (below): a rebuild gives another digest, even from one suite commit, because three files of an install differ
every time (`install.log`, `node_modules/.modules.yaml`, `node_modules/.pnpm-workspace-state-v1.json`: times and paths), all other 12,686 paths of the two builds compared equal.

Operator step before step 1, which the gate cannot check: the signing and the revocations were pulled fresh for this run.

Operator step before the first signing (round 10, P2-5): reproduce the deps digest once on a second machine: `python3 -I conformance/gate/gate.py --deps-digest SUITE_COMMIT` there, on a tree built there by `build-deps-tree.sh` from the same commit, with the same pnpm version (`built-from.json` records pnpm's path, version and sha256 for this). The digest pins **what was built here**; it does not prove that a clean install gives the same bytes, and three files of an install differ on every build, so a second machine can show only that the build recipe works and what differs. Do not sign until that run has been looked at.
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
the gate never falls back to another mode. The page join and the admissions tally (and `run.sh`, which the tally starts) read a run through `gate.resolve`,
bind what they read to the answer's digest, and stop on refusal or on a changed answer; a script of this folder that is run by hand and skips the gate is not
covered (see "Not defended"). The private signing key is never opened (only the public key is read).

### The gate answer and how it binds a consumer

`resolve(RUN)` returns one answer. Its `digest` is the sha256 of a canonical statement of what was checked: run, mode, test-run
flag, heads (suite, kit, PS commit, PS tree), every shard dir with the sha256 of its `measure.json`, `product.txt`, plan file,
`subject-pins.json`, `report.json`, `results.json` and `assessment.json`, the carried pack's origin, the signed files (with
`revocations.json` or its absence), the public key text, the signed-at text and the noise-floor list, the subject-pin digest, the git
tree ids of the kit and suite caches, a digest of the deps tree and the sha256 of every script of this folder. The deps digest is the sha256 of
every path of the tree (folder, file, link; no folder is left out and none is named in a list) with its type, every link's own target string and the sha256 of the
content of every file and its executable bit, plus the tsx loader's entry file and the layout checks of the state table. Every link anywhere in the tree must lead
inside it and exist; the tree must be what `build-deps-tree.sh` makes from the run's suite commit (state table). The answer lists `depsBuiltFrom`.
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
| `subject-pins.json` | `_artifacts`, `_signed` | identical on all shards; compared in python (`same_subject`: both artifact lists are lists of strings, both `configSha256` are strings, the sorted lists are equal). No node process runs (round 10); cells check that its answers equal `subject-pins.mjs --same-subject` on the real pins of `final-12142151` and on malformed ones |
| `signed-at.txt` | `_signed_at`, `_signed` | one UTC stamp, before the run start minute; no signed file is newer than it (10 s slack) or at or after the run start |
| signed files | `_signed` | `statements.json`, `trust-root.json`, `subject.json`, and `revocations.json` when present: regular files, JSON, same age rules; the revocations file's presence or absence is in the digest; the tally applies it exactly as the join does |
| trust root vs public key | `_signed` | every signer equals the public key text |
| void marker | `_signed` | a shard's `run/statements-void.txt` refuses |
| `subjectPinDigest` | `_signed` | same 64-hex on every shard; equals the digest of the signed subject |
| noise-floor list | `_stable` | first line carries whole hex tokens "kit X", "suite X", "PS X" (8 to 40 hex, each a prefix of the head); lists no rule; its hash is in the digest. Read in signed mode only: an unsigned run never counts |
| kit and suite caches | `verify_cache`, `_check_node_modules` | git tree ids equal the commit's; extra or missing files refuse; `.ok` alone proves nothing; their `node_modules` are exactly the join's links (suite: the two links into the gate's deps tree; kit: the suite link of this run, and the optional types link) |
| deps tree and tsx loader | `deps_digest`, `_tree`, `_built_from` | named by the gate (`DEPS`). **The whole tree is walked** (`_tree`, no list of folders): every link at any depth, in any folder, must have its own target inside the tree (as written, so a chain cannot leave and come back) and end at an existing path inside it, else it refuses; a path that is not a folder, file or link refuses; the digest holds every path with its type, every link's target string and the sha256 of every file's content and executable bit (measured on the real tree: 11,864 files, 272 MB, 825 links, 0.5 to 2.3 s). On top, the layout of a pnpm isolated install is required (these refusals name the path and say the gate needs a pnpm isolated install; they no longer bind anything the whole-tree digest does not): the `package.json` of every package installed under `.pnpm` (a package folder, scoped or not, without one refuses; a dot-named entry without one refuses unless pnpm leaves it: `NOT_PACKAGES`), and every package entry of `DEPS/node_modules`, `DEPS/packages/conformance-suite/node_modules` and the hoisted `.pnpm/node_modules` must be a link to a folder of the tree holding a `package.json` (a real folder, a file, a dangling link, a linked scope refuse). The tree must be what `build-deps-tree.sh` makes from the run's suite commit: `built-from.json` (a regular file of the tree) must hold `{suite, lockfileBlob, lockfileSha256, pnpm}` and **every field is compared**: `suite` is the run's suite commit, `pnpm` is the version its `package.json` names in `packageManager`, `lockfileBlob` and `lockfileSha256` are those of the tree's own `pnpm-lock.yaml`; the tree's `package.json`, `pnpm-lock.yaml` and `pnpm-workspace.yaml` are the suite commit's blobs (`git rev-parse SUITE:file`); and every workspace folder a link leads to (`DEPS/packages/x`, found from the links) is the suite commit's own folder (`git rev-parse SUITE:packages/x` equals its git tree id, `node_modules` left out). Round 9 adds: every `packages/<x>` folder of the tree is compared with the suite commit's own folder whether or not a link leads to it; `built-from.json` may carry `npmrcBlob` (the git blob of the suite commit's `.npmrc`, or null) which must equal the commit's own, and the tree's `.npmrc` must be present exactly when the commit has one and equal it; and the digest must equal the expected value committed with the path (`DEPS_DIGEST` in `gate.py`; none in test mode unless `PDPP_GATE_DEPS_DIGEST` is set, which refuses outside test mode). What is not bound: that the installed packages are what the lockfile names (the gate does not re-derive the tree; the frozen install at build time does), the contents of `NOT_PACKAGES` names are hashed as files but never resolved as packages, and file modes other than the executable bit, folder modes and every time stamp are not in the digest (R9-9). About 0.1 s for the layout checks and 0.5 to 2.3 s for the walk on the real tree |
| `node_modules` above the caches and the deps tree | `_no_outer_node_modules` | none in the cache folder, the folder of the deps tree, or any folder above either (an early, plain refusal). **The guarantee is not this check**: the join and the admission run with node's permission model (below), so a package in any other folder (`$HOME/.node_modules`, a `node_modules` the check does not name) cannot be read and its load fails |
| deny by default | `node-env.sh` (`gate_node_perm`), `pagejoin.sh`, `run.sh`, `static-rows-env.sh` | every node launch of this folder runs with `--permission --allow-worker` and an explicit read list. The join may read the deps tree, this folder, the suite and kit caches, the shard folders, the signed folder, the subject pins and its own empty temp folder, and write its three output files and that temp folder. The admission may read the same (and the statements, the run's files and the pins; with `ADMIT_SUMMARY` also the controls file and each row's run folder) and write only its temp folder. A read or write outside, a worker's, and a child process are refused with `ERR_ACCESS_DENIED`; **no node process of this folder can start a child process** (round 10): `--allow-child-process` is in no launch line; the tally's carry questions are written to a file by node, answered by `run.sh` outside node (`carries_answer.py`, the gate's own `gate.carries`) and read back; the static-rows script's `git` questions are answered by `git_replay.py` outside node (read-only `rev-parse`, `cat-file`, `grep`). Table cells R9-1, R10-2 |
| isolated controls | `isolated-controls.mts` (checks 7), `gate.py --carries` | the control run (its run id stamp, bound by the log digest) started within the carry window of the counted run's start, before or after it (a control is recorded after a run as often as before); its suite and kit heads (the digest-bound log line and the assessment's `suite.revision`, which must agree) are the counted run's or carry under the same rule as the one-hour pack; without the run's start and heads from the gate no control is admitted |
| the gate folder | `gate_scripts` | the whole folder tree is hashed into the answer: every file at any depth, tests and notes too. It refuses a folder that is not a git checkout, one with an untracked or ignored file (`git status --porcelain --ignored --untracked-files=all`), a link or a special file |
| node children | `node-env.sh` | allow-listed environment (`env -i`): `PATH=/usr/bin:/bin` (fixed, not inherited), `LANG=C`, forced dummy values for the target's settings, the four subject variables from `static-rows-env.sh`, `TSX_TSCONFIG_PATH`; `HOME` and `TMPDIR` are a fresh empty folder per run (removed at the end), not the operator's; the working folder is a third fresh empty folder (round 10). Node itself is started by its absolute path (`$GATE_NODE`), not found on `PATH` |
| PS checkout for static rows | `static-rows-env.sh` | an existing checkout is not a link, is at the PS commit, is clean **with no untracked and no ignored file** (`status --porcelain --ignored --untracked-files=all`), and its `packages` tree is the PS tree. Round 10: the same refusal applies to the checkout at `CACHE/ps-<commit>` named in the read list |

Table test: `conformance/gate/test_gate_table.py`. Command in `README.md`. Last run: gate 480 pass / 0 fail / 5 n/a, suite outcome tests 8 pass / 0 fail (415 before round 10, 379 before round 9, 357 before round 8, 339 before round 7, 327 before round 6, 314 before round 5); the 4 suite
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
| R6-3a (P3) | the entries of `NOT_PACKAGES` (and their contents) are recorded unbound | **recorded** in code comments: node resolves no package from them and no consumer runs `.bin` (round 8: their files are now hashed with the rest of the tree) | none |
| R6-3b (P3) | a `.pnpm` entry without a `node_modules` level is skipped silently | **recorded** in code comments: node resolves no package from it (round 8: its files are hashed with the rest of the tree) | none |

The fifth read (`gate-read5.md` §5) gave one P1, one P2 and two P3s: R6-1, R6-2, R6-3a, R6-3b. They were one row (R6-3) until round 8. The folder holds no other P3 of that read or of the fourth
read; the fourth read's report is not in this folder, and round 5's table (R5-1 P1, R5-2 P2, R5-3 P2) is what the implementer was given from it. A count of three P3s for round 5 is not recorded anywhere here.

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
gate's `deps_digest` over it was `c68aadf81ca7d43133ef5c1e1f17d11e8d4c7cbad3df535ec46c298f88064cb7` (round 7 rule; the value changes with round 8, below). Every link of the tree is
accepted by the round 6 rule (319 links, 0 refused). With the filter, pnpm still installs the workspace root (its dev dependencies give `node_modules/tsx`) and links the
root's workspace dependency `@pdpp/brand`; the script therefore also extracts `packages/pdpp-brand`, and the tree holds source folders for the conformance suite and the three packages
it and the root link to. Whether the results depend on the tree: the page join of `final-12142151` replayed into a scratch folder with the new tree gave the same
page data as published, byte for byte except one wall-clock stamp of the join run (`attestationScreenedAt`); the page facts built from it were identical to the published report.

Round 8 (sixth read, at 41588dcf2d: one P1, two P2, three P3). The class is closed, not the instance: the digest no longer depends on a list of folders.

| ID | Finding | Result | Cells (each shown red with its fix removed) |
| --- | --- | --- | --- |
| R8-1 (P1) | node also resolves from `DEPS/packages/<other-workspace>/node_modules` and `DEPS/node_modules/.pnpm/<pkg>/node_modules/<dep>`, which `_links` never listed and `_oid` skips: a link there to another present version or outside the tree passed with the digest unchanged (the round 5 and round 6 defects one level down, a third time) | **fixed as a class**: `_tree` walks the whole tree; every link anywhere must lead inside it and exist; the digest holds every path, every link string and every file's content hash. No folder is named. | "R8-1: a link in another workspace folder's own node_modules / in a .pnpm package's own node_modules / in a folder that is no node_modules at all to a folder outside the tree refuses", "a link that leaves the tree and comes back", "a link ... that does not resolve", "a named pipe", "a link ... into .pnpm (what pnpm makes) is accepted", "... after the answer": a file of a package changes (package.json the same) / is added / is removed / a file of a workspace folder's own node_modules changes / a link inside a .pnpm package is moved to another present package with the same package.json; "the deps digest changes when one file of a package changes and its package.json does not" |
| R8-2 (P2) | `suite`, `lockfileSha256` and `pnpm` of `built-from.json` were recorded and never compared; the tree's own lockfile, `package.json` and `pnpm-workspace.yaml` were never read | **fixed**: all four fields are compared (suite with the run's suite commit; pnpm with its `packageManager`; blob and sha256 with the tree's own lockfile); the tree's three root files must be the suite commit's blobs | "R8-2: built-from.json whose suite / lockfile sha256 / pnpm / lockfile blob ... refuses", "the tree's own package.json / pnpm-lock.yaml / pnpm-workspace.yaml differs from the suite commit's refuses", "a lockfile and a built-from.json that agree with each other but not with the suite commit refuses" |
| R8-3 (P2) | `build-deps-tree.sh` read the workspace folder list with `mapfile < <(...)`, which hides a failure of `git` or the parser; `PDPP` was an unchecked override | **fixed**: a command substitution (a failure stops the script; checked with a `git` that fails on the lockfile: exit 1, no folder made); the checkout is the gate's fixed anchor, no override | not a table cell (a script; the check above was run by hand) |
| R8-4 (P3) | no stated step by which a built tree becomes the tree the gate judges | **fixed**: the procedure says it (one default in `gate.py`, checked with `--heads`) | none (text) |
| R8-7 (aid) | no single command printed the deps digest of a tree | **added**: `gate.py --deps-digest SUITE` | "R8-7: gate.py --deps-digest SUITE prints the deps digest the answer carries", "... refuses a tree the answer refuses (exit 3)" |
| R8-5 (P3) | `--ignore-scripts`: a package with a JS fallback for a missing native build could differ | **recorded** in the known limits | none |
| R8-6 (P3) | the root's devDependencies are in `DEPS/node_modules` and resolvable by bare imports from the suite and kit caches | **recorded**: each is a link into `.pnpm` and, since round 8, every file of it is in the digest, so it is named, not unbound | none |

Overclaims of the sixth read's Part C, corrected in this file: the deps digest was described as covering "the three node_modules folders the join reads" (it now covers the whole tree);
the state table's bound set omitted the folders of R8-1 (rewritten); the procedure did not say how DEST becomes the judged tree (said above); the built-from limit said "cross-checked against
the lockfile blob" when only the blob was (now all fields, the tree's root files, and the table counts above).

Deps digest value. The digest of the real tree changes with round 8 because its inputs changed (the whole tree is now in it): the tree `pagejoin-deps-r7` was not rebuilt. Round 7 value
`c68aadf81ca7d43133ef5c1e1f17d11e8d4c7cbad3df535ec46c298f88064cb7`; round 8 value `b981042845a9890d1ecf754422886b264fc8f51d401ef20362ba890cc6d1ec7d`. The command that prints it:
`PDPP_GATE_TEST_MODE=1 PDPP_GATE_DEPS=$HOME/.local/state/pdpp-conformance/pagejoin-deps-r7 python3 -I conformance/gate/gate.py --deps-digest 7ee0819c21e8dbe52bb5f1b222417b610caf52d7`
(without the two variables it prints the digest of the tree the gate names, `_FIXED['DEPS']`).

Round 9 (seventh read, at b09223c532: two P1, three P2, four P3). The direction changed from naming every path node could resolve to **denying by default**: the join and
the admission cannot read what the gate did not hash.

How: every node launch of this folder (`pagejoin.sh`, `run.sh`, `static-rows-env.sh`) runs with node's permission model (`node-env.sh`, `gate_node_perm`; node v26.14.0): `--permission
--allow-worker`, a read list of the folders the gate hashed or the run names (the deps tree, this folder, the suite and kit caches, the shard folders, the signed folder, the subject pins) and a write list of
the files the process makes. The child's `HOME` and `TMPDIR` are a fresh empty folder, removed at the end. A load, read, write, child process or worker outside the lists is refused with
`ERR_ACCESS_DENIED`; worker threads are the one extra permission, because tsx's transform runs in a worker (it inherits the limits). The experiment: with the flag, tsx, the page join and the tally
produced byte-identical pages and tallies to a run without it on the real shards of `final-12142151` (unsigned copy, scratch folder); without the flag each probe in the table loads.

| ID | Finding | Result | Cells |
| --- | --- | --- | --- |
| R9-1 (P1) | a `node_modules` in an ancestor of the deps tree, `$HOME/.node_modules` or another folder node walks to, and textual pointers in hashed files (`package.json` `main` and `imports`, `tsconfig` `paths` and `extends`), were never bound | **fixed by denying**: the launch cannot read outside the lists, so each of these fails to load. The early plain refusal also names an ancestor `node_modules` of the deps tree (R9-2) | "R9-1: ..." (13 probe cells on the page join, 5 on the admission, the source audit of every node launch) |
| R9-2 (P1) | the deps tree's own ancestors were not checked | **fixed**: `_no_outer_node_modules` checks them (message only; the guarantee is R9-1) | "R9-2: a node_modules above the deps tree refuses / none is accepted" |
| R9-3 (P2) | a gate `.mts` ran under a `tsconfig.json` or `package.json` above this folder that nothing hashed | **fixed**: this folder holds its own `package.json` (hashed with the scripts), so the nearest scope is the gate's; node's package scope lookup is not itself permission checked, so this is the one thing that closes it | "R9-1: a package.json above the gate folder does not govern the gate's own .mts files" (red when the file is removed) |
| R9-5 (P2) | the digest was not compared with an expected value; an unlinked workspace folder was hashed but not compared with the suite | **fixed**: `DEPS_DIGEST` in `gate.py` is committed with the tree's path and the gate refuses another digest (`PDPP_GATE_DEPS_DIGEST` is test mode only); every `packages/<x>` folder is compared with the suite commit's own | "R9-5: ..." (8 cells) |
| R9-6 (P2) | `build-deps-tree.sh` kept the operator's `HOME` and npm settings | **fixed**: the install runs with `env -i PATH HOME=<empty folder> XDG_CACHE_HOME`; the suite commit's `.npmrc` is extracted and recorded in `built-from.json` (`npmrcBlob`), and the gate compares it with the commit's own. Measured: a rebuild of suite `7ee0819c21e8` with the new script has the same 15,260 paths as `pagejoin-deps-r7`, and every file equal except the four known to differ (`install.log`, `built-from.json` (the new field), `.modules.yaml`, `.pnpm-workspace-state-v1.json`) | "R9-6: ..." (6 cells) |
| R9-7 (P3) | no cell for the build script's stop when `git` fails | **added**: a `git` that fails on the lockfile stops the build, no tree | "R9-7: build-deps-tree.sh stops ..." |
| R9-8 (P3) | stale comments in `gate.py` | **fixed** (module docstring, `NOT_PACKAGES`) | none (text) |
| R9-9 (P3) | `_tree` binds the executable bit only | **recorded**: other mode bits, folder modes and time stamps are not in the digest; node does not read them | none |
| R9-10 (P3) | the tsx cache lived in `TMPDIR` outside the tree | **fixed by the same change**: `TMPDIR` is the run's own empty folder and the only writable one besides the outputs | "R9-1: the join's temp folder is its own ..." |

Known limits of the permission model, recorded here and not hidden: node's lookup of the nearest `package.json` (`type`, `imports`, `exports`) is only partly permission checked (an experiment gave `ERR_ACCESS_DENIED` for a denied parent), so the gate also refuses a `package.json` above any read-list folder (R9-3, R10-8); a `tsconfig` `extends`
that points outside is not read under the flag (its `paths` do not apply, so a load fails, it never loads); round 10 replaced the grant of the upper-cased spelling of the working folder: every node launch starts from a fresh empty folder, the one read grant for tsx's case test is the inverted-case spelling of that folder, and the launch stops with a message if that spelling already exists (`gate_case_clear`); no node process of this folder starts a child process any more (the first
version of this paragraph said the tally and the static-rows script could; both are now answered outside node); the signed folder, the subject pins, the shard folders, the controls file and each row's folder are readable as data;
`gate.py` and the other python of this folder are not under the model (the gate is the checker); the shell wrappers still find `bash`, coreutils, `timeout`, `nice`, `tar` and `pnpm` on `PATH` (node, python and git are bound by absolute path and sha256 in the answer).

Deps digest value. The digest of the real tree changes with round 8 because its inputs changed (the whole tree is now in it): the tree `pagejoin-deps-r7` was not rebuilt. Round 7 value
`c68aadf81ca7d43133ef5c1e1f17d11e8d4c7cbad3df535ec46c298f88064cb7`; round 8 value `b981042845a9890d1ecf754422886b264fc8f51d401ef20362ba890cc6d1ec7d`. The command that prints it:
`PDPP_GATE_TEST_MODE=1 PDPP_GATE_DEPS=$HOME/.local/state/pdpp-conformance/pagejoin-deps-r7 python3 -I conformance/gate/gate.py --deps-digest 7ee0819c21e8dbe52bb5f1b222417b610caf52d7`
(without the two variables it prints the digest of the tree the gate names, `_FIXED['DEPS']`).

Round 9 (seventh read, at b09223c532: two P1, three P2, four P3). The direction changed from naming every path node could resolve to **denying by default**: the join and
the admission cannot read what the gate did not hash.

How: every node launch of this folder (`pagejoin.sh`, `run.sh`, `static-rows-env.sh`) runs with node's permission model (`node-env.sh`, `gate_node_perm`; node v26.14.0): `--permission
--allow-worker`, a read list of the folders the gate hashed or the run names (the deps tree, this folder, the suite and kit caches, the shard folders, the signed folder, the subject pins) and a write list of
the files the process makes. The child's `HOME` and `TMPDIR` are a fresh empty folder, removed at the end. A load, read, write, child process or worker outside the lists is refused with
`ERR_ACCESS_DENIED`; worker threads are the one extra permission, because tsx's transform runs in a worker (it inherits the limits). The experiment: with the flag, tsx, the page join and the tally
produced byte-identical pages and tallies to a run without it on the real shards of `final-12142151` (unsigned copy, scratch folder); without the flag each probe in the table loads.

| ID | Finding | Result | Cells |
| --- | --- | --- | --- |
| R9-1 (P1) | a `node_modules` in an ancestor of the deps tree, `$HOME/.node_modules` or another folder node walks to, and textual pointers in hashed files (`package.json` `main` and `imports`, `tsconfig` `paths` and `extends`), were never bound | **fixed by denying**: the launch cannot read outside the lists, so each of these fails to load. The early plain refusal also names an ancestor `node_modules` of the deps tree (R9-2) | "R9-1: ..." (13 probe cells on the page join, 5 on the admission, the source audit of every node launch) |
| R9-2 (P1) | the deps tree's own ancestors were not checked | **fixed**: `_no_outer_node_modules` checks them (message only; the guarantee is R9-1) | "R9-2: a node_modules above the deps tree refuses / none is accepted" |
| R9-3 (P2) | a gate `.mts` ran under a `tsconfig.json` or `package.json` above this folder that nothing hashed | **fixed**: this folder holds its own `package.json` (hashed with the scripts), so the nearest scope is the gate's; node's package scope lookup is not itself permission checked, so this is the one thing that closes it | "R9-1: a package.json above the gate folder does not govern the gate's own .mts files" (red when the file is removed) |
| R9-5 (P2) | the digest was not compared with an expected value; an unlinked workspace folder was hashed but not compared with the suite | **fixed**: `DEPS_DIGEST` in `gate.py` is committed with the tree's path and the gate refuses another digest (`PDPP_GATE_DEPS_DIGEST` is test mode only); every `packages/<x>` folder is compared with the suite commit's own | "R9-5: ..." (8 cells) |
| R9-6 (P2) | `build-deps-tree.sh` kept the operator's `HOME` and npm settings | **fixed**: the install runs with `env -i PATH HOME=<empty folder> XDG_CACHE_HOME`; the suite commit's `.npmrc` is extracted and recorded in `built-from.json` (`npmrcBlob`), and the gate compares it with the commit's own. Measured: a rebuild of suite `7ee0819c21e8` with the new script has the same 15,260 paths as `pagejoin-deps-r7`, and every file equal except the four known to differ (`install.log`, `built-from.json` (the new field), `.modules.yaml`, `.pnpm-workspace-state-v1.json`) | "R9-6: ..." (6 cells) |
| R9-7 (P3) | no cell for the build script's stop when `git` fails | **added**: a `git` that fails on the lockfile stops the build, no tree | "R9-7: build-deps-tree.sh stops ..." |
| R9-8 (P3) | stale comments in `gate.py` | **fixed** (module docstring, `NOT_PACKAGES`) | none (text) |
| R9-9 (P3) | `_tree` binds the executable bit only | **recorded**: other mode bits, folder modes and time stamps are not in the digest; node does not read them | none |
| R9-10 (P3) | the tsx cache lived in `TMPDIR` outside the tree | **fixed by the same change**: `TMPDIR` is the run's own empty folder and the only writable one besides the outputs | "R9-1: the join's temp folder is its own ..." |

Known limits of the permission model, recorded here and not hidden: node's lookup of the nearest `package.json` (`type`, `imports`, `exports`) is not permission checked, so a `package.json`
above the allowed folders can still govern resolution of a file that is inside them (closed for this folder by R9-3; the deps tree's own scopes are inside the digest); a `tsconfig` `extends`
that points outside is silently unread under the flag (its `paths` do not apply, so a load fails, it never loads); the process may read the upper-cased spelling of the current folder (tsx tests
the file system's case-sensitivity with it; it names nothing on a case-sensitive one); the tally with `ADMIT_SUMMARY` and the static-rows script may start child processes (the first runs `gate.py
--carries`, the second runs `git`), so what they start is limited only by the code the gate hashed; the signed folder, the subject pins, the shard folders, the controls file and each row's folder are readable as data;
`gate.py` and the other python of this folder are not under the model (the gate is the checker); `PATH` is still inherited.

Deps digest value. Rounds 9 and 10 do not change it (round 10 re-printed it with `--deps-digest`, with and without the test variables): `b981042845a9890d1ecf754422886b264fc8f51d401ef20362ba890cc6d1ec7d` (tree `pagejoin-deps-r7`, suite `7ee0819c21e8`). The gate's default `DEPS` is now that tree and
`DEPS_DIGEST` is that value. The command that prints it: `python3 -I conformance/gate/gate.py --deps-digest 7ee0819c21e8dbe52bb5f1b222417b610caf52d7`.

Overclaims of the seventh read's Part C, corrected in this file: "every consumer" binds to the answer (the page join and the tally do; a script run by hand does not); the deps tree "must be
what `build-deps-tree.sh` makes" (it is compared with the commit's files and workspace folders, and with the digest named in `gate.py`; the installed packages are not re-derived); the
`node_modules` above the caches row (it was the whole defence; it is now only the early message); the allow-listed environment row (`HOME` and `TMPDIR` were inherited; they are not now).

Round 10 (eighth read, at ef44f2103a: two P1 of one class, five P2, P3s). The class: launches the deny-by-default model did not cover. Rule now: **no node process of this folder starts a child process, and every launch is listed** (the table "Every process launch of this folder" below, checked by cell R10-11).

| ID | Finding | Result | Cells (red = the cell fails with its fix removed; mutation runs on the round 10 head) |
| --- | --- | --- | --- |
| R10-1 (P1) | `gate.py` started node on `subject-pins.mjs --same-subject` with no permission model; its exit decided signed mode | **fixed**: `same_subject` (`gate.py`, standard library); the node launch is gone | "R10-1: same_subject answers as the kit script does on ..." (real pins of `final-12142151` and variants) and "... refuses malformed input" (8 red with `same_subject` always true); "R10-1: gate.py starts no node" (red when a node subprocess call is added to `gate.py`) |
| R10-2 (P1) | the admission node always had `--allow-child-process`, and found `python3` on `PATH` | **fixed**: the carry question goes to a file, `run.sh` answers it with `carries_answer.py` (the gate's own `gate.carries`, resolved python) and runs node again (at most three passes); the static-rows script's `git` runs through `git-replay.mjs` (a preload that answers from a book) and `git_replay.py` (read-only `rev-parse`, `cat-file`, `grep`) outside node; no launch line has `--allow-child-process` | "R10-2: admission (run.sh): ..." (2; red with the second pass removed); "R10-2: the static rows script ..." (3; red with the replay preload removed); "R10-2: under the gate's flags a node process cannot start a child process" (red with the flag added to `NODE_PERM`); "R10-2: no launch line ... --allow-child-process ..." (source audit; red with the flag added). The round 9 cells "a child process cannot be started" and "the tally ... cannot start a child process either" now expect a refusal |
| R10-4 (P2-4) | interpreters not bound | **fixed**: node, python3 and git are resolved once to absolute real paths (`gate.binary`, `interpreters`); path, version and sha256 of each are in the answer and its digest; the shell wrappers use only those paths (`GATE_NODE`, `GATE_PYTHON`, `GATE_GIT`; `pagejoin.sh` and `admit-gate.sh` stop if the python they run under differs from the answer's); a node whose major.minor is not `NODE_PIN` (26.14, next to `DEPS_DIGEST`) is refused | "R10-6: a node whose major.minor is not the pin is refused", "R10-6: a node on PATH that reports v24.0.0 is refused" (2 red with the pin not compared); "R10-6: another git on PATH is another answer" (red with the interpreters out of the digest); "R10-4: ... a native addon cannot be loaded (ERR_DLOPEN_DISABLED)" and "... WASI ... (ERR_ACCESS_DENIED)" (1 red each with `--allow-addons` or `--allow-wasi` added) |
| R10-5 (P2-1) | the upper-cased spelling of the working folder was readable | **fixed**: every launch starts in a fresh empty folder; the one extra read grant is its inverted-case spelling (the spelling tsx tests); `gate_case_clear` stops the launch with a message when that spelling exists | "R10-5: a launch starts from the fresh empty working folder" (red with the cwd back in the gate folder; 6 red together with the cells that need the folder), "R10-5: the read list holds the inverted-case spelling ... only" (red with the upper-cased spelling granted), "R10-5: gate_case_clear: ..." (red with the function emptied) |
| R10-7 (P2-2) | a read-list folder could hold files no digest names | **fixed**: `gate_scripts` hashes the whole gate folder tree (any depth, tests and notes too) and refuses an untracked or ignored file, a link, a special file, and a folder that is not a git checkout; the PS checkout (static rows and `CACHE/ps-<commit>`) refuses untracked and ignored files | "R10-7: the gate folder: ..." (5 cells; 5 red with the check removed, 4 red with the walk limited to the top level); "R10-3: the PS checkout holds ..." (red with `--ignored` dropped) |
| R10-8 (P2-3) | the `package.json` above check covered some folders | **fixed**: one function (`_no_package_json_above`), one cell per folder kind (kit cache, suite cache, deps tree, server checkout), called for every read-list folder kind in `resolve` | "R10-8: a package.json above ..." (4) and "R10-8: a whole resolution refuses ..." (5 red with the function emptied) |
| R10-9 (P2-5) | the pnpm that built the tree was not recorded; the deps digest was never reproduced elsewhere | **fixed** in part: `built-from.json` may carry `pnpmPath` and `pnpmSha256` (both or neither; absolute path, 64 hex); `build-deps-tree.sh` writes them; the procedure now has the second-machine step. **Not closed**: the real tree `pagejoin-deps-r7` was built before this and has neither field (accepted: older trees), and `build-deps-tree.sh` was not re-run for real this round | "R10-9: built-from.json: ..." (4; red with the both-or-neither rule or the absolute-path rule removed); "R10-9: build-deps-tree.sh writes the pnpm path ..." (a source read; no mutation run) |
| R10-10 (P3) | bare shebang in `admit_run.py`; python writes bytecode into the gate folder | **fixed**: `#!/usr/bin/env -S python3 -I`; `sys.dont_write_bytecode` in every python file that gate files import or run | "R10-10: ..." (red with the shebang bare; red with `carries_answer.py`'s line removed; the cell for `admit_write.py`'s hand-over has no mutation run) |
| R10-11 (P3) | child-process overclaims and stale lines in this file | **fixed**: the lines that still said "the tally and the static-rows script may start a child process", "the upper-cased spelling is readable", "scripts of this folder are the top-level files" and the stale state-table rows are rewritten; this launch table is new | "R10-11: GUARANTEE.md's launch table lists exactly the launch lines" (red with a row changed, and with a node launch added to `gate.py`) |

Before and after on the real shards of `final-12142151` (35 shards, an unsigned scratch copy, caches built from suite `7ee0819c21e8` and kit `462dfefa4bce`): the join with the round 9 flow and with this flow wrote **byte-identical** `.page.json`, `.page.json.private.json` and `.unrun-family.json`; the static rows hold line was equal (`8.17-8,8.17-18`; in the new flow it came through the real `repin-static-rows.mjs` and the replay book). The deps digest is unchanged (`b981042845a9890d1ecf754422886b264fc8f51d401ef20362ba890cc6d1ec7d`).

Not closed in round 10: `bash`, coreutils, `timeout`, `nice`, `tar` and `pnpm` are found on the operator's `PATH` and are not bound (only node, python3 and git are); the static-rows replay answers `rev-parse`, `cat-file` and `grep` only (another question the script asks is a refusal); `run.sh` trusts `GATE_PY` from its environment (`admit_write.py` sets it; a hand-run `run.sh` is "Not defended"); node's package-scope lookup is only partly permission checked (the gate also refuses a `package.json` above, R10-8); `gate.py` and the other python are not under the model; the digest pins what was built, and the second-machine reproduction is an operator step, not a check.

## Every process launch of this folder (round 10)

One row per line of the gate's own files (tests excluded) that starts a process. The table cell "R10-11" finds these lines by pattern (a shell line that runs python, node, git, pnpm, tar, `nice bash`, `timeout`, `env -i` or `sha256sum`; a Python `subprocess` or `os.exec` call; a JavaScript `child_process` call) and fails if this list differs from them, so the next read can check completeness by grep. Not listed, by design: `bash`, `mktemp`, `realpath`, `grep`, `tr`, `sort`, `rm`, `mkdir`, `ln`, `mv`, `cut` and other coreutils that the shell scripts call by name: they are found on the operator's `PATH` and are **not bound** (a hostile `PATH` is "Not defended"). **No node process starts a child**: the node row has no `--allow-child-process`.

| file:line | binary | flags | env | working folder |
|---|---|---|---|---|
| `admit-gate.sh:26` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `admit-gate.sh:33` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `admit_write.py:65` | `nice bash run.sh` (PATH) | none | `_child_env`: fixed list incl. `GATE_PY` | `/` |
| `build-deps-tree.sh:34` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `build-deps-tree.sh:42` | git (resolved path) | `cat-file` | caller env | caller cwd |
| `build-deps-tree.sh:43` | git (resolved path) + python (`$GATE_PY -I`) | `show` ; python: `-I` | caller env | caller cwd |
| `build-deps-tree.sh:46` | git (resolved path) + python (`$GATE_PY -I`) | `show` ; python: `-I` | caller env | caller cwd |
| `build-deps-tree.sh:65` | git (resolved path) | `rev-parse` | caller env | caller cwd |
| `build-deps-tree.sh:66` | pnpm (PATH; path and sha256 recorded) | `store path` / `--version` / `install --frozen-lockfile --offline` | `env -i` PATH, HOME, XDG_CACHE_HOME | caller cwd |
| `build-deps-tree.sh:74` | git (resolved path) + tar (PATH) | `archive` | caller env | caller cwd |
| `build-deps-tree.sh:80` | sha256sum (PATH) | file path | caller env | caller cwd |
| `build-deps-tree.sh:81` | pnpm (PATH; path and sha256 recorded) | `store path` / `--version` / `install --frozen-lockfile --offline` | `env -i` PATH, HOME, XDG_CACHE_HOME | caller cwd |
| `build-deps-tree.sh:83` | pnpm (PATH; path and sha256 recorded) | `store path` / `--version` / `install --frozen-lockfile --offline` | `env -i` PATH, HOME, XDG_CACHE_HOME | caller cwd |
| `build-deps-tree.sh:85` | git (resolved path) | `rev-parse` | caller env | caller cwd |
| `build-deps-tree.sh:86` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `build-deps-tree.sh:97` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `gate.py:498` | the interpreter being recorded (node or python) | `--version` | empty | `/` |
| `gate.py:532` | git (resolved path) | `-C repo`, read-only commands | `CLEAN_ENV` | `-C repo` |
| `git_replay.py:32` | git (`$GATE_GIT`) | `-C repo`, allow-listed read-only commands only | fixed list | `/` |
| `node-env.sh:99` | node (`$GATE_NODE`, absolute, version pinned) under `timeout`, `env -i` | `--permission --allow-worker`, `--allow-fs-read` and `--allow-fs-write` from the call; never `--allow-child-process`, `--allow-addons`, `--allow-wasi` | PATH=/usr/bin:/bin, HOME, LANG=C, TMPDIR, TSX_TSCONFIG_PATH, and the call's own names | fresh empty `$GATE_RUN_TMP/cwd` |
| `pagejoin.sh:22` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:29` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:32` | git (resolved path) | `archive` | caller env | caller cwd |
| `pagejoin.sh:39` | git (resolved path) + tar (PATH) | `archive` | caller env | caller cwd |
| `pagejoin.sh:45` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:46` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:51` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:66` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:67` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:73` | node via `gate_node_launch` (node-env.sh:99) | as node-env.sh:99; this call names its own read and write lists | as node-env.sh:99 | fresh empty `$GATE_RUN_TMP/cwd` |
| `pagejoin.sh:78` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:79` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:110` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `pagejoin.sh:127` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `run.sh:33` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `run.sh:37` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `run.sh:54` | node via `gate_node_launch` (node-env.sh:99) | as node-env.sh:99; this call names its own read and write lists | as node-env.sh:99 | fresh empty `$GATE_RUN_TMP/cwd` |
| `run.sh:57` | python (`$GATE_PY -I`) | `-I` | caller env | caller cwd |
| `static-rows-env.sh:22` | git (resolved path) | `worktree add`, `worktree prune` | caller env | caller cwd |
| `static-rows-env.sh:24` | git (resolved path) | `rev-parse` | caller env | caller cwd |
| `static-rows-env.sh:25` | git (resolved path) | `rev-parse` | caller env | caller cwd |
| `static-rows-env.sh:38` | node via `gate_node_launch` (node-env.sh:99) | as node-env.sh:99; this call names its own read and write lists | as node-env.sh:99 | fresh empty `$GATE_RUN_TMP/cwd` |
| `static-rows-env.sh:40` | python (`$GATE_PY -I`) running `git_replay.py` | `-I`; the script runs git with allow-listed read-only commands | caller env | caller cwd |

## Known limits (recorded, not fixed)

- P2-D: case-by-case equality of results and assessment against the plan is not checked by the gate (real packs do not map one to one); join and admissions recompute it downstream.
- P2-E (file contents of the deps tree not bound): **closed in round 8**: the digest holds the sha256 of every file of the tree. What remains: the gate binds the tree as found, it does not re-derive it from the lockfile, so a half-rebuilt tree that is consistent in itself (links inside, root files and workspace folders the suite commit's, `built-from.json` agreeing) is accepted and named by its digest; the frozen install at build time is what ties the installed packages to the lockfile. The build uses `--ignore-scripts`, so no package install script has run; a package with a JS fallback for a missing native build could differ from a normal install (R8-5). The digest depends on three files that differ on every install (`install.log`, `.modules.yaml`, the workspace state file), so a rebuilt tree has another digest. A write into the tree while a join runs is seen at the closing verify, by design.
- R4 (P2-C): `CARRY_FROZEN` is a copy of the lead's frozen list, with no drift check against the suite's own list (that list lives in operator state outside this repository).
- R4 (P2-F): `PATH` is inherited by the node children, so a stale `node` or `git` on `PATH` is not bound (round 9: `HOME` and `TMPDIR` are no longer inherited; round 10: the node children get `PATH=/usr/bin:/bin`, and node, python and git are bound by path and sha256; `bash`, coreutils, `tar`, `nice`, `timeout` and `pnpm` are still found on the operator's `PATH`).
- P2-F: whitespace is refused in gate paths only; `PATH` is the operator's for the shell wrappers (not for node); `ADMIT_DEBUG`, `ADMIT_SUMMARY`, `ADMIT_MISSIDS` pass through `run.sh`; the tally stamp is the page's full hash but is not searched or compared by any later reader; `isolated-controls.tsv` is a fixed operator file (its content is hashed into the tally header, not signed; each row's control is bound by digest, age and heads).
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
6. Find a path that node can resolve from the join's code that is outside the deps tree, or inside it with content the deps digest does not hash.
