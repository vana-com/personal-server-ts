# The signing gate: what it guarantees and what it does not

Repo: vana-com/personal-server-ts, branch `conf/signing-gate-1214`, folder `conformance/gate/` (read the code at the head of the branch).
Suite checkout for the table test: pdpp `lane/conf-product-1214`, read-only.
Reader's job: try to break the claim below. Run nothing that signs. Read the code, not this account of it.

## Threat model (read first)

The gate protects against **accident, staleness, mixing and partial state**: a wrong, missing, stale, voided, foreign, reused or
half-written input, with an honest operator. It decides whether a run's numbers may be counted and says why not when they may not.

It does **not** defend against an operator who forges files. Anyone who can write the run folder, the signed folder, the
caches or the operator's own scripts can make the gate agree. Findings that matter only for forgery are listed under "Not
defended" and were not built for. Settings that name the trust anchors (signed folder, public key, signed-at marker, noise-floor
list, kit and suite checkouts) are fixed paths; moving one needs an explicit test flag, and the answer is then a **test run** that
no consumer counts.

## What must hold

A run counts as signed only when every input is present, belongs to this run and these pins, is of the right age, and nothing was
voided. Any doubt refuses (`Refused`, CLI exit 3); the gate never falls back to another mode. Every consumer reads a run through
`gate.resolve`, binds what it reads to the answer's digest, and stops on refusal or on a changed answer. The private signing key
is never opened (only the public key is read).

Consumers (each stops on refusal and writes nothing countable): `pagejoin.sh` (page join), `run.sh` with `admit-gate.sh`
(admission), `admit_write.py` and `admit_run.py` (tally), `final-check.py` (final-run trigger).

### The gate answer and how it binds a consumer

`resolve(RUN)` returns one answer. Its `digest` is the sha256 of a canonical statement of what was checked: run, mode, test-run
flag, heads (suite, kit, PS commit, PS tree), every shard dir with the sha256 of its `measure.json`, `product.txt`, `results.json`
and `assessment.json`, the carried pack's origin, the signed files, the public key text, the signed-at text and the noise-floor
list, the subject-pin digest, and the git tree ids of the kit and suite caches. `verify(RUN, digest)` recomputes it.

- The page join writes the digest into the page (`gateAnswer`: `scratch: false`, run, digest, mode). A scratch join writes
  `scratch: true`. `page_ok(path, answer)` accepts a page only when it is marked official for this run and this digest.
- `admit_write.write` calls `page_ok` before counting and `verify` plus `page_ok` again after `run.sh` read the page; `final-check.py` calls
  `page_ok` on the public page and refuses a test run. `admit-gate.sh` compares the
  caller's expected digest (`PDPP_GATE_EXPECT_DIGEST`) with the gate's own answer at the moment `run.sh` reads. `pagejoin.sh` calls
  `--verify` before the join and again after it, and removes the page if the second call fails.
- The tally's header carries one gate line: run, mode, heads, shard-list hash, signed dir and the digest. `final-check.py` compares
  the whole line with its own gate answer.
- Every gate input is a regular file, not a link, and inside the folder it belongs to.

### Remaining window (stated, not closed)

The gate cannot make the read and the check one step. A consumer reads files after its last gate call and verifies after the read.
A write that is made after a read and **undone before the next verify** is not seen. The window is the time between a consumer's
read of an input and its closing `verify`: the join (read of the shards and statements, then verify), `run.sh` (statements read
by the adapter, then verify in `admit_write`). This needs an operator who writes into the run folder during a read. See "Not defended".

## State table (input -> where it is checked -> rule)

States tested per input: right, absent, empty, wrong-subject, other-run, stale-rerun; every state but `right` refuses. Single
exception: `signed-at.txt` absent or blank **and** no signed folder at all -> mode "unsigned", no signed file read. `signed-at.txt`
absent or blank beside any signed path -> refuse (F1).

| Input | Checked in `gate.py` | Rule |
| --- | --- | --- |
| path settings | `official` | V, PLAN, CACHE required, absolute, no whitespace; fixed-path overrides refuse without `PDPP_GATE_TEST_MODE=1` (then `testRun`) |
| run name `...-MMDDHHMM` | `_counted`, `_run_start` | real calendar date; the year is the one that puts the start minute within 2 h before the first shard's start |
| `RUN.nshards` | `_shard_ids` | one integer >= 1; exact set s0..sN-1; extra `RUN-sK` dir refuses; s99 only beside `RUN.oneHourSlot`; N > 99 with a slot refuses |
| shard dirs | `_check_shard` | real dir (s99: a link into V to a real pack dir); a missing or void shard refuses |
| `measure.json` | `_check_shard` | `void` is false; product equals `product.txt`; group equals the plan file (as a sorted list, a case twice is not a case once); `startedAt` within 2 h and `finishedAt` within 6 h of the run start minute; parsed UTC stamps only |
| `results.json`, `assessment.json` | `_bound` | group, kit head, case windows, file mtimes not before the measure start, assessment cases a subset of results cases |
| suite, kit, product, subject across s0..sN-1 | `_counted` | equal |
| carried pack (s99) | `_counted` | same product and subject as the run; its source run and heads are recorded in the answer (`carried`) in both modes |
| `subject-pins.json` | `_artifacts`, `_signed` | identical on all shards; kit `subject-pins.mjs --same-subject` exit 0 |
| `signed-at.txt` | `_signed_at`, `_signed` | one UTC stamp, before the run start minute; no signed file is newer than it (10 s slack) or at or after the run start |
| signed files | `_signed` | three JSON files, regular files |
| trust root vs public key | `_signed` | every signer equals the public key text |
| void marker | `_signed` | a shard's `run/statements-void.txt` refuses |
| `subjectPinDigest` | `_signed` | same 64-hex on every shard; equals the digest of the signed subject |
| noise-floor list | `_stable` | first line carries whole hex tokens "kit X", "suite X", "PS X" (8 to 40 hex, each a prefix of the head); lists no rule; its hash is in the digest |
| kit and suite caches | `verify_cache` | git tree ids equal the commit's (kit: `conformance/`; suite: five named paths); extra or missing files refuse; `.ok` alone proves nothing |
| join program | `pagejoin.sh` | `join-group-packs.mts` and `page-observations.mts` are in this folder, not a setting |
| node children | `node-env.sh` | allow-listed environment: PATH, HOME, LANG, TMPDIR, forced dummy values for the target's settings, the four subject variables from `static-rows-env.sh` |
| PS checkout for static rows | `static-rows-env.sh` | an existing checkout is not a link, is at the PS commit, is clean, and its `packages` tree is the PS tree |

Table test: `conformance/gate/test_gate_table.py`. Command in `README.md`. Last run: gate 255 pass / 0 fail / 5 n/a; suite rows 4 pass /
0 fail (4 n/a, see S1); error cells 0.

## Findings

Round 1 (earlier read). Cell names are the table's row labels.

| ID | Finding | Result | Cell |
| --- | --- | --- | --- |
| F1 | signed folder beside missing or blank `signed-at.txt` ran as unsigned | fixed: refuses | "mode: signed-at.txt absent/blank ...", empty folder, dangling link; audit "downgrade refusal" |
| F2 | New Year: dates compared as strings | fixed: parsed stamps | "new year: ..." (4 cells, including shards started 1 Jan with signed files changed 1 Jan after the run start) |
| F3 | page join lost the gate's exit status | fixed | "page join, gate --heads prints heads then exits non-zero", "--env refuses" |
| F4 | final-check popped an inherited statements dir too late | fixed | "inherited ADMIT_STATEMENTS_DIR is gone when gate.py and admit_write.py load" |
| F5 | second gate call could disagree with final-check's | fixed; the line now compares in full (see P1-6) | "final-check.py: the writer gated ..." (5 cells) |
| F6 | stale control-judge unit tests | fixed; the cell now requires at least 9 passing tests | "isolated-controls unit tests" |

Round 2 (independent read at 73a7c52a1: six P1, eleven P2, one P3).

| ID | Finding | Result | Cells |
| --- | --- | --- | --- |
| P1-1 | counted page not bound to gated shards | **fixed**: digest in the page, `page_ok` in the tally and in final-check, scratch marker, no consumer counts a scratch or unmarked page | "P1-1: tally of ..." (marked, unmarked, scratch, scratch with right digest, other digest, other run, test run); "final-check.py: a page that is not the gated join" |
| P1-2 | carried one-hour pack unbound; N > 99 | **fixed**: N > 99 with a slot refuses; same product and subject as the run in both modes; origin recorded | "P1-2: ..." (5 refusal and accept cells, 2 origin cells) |
| P1-3 | environment is the trust root | **fixed**: fixed defaults; override needs the test flag; test runs are never counted | "P1-3: PDPP_GATE_X overridden ..." (12 cells), CLI cells, "admit-gate.sh: the gate answers a test run", "page join, the gate answers a test run", "final-check.py: a test run is never counted", "tally of a marked page of a test run" |
| P1-4 | cache trusted on a marker file | **fixed**: tree ids verified against the commit for kit and suite caches; the join program is in this folder | "P1-4: ..." (7 cells); "page join, a cache that does not match its commit after the build" |
| P1-5 | no upper time bound | **fixed**: shard start and finish bounded to the run window; signed-at parsed, before the run, and the signed files not newer than it | "P1-5: ..." (7 cells), "new year: ..." |
| P1-6 | check-then-read; weak second-gate identity | **fixed to the stated window**: gate line holds run, heads, shard-list hash, digest; consumers verify at read time | "P1-6: verify after a change since the answer: ..." (5 cells), "P1-6: admit-gate.sh: ..." (4), "final-check.py: the writer gated ..." (5), page-join verify cells (3). Window: see above |
| P2-7 | malformed dates and types crash | **fixed**: every failure to judge is a refusal in the gate, the CLI and each consumer | "P2-7: ..." (8 cells), "gate CLI: an unforeseen exception" |
| P2-8 | inner symlinks | **fixed**: every input is a regular file, not a link | "P2-8: ..." (9 cells) |
| P2-9 | completeness of cases vs plan | **partly fixed**: group is compared as a sorted list (a duplicate no longer collapses). **Open** for case-by-case equality of results and assessment vs the plan: in real packs the group lines and results case ids do not map one to one (a check of that kind refuses 387 of 407 real shards). That needs the suite to publish the mapping | "P2-9: measure.json and results.json list a case twice, the plan once" |
| P2-10 | scratch page indistinguishable | **fixed** with P1-1 | "page join, a scratch join marks its page scratch" |
| P2-11 | spaces in V; shard list split on whitespace | **fixed**: whitespace in any gate path refuses; shard list is JSON (`GATE_SHARDS_JSON`, `ADMIT_SHARDS`, parsed by `parseShardList`) | "P2-11: ...", "P1-3 + P2-11: --env ...", unit test "the counted shard list is JSON strings" |
| P2-12 | environment leaks into children | **fixed**: allow-listed environment for node children and for the `run.sh` child | "P2-12: gate_node_env ...", "P2-12: admit_write.write gives its run.sh child no stray setting", "P2-12: static-rows-env.sh clears an inherited PDPP_VANA_SUBJECT", "page join ... join child has no NODE_OPTIONS" |
| P2-13 | noise-floor list matched on a short prefix | **fixed**: whole hex tokens that are prefixes of the head; its hash is in the digest | "P2-13: ..." (6 cells) |
| P2-14 | PS checkout only checked by tree | **fixed**: not a link, at the PS commit, clean | "P2-14: static-rows-env.sh refuses ..." (2 cells) |
| P2-15 | final-check official file weakly compared | **fixed**: the whole gate line (run, mode, heads, shard-list hash, digest) is compared, and the code list includes the new scripts. **Open**: a malformed or absent branch row in `branches.txt` is still skipped (not a gate input) | "final-check.py: the writer gated ..." (5 cells) |
| P2-16 | same-second stale tally | **fixed**: the stamp holds the page's content hash and the answer's digest | "P2-16: tally of a page changed in content only" |
| P2-17 | cache written before the full gate | **defended**: the cache is derived data, written only after the shard checks pass, outside V, and verified by tree id before every use (P1-4); a cache write is not a count | "page join, a cache that does not match its commit after the build" |
| P3-18 | threat model unstated; `_artifacts` None in unsigned | threat model stated above and in the docstring; `_artifacts` is deliberately None unless every shard records one valid pair | none |

## Not defended

- An operator who writes the run folder, the signed folder, the caches or these scripts and forges every file coherently
  (measure, product, results, assessment, pins, marks). The shard binding is self-consistency, not authenticity.
- A hostile `PATH`, `BASH_ENV` or interpreter startup file of the operator.
- A swap that is undone before the closing `verify` (the remaining window).
- The suite's statement screening and signing itself: not in scope.

## Open (not fixed)

- S1: 4 suite rows (na-agree x3, 7.15-4) count n/a. Their tests and fixes are on `lane/conf-c-ncontrols2-admit-1212`, not on
  `lane/conf-product-1214`; against that lane's code the tests fail. A suite-lane finding, not a gate defect.
- S2: with no legacy results, a deselected legacy item's synthetic error suppresses the worksheet hold. Fail-closed. Not changed.
- P2-9 (case-by-case equality) and the `branches.txt` rows of P2-15, above.
- F1 means an unsigned run needs the signed folder moved away first.
- `isolated-controls.mts`, `admit.mts` and `judge-real.mts` use only suite internals and belong in the suite. They stay here.
- No cell exercises the whole of `run.sh` through the real gate (a fixture world is always a test run); the stub-gate cells for
  `admit-gate.sh` and the pagejoin cells cover its refusals, and the real-gate paths are covered one by one above.

## Questions for a hostile reader

1. Find a run that counts although its page was not joined from the gated shards (P1-1).
2. Find a carried pack that counts although it is of another product or subject, or that is counted twice (P1-2).
3. Find a way to make the answer a non-test run while a trust anchor is moved (P1-3).
4. Find a cache or script that runs although it differs from its commit (P1-4).
5. Find a shard or signed file from another time that passes the window (P1-5).
6. Find the shortest read-then-restore that `verify` does not see (P1-6), and say whether it needs more than a write into V.
7. Find an input the gate reads without the regular-file rule or the clean-refusal rule (P2-7, P2-8).
