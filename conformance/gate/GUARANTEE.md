# READ-BRIEF: the signing gate (independent read)

Repo: vana-com/personal-server-ts, branch `conf/signing-gate-1214`, tip `5a2d450bf`, folder `conformance/gate/`.
Base: `lane/conf-product-1214`. Suite checkout for the table: pdpp `lane/conf-product-1214` (read-only).
Your job: try to break the claim below. Run nothing that signs; never open the private signing key. Read the code at the tip, not this brief's account of it.

## What the gate must guarantee

A run counts as signed only when every input is present, belongs to this run and these pins, and nothing was voided. Any doubt refuses (`Refused`, CLI exit 3). The gate never falls back to another mode. Every consumer reads a run only through `gate.resolve`, and stops on refusal. The private key is never opened.

Consumers (all must stop on refusal and write nothing): `pagejoin.sh` (page join), `run.sh` + `admit-gate.sh` (admission), `admit_write.py` + `admit_run.py` (tally), `final-check.py` (final-run trigger).

## State table (inputs x states -> expected)

States: right, absent, empty, wrong-subject, other-run, stale-rerun. Every cell except `right` must refuse.
Single exception: `signed-at.txt` absent or blank AND no SIGNED path at all -> mode "unsigned", no signed file read.
`signed-at.txt` absent or blank AND SIGNED exists (any entry) -> refuse (changed in this work; see F1).

| Input | Checked at | Notes |
| --- | --- | --- |
| RUN name `...-MMDDHHMM` | gate.py:217 `_counted` | year taken from shard start (gate.py:132) |
| `RUN.nshards` | gate.py:112 `_shard_ids` | exact set s0..sN-1; extra `RUN-sK` dir refuses; s99 only with `RUN.oneHourSlot` |
| shard dirs | gate.py:139 `_check_shard` | real dir (s99: link into V); missing/void shard refuses, never skipped |
| `measure.json` | gate.py:139 | `void` is false; product, group (= plan `cshard-RUN-I.txt`), startedAt not before run start |
| `product.txt`, `results.json`, `assessment.json` | gate.py:139, :182 `_bound` | bound to measure: group, kit head, case windows, file mtimes, cases subset |
| suite/kit/product/subject agree across s0..sN-1 | gate.py:217 | s99 (carried) is excluded from this comparison: see Q4 |
| `subject-pins.json` | gate.py:230, :290 | identical on all shards; kit `subject-pins.mjs --same-subject` exit 0 |
| `signed-at.txt` | gate.py:247, :357 | non-blank = signed; see exception above |
| SIGNED files | gate.py:290 `_signed` | 3 files JSON; none changed at or after run start |
| trust root vs public key | gate.py:290 | every signer equals the public key text |
| void marker | gate.py:290 | any shard `run/statements-void.txt` refuses |
| `subjectPinDigest` | gate.py:290 | same 64-hex on every shard; equals digest of SIGNED/subject.json |
| unstable list | gate.py:257 `_stable` | first line names kit, suite, PS heads; lists no rule |
| kit cache script | gate.py:290 | not a link; git blob equals kit head's |
| paths | gate.py:71 `official` | V, PLAN, CACHE required; all absolute |

Table test: `conformance/gate/test_gate_table.py` (159+ gate cells). Command in `conformance/gate/README.md`.

## Result of the work

Before (this tree, kit copy, right suite): gate 141 pass / 3 fail / 5 n/a; suite rows 4 pass / 4 could not run. The 12-14 scratch run (119 pass, 26 fail) was invalid: it used a deleted worktree for tsx.
After: gate 160 pass / 0 fail / 5 n/a; suite rows 4 pass / 0 fail / 4 n/a; error cells 0; exit 0.

## Findings

| ID | Finding | Result | Commit | Failing-before test |
| --- | --- | --- | --- | --- |
| F1 | 3 red cells: signed folder + missing/blank `signed-at.txt` ran as unsigned | code wrong; now refuses (gate.py:366) | 3556c0b78 | cells "mode: signed-at.txt absent/blank ...", 2 more (empty folder, dangling link), audit cell "downgrade refusal ... opens no signed file"; all failed on old code |
| F2 | New Year: dates compared as MMDDHHMM strings; a Dec 31 run accepted signed files edited Jan 1 | fixed (gate.py:132, :167, :295) | 3556c0b78 | 2 "new year" cells; the "changed 1 Jan 00:10" cell was accepted by the old comparison |
| F3 = D1-1 | pagejoin lost gate exit status (`read < <(gate)`) | fixed (pagejoin.sh:40-42); the `--env` call already tested status (:95) | 0bcff1a7d | cell "page join, gate --heads prints heads then exits non-zero" (exit 72 before, 75 after); cell "--env refuses" mutation-checked |
| F4 = D2-2 | `final-check.py` popped inherited ADMIT_STATEMENTS_DIR after loading gate and admit_write | fixed (final-check.py:78) | 0bcff1a7d | cell "inherited ADMIT_STATEMENTS_DIR is gone when gate.py and admit_write.py load" |
| F5 = D2-3 | second gate call in the writer could disagree with final-check's | fixed (final-check.py:113-115, admit_write.py:18) | 0bcff1a7d | 3 "final-check.py: the writer gated ..." cells |
| F6 | `test-isolated-controls.mts` stale: 8 of 8 failed against its own module | tests updated, run by the table | 5a2d450bf | the unit cell; before: 0 of 8 pass |
| D1-2, D1-3, D1-4, H4-H7 | same-subject failure still read statements; missing shard skipped; relative paths; old `official_signed` | already closed by the 12-12 gate.py rewrite (`official_signed.py` is retired, not copied) | 9d5fbb6f1 (copy) | existing cells; D1-4 cell added (static-rows relative paths), mutation-checked (removing the absolute check fails it) |
| H3b | rerun keeps what the earlier run observed | verified at lane head: rerun-owner-deselected-1212 (2/2), rerun-legacy-hold-1212 (2/2), admissions-observed-not-run-1212 (3/3), conf8-pair-join-fixture-1213 (4/4) pass; with suite `src` at bd4beda495~1 they fail (0/2, 1/2, 1/3); conf8 fails 2 of 4 at 0ebdf77545~1. | suite bd4beda495, 0ebdf77545 (not mine) | the 4 files above |

## Open (not fixed)

- S1: 4 suite rows (na-agree x3, 7.15-4) count n/a: their tests and fixes are on `lane/conf-c-ncontrols2-admit-1212` (suite f8c11e17ce, 9f8bd6c1e6, a9b9da07bf), not on `lane/conf-product-1214`. Run against lane code the tests fail. An open suite-lane finding, not a gate defect. The row turns into a real row once the file exists.
- S2 (read 12-12 A, 1c): with no legacy results, a deselected legacy item's synthetic error suppresses the worksheet hold. Fail-closed (reads error), no satisfaction hole. Not changed.
- Decision for the driver: F1 means an unsigned run needs the signed folder moved away first.
- Misplaced pieces: `isolated-controls.mts`, `admit.mts`, `judge-real.mts` use only suite internals and belong in the suite. The suite has no `bin/admit.mts` on this lane. Left here.

## Questions for a hostile reader (find a run that still counts)

1. Parameters are trust: `PDPP_GATE_SIGNED` plus `PDPP_GATE_PUB` (gate.py:71) set together to a throwaway pair pass the gate. Inherited environment of the operator is trusted. Is that acceptable, or must PUB not be overridable outside tests?
2. Check-then-read (TOCTOU): the signed files are checked before the run start (gate.py:295-299), then read later by JOIN (pagejoin.sh:122) and admit.mts (:22). A write after the last gate call is not seen. Which consumer reads longest after its gate call?
3. Authenticity: shard files are bound to each other by measure.json, mtimes and windows (gate.py:182). An operator who can write V can forge all of them. Is "accident, not forgery" the stated threat model, and is it stated?
4. The carried one-hour slot pack (s99) is excluded from the suite/kit/product/subject equality (gate.py:217). In signed mode its pins and digest must match (gate.py:290); in unsigned mode only its own measure binding applies. Can a pack from other heads count?
5. Scratch join (pagejoin.sh:43-63): reads any `V/RUN-s*` found, `PAGEJOIN_CARRIED` skips the head comparison, and nothing marks the written page as scratch. Can a scratch page reach the official V or the tally?
6. `GATE_SHARDS` is space-split (pagejoin.sh, admit-gate.sh:30): a V path with a space. Refused, or misread?
7. Env of the gate children: `admit_write.py:47` drops three variables and `admit-gate.sh:22` unsets four; `PDPP_VANA_CONFIG` and the `${VAR}` loop in `run.sh` set dummies. Can any other variable change what `admit.mts` reads?
8. `stable`/unstable list (gate.py:257): matches the first 8 hex of kit, suite, PS. Can a list written for other heads pass on a prefix collision, or a stale list with no rule lines pass?
9. Year inference (gate.py:132): only December-run-seen-in-January is adjusted. Any other clock case (a shard startedAt far from the run name, a run named in one year and started in another)?
10. `static-rows-env.sh:17-21` adds a git worktree under the cache for a PS commit named by the gate: can a gate-accepted commit/tree pair differ from the product the shards ran?
11. final-check.py:78-115: after the new comparison, any path to GO that skips the gate answer (read the `(A2)` block and `a.OUT` handling)?
12. Same-second re-sign: `admit_write.py` stamp uses integer seconds of `signed-at` (read 12-12 B1, apart). Stale count possible?

Not in scope: hostile PATH/BASH_ENV (stated), the suite's statement screening, signing itself.
