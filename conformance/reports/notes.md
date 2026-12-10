# Notes on this report (2026-12-10, with fixes)

This is not a release. It assesses Personal Server commit 0cb1c44d (branch lane/conf-withfixes-kit-1210): the v1.53.1
release line plus all 25 open conformance fix pull requests (fix/pdpp-conf-integrated-1210 at f74a98cc, not merged or
released) and this repository's conformance kit. Account: unity-surfaces 4846d522 (fix/pdpp-conf-withfixes-measured-1210),
which contains the 6 open Account fixes (a6bad329), also not merged. Suite: PDP-Connect/pdpp 1b8442c0 (clean checkout).

How it was made: one full run in 24 disjoint groups of cases (run withfixes-12102017, all groups valid).
scripts/join-group-packs.mts joins the 24 evidence packs with the suite's own code only: readPackResults,
createVanaTarget (no target started), assessFamiliesObserved (rerun.previous carries each family case's recorded
results, no case is started; legacy results go in as legacyResults) and publicAssessmentReport. No verdict is written by
hand. Each group joined alone reproduces its own assessment's records and counts (24 of 24);
this public file withholds code-level citations whose reviewer is not recorded (the suite's publish rule); family assertions with no evidence
carry `evidence: []` where the run omitted the key; the "Owner reviews so far" line is the sum of the groups' lines.

172 registered family cases were in no group. They are carried with no results, so the suite's own rule applies
(Error, "Result for <case>"); records in the assessed roles that read Error for that reason: 7.21-15, 7.21-16, 7.21-5.

Counts: records 1629; pass 506, warning 5, fail 9, inconclusive 18,
not run 579, error 49; not applicable 40 (capability) and
351 (role); uncovered 72.

Records that fail (9): 4.3-7, 4.3-8, 6.R1051-1, 6.13-1, 7-1379-5, AS-4, AS-7b, AS-7b-mn, RS-26b.
