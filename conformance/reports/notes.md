# Notes on this report (2026-12-10)

This is not a release and not the shipped product. It assesses Personal Server commit a8ffc67f, which is the v1.53.1
release line (fe4271e1a, `main` of 2026-12-09) plus this repository's conformance kit (`conformance/`) and the kit's
three product test-support commits (d2fe25c5b, 57dbc12b2: a clock the test deployment's builder controls, e18f8ab63: a
registered app's name and approval on the owner's review). None of the 25 open conformance fix pull requests is in it.
Account: unity-surfaces d3a03ffd. Suite: PDP-Connect/pdpp 0986bcc2 (clean checkout).

How it was made: one full run of the suite in 24 disjoint groups of cases (`measure.sh --group`, run withfixes-12102003,
started 20:03Z on two offload machines; every group finished, none void). `scripts/join-group-packs.mts` joins the 24
evidence packs into this one assessment with the suite's own code only: `readPackResults` reads each pack,
`createVanaTarget` builds the kit's adapter (declarations, families, limits; no target is started),
`assessFamiliesObserved` assembles the assessment exactly as a full run does (`rerun.previous` carries each family case's
recorded results, so no case is started; the legacy case results go in as `legacyResults`), and `publicAssessmentReport`
makes the public form, as `--assessment-public` does. No verdict is written or edited by hand.

Check of the join: each group joined alone (with its group selection) reproduces that group's own assessment.json
records, counts, exit code, suite and spec exactly, for all 24 groups. Two differences remain: a family assertion with no
evidence carries `evidence: []` here where the run omitted the key (the pack stores no family evidence), and the
subject's "Owner reviews so far" line is the sum of the 24 groups' own lines.

Known gaps: the group split came from an earlier run's case list, so 172 registered family cases were in no
group. They are carried with no results, so the suite's own rule applies: a planned case without a result is Error
("Result for <case>"). Those that belong to the assessed roles show as Error, not Pass.

Counts: records 1629; pass 543, warning 5, fail 61, inconclusive 16,
not run 482, error 53; not applicable 47 (capability) and
351 (role); uncovered 71.

Records that fail (61): 4.3-7, 4.3-8, 4.6-6, 4.6-8, 4.11-1, 4.11-2, 4.11-4, 4.11-5, 4.11-6, 4.11-7, 4.11-8, 4.11-9, 5.3-7, 5.R798-2, 5.6-3, 6.R1051-1, 6.11-6, 6.11-10, 6.11-11, 6.11-12, 6.12-14, 6.13-1, 6.13-2, 6.13-3, 6.14-1, 6.14-2, 6.14-3, 6.14-8, 6.14-9, 6.15-5, 6.15-16, 6.15-17, 6.16-2, 6.16-19, 7.2-3, 7.2-7, 7.2-14, 7.2-15, 7.3-4, 7.23-1, 7.23-19, 7.23-25, 7.23-33, 8.0-1, 8.3-5, 8.3-6, 8.L2223e, 8.12-7, 8.15-10, 8.L2416a, AS-7b, AS-7b-mn, AS-15b, AS-27a, AS-30b, AS-51b, AS-57a, AS-57b, RS-7c, RS-23b, RS-26b.
