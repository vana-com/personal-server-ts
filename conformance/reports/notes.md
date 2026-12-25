# Reading the Vana result

`run.json` (the run) and `assessment.json` / `assessment.md` (per Core record) come from one run of the workflow
`conformance-full-run.yml` on 2026-12-24
([51656191738](https://github.com/vana-com/personal-server-ts/actions/runs/51656191738)), split by case and joined with `run join`.
`groups.json` holds the split. CI compares each new run with this result.

Pins: suite `5db8a4f4c35a2210571ae79f611f0dfc11b599e9` (PDP-Connect/pdpp), Personal Server commit
`36c4e66f59d81f502a21919615bce6ee7a9ac54b`, Vana Account `6c8146524d896a4520a04533771a1969b7f600bd` (vana-com/unity-surfaces).
The workflow's copy of `run.json` hides the Personal Server pin, because the commit is passed to the kit in an environment
variable. The pin here is the digest of the files `v3/product-paths` names at that commit.

Counts, 1530 records: pass 881, fail 0, inconclusive 0, error 0, not run 116, not applicable 533.

- 66 of the records not run need a signed statement. A workflow never signs, so they stay not run here.
- 50 concern features this product does not offer, or facts a running server cannot show. Their declarations are in
  `statements/`; they count once a person has signed them.

Three records passed with the earlier suite and need a signed statement with this one: 4.3-5 and 6.16-17 (a person reads
the wording of the final review) and S10-revocation-17 (the order of two writes in one transaction, which the wire does not
show). The product did not change there; the suite no longer decides them by itself.

The suite's exit code is 2, because records without a result remain. The comparison in CI does not read the exit code: it goes
red when a record that passed no longer does.

PDPP has no reference implementation, and this is a self-assessment.
