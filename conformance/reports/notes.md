# Reading the Vana result

`run.json` (the run) and `assessment.json` / `assessment.md` (per Core record) come from one run of the workflow
`conformance-full-run.yml` on 2026-12-24
([51529365029](https://github.com/vana-com/personal-server-ts/actions/runs/51529365029)), split by case and joined with `run join`.
`groups.json` holds the split. CI compares each new run with this result.

Pins: suite `14c1ff4c62eecbac672202bb3dee13fa403f69e9` (PDP-Connect/pdpp), Personal Server commit
`5fc19bc33569d8530443e7219426789fac0be276`, Vana Account `ace83063314a3b5f9c13b264d3b267bab02d6b8c` (vana-com/unity-surfaces).
The workflow's copy of `run.json` hides the Personal Server pin, because the commit is passed to the kit in an environment
variable. The pin here is the digest of the files `v3/product-paths` names at that commit.

Counts, 1530 records: pass 884, fail 0, inconclusive 0, error 0, not run 115, not applicable 531.

- 63 of the records not run need a signed statement. A workflow never signs, so they stay not run here.
- 52 concern features this product does not offer, or facts a running server cannot show. Their declarations are in
  `statements/`; they count once a person has signed them.

The suite's exit code is 2, because records without a result remain. The comparison in CI does not read the exit code: it goes
red when a record that passed no longer does.

PDPP has no reference implementation, and this is a self-assessment.
