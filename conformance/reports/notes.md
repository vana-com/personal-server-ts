# Reading the Vana result

Result: `run.json` (the run) and `assessment.json` / `assessment.md` (per Core record), from one run of the suite's
`run --product conformance/v3 --executor suite` on 2026-12-20, split into 32 parts
by case and joined with `run join`. Signed statements and declarations were screened into the run with
`--statements-dir` (see MAINTAINING.md, "Who signs").

Pins: suite `4824ab8decfe714c1b7f06896aaeb69110580346` (PDP-Connect/pdpp), Personal Server product `sha256:8430afea23361f513589309507abae8f32bfcb8c23143fa07117c01f3d17b665` (the digest of the files
`v3/product-paths` names), Vana Account `af6dbe21e2ac9a0cd82bb3af35ebd34259b8b3d7` (vana-com/unity-surfaces). The private
exchanges stay with the operator.

See the [Vana worklist](../WORKLIST.md) for what to do about each result, grouped by who acts.

PDPP has no reference implementation. A Fail is a result about this product at these pins, not about PDPP.

Counts, 1530 records in the catalogue: pass 745, warning 0, fail 18,
inconclusive 14, not run 243, error 6. Not applicable
504 (capability 125, role 379). Run exit 1.

Fail: 5.8-2, 5.8-4, 6.12-12, 6.12-13, 6.12-7, 6.12-8, 6.16-10, 6.16-12, 8.12-7, 8.L2109a, AS-29d, AS-31a, AS-3a, AS-3b, AS-51a, AS-51b, AS-7a, RS-14.

Error: 4.4-11, 7.23-16b, 7.23-8, 8.4-4b, RS-20b, S10-token-security-5.
