# Signing gate

The gate decides whether a signed conformance run of the Personal Server counts. `gate.py` is the one entry point: the page
join (`pagejoin.sh`), the admission check (`run.sh` through `admit-gate.sh`, `admit_write.py`, `admit_run.py`) and the final-run
trigger (`final-check.py`) read a run only through what `gate.resolve(RUN)` returns, and stop when it raises `Refused`
(CLI exit 3). A run is "signed" only when every input is present, belongs to this run and these pins, and nothing was voided.
Any doubt refuses; the gate never falls back to another mode. The full list of checks is the docstring of `gate.py`.

## Run the table test

One command, from a kit checkout (needs a pdpp checkout with `node_modules` installed, for `tsx` and the suite tests):

    TMPDIR=$HOME/.tmp python3 -I conformance/gate/test_gate_table.py --suite /path/to/pdpp/worktree [--tsv OUT.tsv]

It takes about one minute (it waits for the next UTC minute so that signed fixtures predate the fixture run). It prints one
line per cell and a summary: `gate cells: P pass, F fail, N n/a; suite outcome tests: P pass, F fail; error cells: E`.
Exit 0 only when no cell fails and no cell could not run; exit 2 when the harness cannot start (no tsx or suite).
It reads no operator state: every `PDPP_GATE_*` setting points at empty fixture folders in a temporary folder that the
test removes (`PDPP_GATE_FX` keeps one). Set `PDPP_GATE_CONTROLS_TSV_FOR_TABLE` to also judge a real controls file read-only.

The suite outcome rows run single suite test files (`node --import tsx --test FILE`), never the whole suite.
`test-isolated-controls.mts` has its own run line in its header.

## Settings

| Variable | Used by | Default |
| --- | --- | --- |
| `PDPP_GATE_V` | all | none: unset refuses (the official run folder) |
| `PDPP_GATE_PLAN` | gate.py | none: unset refuses (folder with `cshard-RUN-I.txt`) |
| `PDPP_GATE_CACHE` | all | none: unset refuses (kit and suite caches) |
| `PDPP_GATE_SIGNED`, `_PUB`, `_SIGNED_AT`, `_UNSTABLE`, `_PSR`, `_PDPP` | gate.py | fixed defaults (`~/.config/pdpp-conformance/...`, `~/.local/state/pdpp-conformance/lead/...`, the kit checkout this folder is in, `~/code/pdpp`). **Setting any of them needs `PDPP_GATE_TEST_MODE=1`** and makes every answer a test run that no consumer counts; without the flag the gate refuses |
| `PDPP_GATE_TEST_MODE` | gate.py | unset. `1` allows the six overrides above; the answer is then marked `testRun` |
| `PDPP_GATE_TSX` | run.sh | none: folder of an installed `tsx` |
| `PAGEJOIN_DEPS` | pagejoin.sh | `~/.local/state/pdpp-conformance/pagejoin-deps`: a folder whose `node_modules` holds the suite dependencies and `tsx` |
| `PDPP_GATE_LEAD`, `_TOOL`, `_FINAL_OUT` | admit_write, final-check | lead state folder; the other two have no default in final-check |
| `PDPP_GATE_CONTROLS_TSV` | isolated-controls.mts (judge tests, table) | `~/.local/state/pdpp-conformance/lead/isolated-controls.tsv`. The admission child (`run.sh`) never inherits it: it always reads the default |

All paths must be absolute and hold no whitespace. The join program (`join-group-packs.mts`, `page-observations.mts`) is part of this folder and
is not a setting. Node children of the gate run under the allow-listed environment of `node-env.sh`.

The threat model, the state table and every finding are in `GUARANTEE.md`.

## Mode

`lead/signed-at.txt` non-blank means signed (every check must hold). Absent or blank means unsigned **only when no signed
folder exists**; a signed folder beside a missing or blank `signed-at.txt` is refused. To run unsigned, move the signed
folder away first.

## Notes for the suite

`isolated-controls.mts`, `admit.mts` and `judge-real.mts` use only suite internals and belong in `packages/conformance-suite`
(it has no `bin/admit.mts` on lane/conf-product-1214); they live here until the suite lane takes them.
