#!/bin/bash
# usage: run.sh REPORT_JSON SHARD_RESULTS KIT_CACHE SUITE_CACHE   (all four required, absolute; no defaults)
# env: PDPP_GATE_V, PDPP_GATE_PLAN, PDPP_GATE_CACHE (official folders); the loader and everything else come from gate.py
# n-controls2 12-12 (gate method 06:01Z): the statements dir, the shard list and the subject variables come only from
# admit-gate.sh, which takes them from gate.py for an official shard; a refusal stops here with its code.
# round 10: the admission node never starts a child process. The one question it used to put to a child (gate.py --carries: does a
# control run measured at other heads still count) is answered here, outside node: the first pass lists the questions it could not
# answer from the answers file (carry-needs), this script answers them with gate.py's own rule and writes the file, and a second pass
# runs with them. A pass that needed nothing is the final one.
R=$1 SR=$2 KD=$3 SD=$4
if [[ $# -ne 4 || $R != /* || $SR != /* || $KD != /* || $SD != /* ]]; then
  echo "run.sh: REFUSED: four absolute paths are required" >&2; exit 2
fi
GATE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$GATE_DIR/node-env.sh"
GATE_TARGET_JSON=$KD/conformance/vana-personal-server.target.json
source "$GATE_DIR/admit-gate.sh" || exit $?
TSX=$GATE_TSX   # the gate's own loader (a verified deps tree), never the caller's
# the node child gets only what the gate and static rows decided (node-env.sh): never NODE_OPTIONS, PDPP_GATE_*, or the caller's values
EXTRA=("PDPP_VANA_CONFIG=$GATE_TARGET_JSON")
for v in ADMIT_STATEMENTS_DIR ADMIT_SHARDS ADMIT_BEGAN ADMIT_SUITE_HEAD ADMIT_KIT_HEAD ADMIT_CARRY_WINDOW ADMIT_SUMMARY ADMIT_MISSIDS ADMIT_DEBUG; do [[ -z ${!v:-} ]] || EXTRA+=("$v=${!v}"); done
# the control rows file is read by path (the child's HOME is an empty folder, so the default under HOME is named here)
CONTROLS=$HOME/.local/state/pdpp-conformance/lead/isolated-controls.tsv
EXTRA+=("PDPP_GATE_CONTROLS_TSV=$CONTROLS")
gate_node_env "${EXTRA[@]}" || exit 66
trap gate_node_done EXIT
CARRIES=$GATE_RUN_TMP/carries.json NEEDS=$GATE_RUN_TMP/carry-needs.txt OUTF=$GATE_RUN_TMP/admit.out
NODE_ENV+=("ADMIT_CARRIES=$CARRIES" "ADMIT_CARRY_NEEDS=$NEEDS")
# round 9, deny by default: the admission can read the deps tree, the gate folder, the two caches, the counted shards, the report,
# the signed folder and the pins the gate named, and its own empty temp folder; it writes nothing else. The tally (ADMIT_SUMMARY)
# also reads the control rows file and the folder of each row's run (data it hashes into its "control inputs" line).
READ=("$GATE_DEPS" "$GATE_DIR" "$SD" "$KD" "$SR" "$R" "${ADMIT_STATEMENTS_DIR:-}" "${PDPP_VANA_SUBJECT_PINS:-}")
SHARDS=$("$GATE_PY" -I -c 'import json,sys; print("\n".join(json.loads(sys.argv[1])))' "${ADMIT_SHARDS:-[]}") || { echo "run.sh: REFUSED: the shard list is not JSON" >&2; exit 66; }
mapfile -t -O "${#READ[@]}" READ <<< "$SHARDS"
if [[ -n ${ADMIT_SUMMARY:-} ]]; then
  READ+=("$CONTROLS")
  ROWDIRS=$("$GATE_PY" -I - "$CONTROLS" 2>/dev/null <<'PY'
import os, sys
try: lines = open(sys.argv[1]).read().splitlines()
except OSError: lines = []
for line in lines:
    cells = line.strip().split('\t')
    if line.startswith('#') or len(cells) < 2 or not os.path.isabs(cells[1]) or '..' in cells[1].split('/'): continue
    p = cells[1]
    print(os.path.dirname(os.path.dirname(p)) if p.endswith('/run/assessment.json') else os.path.dirname(p))
PY
) || { echo "run.sh: REFUSED: the control rows could not be listed" >&2; exit 66; }
  [[ -z $ROWDIRS ]] || mapfile -t -O "${#READ[@]}" READ <<< "$ROWDIRS"
fi
gate_node_perm "${READ[@]}" || exit 66
printf '{"suite": "%s", "kit": "%s", "answers": {}}\n' "$GATE_SUITE" "$GATE_KIT" > "$CARRIES"
for pass in 1 2 3; do
  rm -f -- "$NEEDS"
  gate_node_launch 300 --import "file://$TSX/dist/esm/index.mjs" "$GATE_DIR/admit.mts" "$SD/packages/conformance-suite/src" "$KD/conformance/src/vana-personal-server.ts" "$SR" "$R" > "$OUTF"
  rc=$?
  if [[ ! -s $NEEDS ]]; then cat -- "$OUTF"; exit $rc; fi
  "$GATE_PY" -I "$GATE_DIR/carries_answer.py" "$NEEDS" "$CARRIES" "$GATE_SUITE" "$GATE_KIT" || { echo "run.sh: REFUSED: the carry questions could not be answered" >&2; exit 66; }
done
echo "run.sh: REFUSED: the carry questions did not settle in three passes" >&2; exit 66
