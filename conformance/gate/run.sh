#!/bin/bash
# usage: run.sh REPORT_JSON SHARD_RESULTS KIT_CACHE SUITE_CACHE   (all four required, absolute; no defaults)
# env: PDPP_GATE_V, PDPP_GATE_PLAN, PDPP_GATE_CACHE (official folders); the loader and everything else come from gate.py
# n-controls2 12-12 (gate method 06:01Z): the statements dir, the shard list and the subject variables come only from
# admit-gate.sh, which takes them from gate.py for an official shard; a refusal stops here with its code.
# round 10: the admission node never starts a child process. The one question it used to put to a child (gate.py --carries: does a
# control run measured at other heads still count) is answered here, outside node: the first pass lists the questions it could not
# answer from the answers file (carry-needs), this script answers them with gate.py's own rule and writes the file, and a second pass
# runs with them. A pass that needed nothing is the final one.
# round 11: node never has write access to anything this script trusts. It writes its questions to GATE_ASK and reads the answers
# from GATE_ANS (read-only to it). The python step rebuilds the answers from scratch from the questions every pass, with the hash of
# the exact question list; a pass is final when the answers it read cover exactly the questions it asked (same set, same order).
# At most five passes.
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
CONTROLS=$GATE_HOME/.local/state/pdpp-conformance/lead/isolated-controls.tsv
EXTRA+=("PDPP_GATE_CONTROLS_TSV=$CONTROLS")
gate_node_env "${EXTRA[@]}" || exit 66
trap gate_node_done EXIT
CARRIES=$GATE_ANS/carries.json NEEDS=$GATE_ASK/carry-asked.txt OUTF=$GATE_RUN_TMP/admit.out
NODE_ENV+=("ADMIT_CARRIES=$CARRIES" "ADMIT_CARRY_NEEDS=$NEEDS")
# round 9, deny by default: the admission can read the deps tree, the gate folder, the two caches, the counted shards, the report,
# the signed folder and the pins the gate named, and its own empty temp folder; it writes nothing else. The tally (ADMIT_SUMMARY)
# also reads the control rows file and the folder of each row's run (data it hashes into its "control inputs" line).
# round 11: the gate folder is granted as the three files this launch loads (not the folder); the whole-folder grants that remain are
# GUARANTEE.md's table "Whole-folder read grants".
READ=("$GATE_DEPS" "$GATE_DIR/admit.mts" "$GATE_DIR/isolated-controls.mts" "$GATE_DIR/package.json" "$SD" "$KD" "$SR" "$R" "${ADMIT_STATEMENTS_DIR:-}" "${PDPP_VANA_SUBJECT_PINS:-}")
SHARDS=$("$GATE_PY" -I -c 'import json,sys; print("\n".join(json.loads(sys.argv[1])))' "${ADMIT_SHARDS:-[]}") || { echo "run.sh: REFUSED: the shard list is not JSON" >&2; exit 66; }
mapfile -t -O "${#READ[@]}" READ <<< "$SHARDS"
if [[ -n ${ADMIT_SUMMARY:-} ]]; then
  READ+=("$CONTROLS")
  # round 11: a control row may name only a file inside the run's own results folder (the official V) or the operator's scratch root
  # (~/.tmp, where control runs are recorded): any other absolute path (the signing-key folder, say) refuses here, before a read list exists
  ROWDIRS=$("$GATE_PY" -I - "$CONTROLS" "$GATE_V" "$GATE_HOME/.tmp" <<'PY'
import os, sys
roots = [os.path.realpath(r) for r in sys.argv[2:]]
try: lines = open(sys.argv[1]).read().splitlines()
except OSError: lines = []
for line in lines:
    cells = line.strip().split('\t')
    if line.startswith('#') or len(cells) < 2 or not os.path.isabs(cells[1]) or '..' in cells[1].split('/'): continue
    p = os.path.realpath(cells[1])
    if not any(p == r or p.startswith(r + os.sep) for r in roots):
        print(f'the control row {cells[0]} names {cells[1]}, outside {" and ".join(roots)}', file=sys.stderr); sys.exit(3)
    print(os.path.dirname(os.path.dirname(p)) if p.endswith('/run/assessment.json') else os.path.dirname(p))
PY
) || { echo "run.sh: REFUSED: the control rows could not be listed, or a row names a path outside the run's results" >&2; exit 66; }
  [[ -z $ROWDIRS ]] || mapfile -t -O "${#READ[@]}" READ <<< "$ROWDIRS"
fi
gate_node_perm "${READ[@]}" || exit 66
# the first answers file holds no answer (the hash of an empty question list); node never writes it
"$GATE_PY" -I "$GATE_DIR/carries_answer.py" "$NEEDS" "$CARRIES" "$GATE_SUITE" "$GATE_KIT" || { echo "run.sh: REFUSED: the carry answers could not be started" >&2; exit 66; }
for pass in 1 2 3 4 5; do
  rm -f -- "$NEEDS"
  gate_node_launch 300 --import "file://$TSX/dist/esm/index.mjs" "$GATE_DIR/admit.mts" "$SD/packages/conformance-suite/src" "$KD/conformance/src/vana-personal-server.ts" "$SR" "$R" > "$OUTF"
  rc=$?
  "$GATE_PY" -I "$GATE_DIR/carries_answer.py" "$NEEDS" "$CARRIES" "$GATE_SUITE" "$GATE_KIT"
  case $? in
    10) cat -- "$OUTF"; exit $rc ;;   # the answers it read cover exactly the questions it asked: this pass is final
    0) ;;
    *) echo "run.sh: REFUSED: the carry questions could not be answered" >&2; exit 66 ;;
  esac
done
echo "run.sh: REFUSED: the carry questions did not settle in five passes" >&2; exit 66
