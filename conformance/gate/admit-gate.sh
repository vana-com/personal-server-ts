# admit-gate.sh (n-controls2 12-12; gate method 06:01Z): sourced by run.sh before every admission.
# In: SR (shard results path), KD (kit cache), SD (suite cache). Out: the subject variables the adapter will see, or a refusal (non-zero).
#  - Inherited PDPP_VANA_SUBJECT, PDPP_VANA_SUBJECT_PINS, ADMIT_SHARDS and any ADMIT_STATEMENTS_DIR are never used. An
#    inherited non-empty ADMIT_STATEMENTS_DIR refuses (10): the statements dir comes only from gate.py.
#  - There is no scratch mode. SR is a shard of the official V, by its physical path (links are resolved); gate.py RUN --env
#    must accept the run (else 11); SR's shard must be one of the shards it accepted and a direct child of its V (12); KD/conformance
#    must be its kit and SD its suite cache (13). A test run refuses (15), and so does a gate answer other than the caller's
#    (PDPP_GATE_EXPECT_DIGEST, 15). ADMIT_SHARDS is the gate's exact shard list (JSON); ADMIT_STATEMENTS_DIR the gate's signed dir
#    (signed mode only); static-rows-env.sh gets the gate's PS commit, tree, signed dir, pins, repo and cache. GATE_TSX is the
#    gate's loader.
# The folders are parameters (PDPP_GATE_V, PDPP_GATE_CACHE; no default): gate.py refuses when one is unset.
GATE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
GATE=$GATE_DIR/gate.py
source "$GATE_DIR/node-env.sh"
gate_py_once || return 11   # python3: the caller's (admit_write.py passes GATE_PY), else resolved once here
if [[ -n ${ADMIT_STATEMENTS_DIR:-} ]]; then
  echo "admit-gate: REFUSED: an inherited ADMIT_STATEMENTS_DIR; the statements dir comes only from gate.py" >&2
  return 10
fi
unset PDPP_VANA_SUBJECT PDPP_VANA_SUBJECT_PINS ADMIT_STATEMENTS_DIR ADMIT_SHARDS ADMIT_BEGAN ADMIT_SUITE_HEAD ADMIT_KIT_HEAD ADMIT_CARRY_WINDOW
[[ $KD == /* && $SD == /* ]] || { echo "admit-gate: REFUSED: KD and SD must be absolute" >&2; return 13; }
SHARD=${SR%/run/evidence/private/results.json}
[[ $SHARD != "$SR" ]] || { echo "admit-gate: REFUSED: $SR is not a shard's run/evidence/private/results.json" >&2; return 12; }
SHARD=$(realpath -- "$SHARD" 2>/dev/null) || { echo "admit-gate: REFUSED: $SR has no shard folder" >&2; return 12; }
RUN=$(basename -- "$SHARD"); RUN=${RUN%-s[0-9]*}
# round 11: gate.py decides which node and git; a caller's preset GATE_NODE or GATE_GIT that differs from the answer's refuses (15)
PRESET_NODE=${GATE_NODE:-} PRESET_GIT=${GATE_GIT:-}
GATE_ENV=$("$GATE_PY" -I "$GATE" "$RUN" --env) || { echo "admit-gate: REFUSED: gate.py refused $RUN" >&2; return 11; }
eval "$GATE_ENV"
[[ -z $PRESET_NODE || $PRESET_NODE == "$GATE_NODE" ]] || { echo "admit-gate: REFUSED: GATE_NODE was preset to $PRESET_NODE, the gate recorded $GATE_NODE" >&2; return 15; }
[[ -z $PRESET_GIT || $PRESET_GIT == "$GATE_GIT" ]] || { echo "admit-gate: REFUSED: GATE_GIT was preset to $PRESET_GIT, the gate recorded $GATE_GIT" >&2; return 15; }
[[ $GATE_PYTHON == "$GATE_PY" ]] || { echo "admit-gate: REFUSED: the gate ran under $GATE_PYTHON, this admission resolved $GATE_PY" >&2; return 15; }
[[ -z $GATE_TEST ]] || { echo "admit-gate: REFUSED: the gate answered a test run (PDPP_GATE_TEST_MODE); nothing is counted" >&2; return 15; }
# a caller that already holds a gate answer (admit_write.py) names its digest: this run must be judged the same way now
[[ -z ${PDPP_GATE_EXPECT_DIGEST:-} || $GATE_DIGEST == "$PDPP_GATE_EXPECT_DIGEST" ]] || { echo "admit-gate: REFUSED: the gate answer for $RUN changed since the caller's" >&2; return 15; }
[[ $(dirname -- "$SHARD") == "$GATE_V" ]] || { echo "admit-gate: REFUSED: $SHARD is not in the official run folder $GATE_V" >&2; return 12; }
"$GATE_PY" -I -c 'import json,sys; sys.exit(0 if sys.argv[2] in json.loads(sys.argv[1]) else 1)' "$GATE_SHARDS_JSON" "$SHARD" || { echo "admit-gate: REFUSED: $SHARD is not a shard gate.py accepted for $RUN" >&2; return 12; }
[[ $(realpath -m -- "$KD/conformance") == "$GATE_KIT_CONFORMANCE" ]] || { echo "admit-gate: REFUSED: $KD is not the kit of $RUN ($GATE_KIT_CONFORMANCE)" >&2; return 13; }
[[ $(realpath -m -- "$SD") == "$GATE_CACHE/suite-${GATE_SUITE:0:12}" ]] || { echo "admit-gate: REFUSED: $SD is not the suite cache of $RUN" >&2; return 13; }
export ADMIT_SHARDS=$GATE_SHARDS_JSON   # the counted shard list as JSON (paths hold no whitespace: gate.py refuses them)
# what an isolated control is judged against (isolated-controls.mts): the run's start (epoch s), its heads and the carry window
export ADMIT_BEGAN=$GATE_BEGAN ADMIT_SUITE_HEAD=$GATE_SUITE ADMIT_KIT_HEAD=$GATE_KIT ADMIT_CARRY_WINDOW=$GATE_CARRY_WINDOW
[[ -n $GATE_SIGNED_DIR ]] && export ADMIT_STATEMENTS_DIR=$GATE_SIGNED_DIR
PS_COMMIT=$GATE_PS_COMMIT PS_TREE=$GATE_PS_TREE SIGNED_DIR=$GATE_SIGNED_DIR SUBJECT_PINS=$GATE_SUBJECT_PINS CACHE=$GATE_CACHE PSR=$GATE_PSR \
  source "$GATE_DIR/static-rows-env.sh" || return 8
return 0
