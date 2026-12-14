# admit-gate.sh (n-controls2 12-12; gate method 06:01Z): sourced by run.sh before every admission, on every path.
# In: SR (shard results path), KD (kit cache). Out: the subject variables the adapter will see, or a refusal (non-zero).
#  - Inherited PDPP_VANA_SUBJECT, PDPP_VANA_SUBJECT_PINS, ADMIT_SHARDS and any ADMIT_STATEMENTS_DIR are never used. An
#    inherited non-empty ADMIT_STATEMENTS_DIR refuses (10): the statements dir comes only from gate.py.
#  - SR under the official V (gate.py OFFICIAL V): the run is RUN of V/RUN-sN. gate.py RUN --env must accept it (else 11);
#    SR's shard must be one of the shards it accepted (12) and KD/conformance its kit (13). ADMIT_SHARDS is the gate's
#    exact shard list; ADMIT_STATEMENTS_DIR is the gate's signed dir (signed mode only); static-rows-env.sh gets the gate's
#    PS commit, tree, signed dir and pins.
#  - SR anywhere else (scratch): no statements dir, no shard list (no isolated control admits), static rows from the
#    shard's product.txt when it has one.
GATE=/home/tnunamak/.tmp/endgame/admit/gate.py
OFFICIAL_V=/home/tnunamak/.tmp/vana-lead-1209
PSR=/home/tnunamak/code/personal-server-ts
if [[ -n ${ADMIT_STATEMENTS_DIR:-} ]]; then
  echo "admit-gate: REFUSED: an inherited ADMIT_STATEMENTS_DIR; the statements dir comes only from gate.py" >&2
  return 10
fi
unset PDPP_VANA_SUBJECT PDPP_VANA_SUBJECT_PINS ADMIT_STATEMENTS_DIR ADMIT_SHARDS
[[ $KD == /* ]] || { echo "admit-gate: REFUSED: KD must be absolute" >&2; return 13; }
SHARD=${SR%/run/evidence/private/results.json}
if [[ $SHARD != "$SR" && $(dirname -- "$(realpath -s -m -- "$SHARD")") == "$OFFICIAL_V" ]]; then
  SHARD=$(realpath -s -m -- "$SHARD")
  RUN=$(basename -- "$SHARD"); RUN=${RUN%-s[0-9]*}
  GATE_ENV=$(python3 "$GATE" "$RUN" --env) || { echo "admit-gate: REFUSED: gate.py refused $RUN" >&2; return 11; }
  eval "$GATE_ENV"
  [[ " $GATE_SHARDS " == *" $SHARD "* ]] || { echo "admit-gate: REFUSED: $SHARD is not a shard gate.py accepted for $RUN" >&2; return 12; }
  [[ $(realpath -m -- "$KD/conformance") == "$GATE_KIT_CONFORMANCE" ]] || { echo "admit-gate: REFUSED: $KD is not the kit of $RUN ($GATE_KIT_CONFORMANCE)" >&2; return 13; }
  export ADMIT_SHARDS=$GATE_SHARDS
  [[ -n $GATE_SIGNED_DIR ]] && export ADMIT_STATEMENTS_DIR=$GATE_SIGNED_DIR
  PS_COMMIT=$GATE_PS_COMMIT PS_TREE=$GATE_PS_TREE SIGNED_DIR=$GATE_SIGNED_DIR SUBJECT_PINS=$GATE_SUBJECT_PINS \
    source /home/tnunamak/.tmp/conf-lead/pipeline/static-rows-env.sh || return 8
  return 0
fi
[[ $SHARD != "$SR" && -f $SHARD/product.txt ]] || return 0
PROD=$(cat -- "$SHARD/product.txt")
[[ $PROD =~ PS\ [^\ ]+\ ([0-9a-f]{40})\ \(packages\ tree\ ([0-9a-f]{40})\) ]] || { echo "admit-gate: REFUSED: $SHARD/product.txt names no PS commit and tree" >&2; return 8; }
PS_COMMIT=${BASH_REMATCH[1]} PS_TREE=${BASH_REMATCH[2]} SIGNED_DIR= SUBJECT_PINS= \
  source /home/tnunamak/.tmp/conf-lead/pipeline/static-rows-env.sh || return 8
