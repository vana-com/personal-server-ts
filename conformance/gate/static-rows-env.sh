# static-rows-env.sh (n-controls2 12-12; gate method 06:01Z): source with absolute KD (kit cache), PSR, PS_COMMIT and PS_TREE.
# On the official path all four come from gate.py (GATE_PS_COMMIT, GATE_PS_TREE), and so do SIGNED_DIR and SUBJECT_PINS:
# this file decides nothing about signed statements; it only exports what the gate accepted.
# Exports PDPP_VANA_TARGET_PACKAGES_TREE and PDPP_VANA_STATIC_ROWS_HOLD as scripts/vana-target.sh exports them to each shard,
# so the kit's static "does not apply" rows (vana-ps-inapplicable.ts vanaInapplicableFor) and the adapter's declarations
# read the same in the page join (pagejoin.sh) and the admissions check (run.sh in this folder) as in the shards. With
# SIGNED_DIR and SUBJECT_PINS also PDPP_VANA_SUBJECT and PDPP_VANA_SUBJECT_PINS (kit run.sh:149-160 sets them in each shard).
# Returns non-zero, with all four unset, on any failure: a bad argument, a missing build, or repin-static-rows exiting
# non-zero or not printing the HOLDING line for PS_TREE.
[[ ${CACHE:-} == /* ]] || { echo "static rows: REFUSED: CACHE (absolute, the gate's) is required" >&2; return 77; }
unset PDPP_VANA_TARGET_PACKAGES_TREE PDPP_VANA_STATIC_ROWS_HOLD PDPP_VANA_SUBJECT PDPP_VANA_SUBJECT_PINS
if ! [[ ${PS_COMMIT:-} =~ ^[0-9a-f]{40}$ && ${PS_TREE:-} =~ ^[0-9a-f]{40}$ && ${KD:-} == /* && ${PSR:-} == /* ]]; then
  echo "static rows: REFUSED: PS_COMMIT, PS_TREE (40 hex) and absolute KD and PSR are required" >&2; return 71
fi
if [[ -n ${SIGNED_DIR:-} ]] && ! [[ $SIGNED_DIR == /* && ${SUBJECT_PINS:-} == /* && -f $SIGNED_DIR/subject.json && -f $SUBJECT_PINS ]]; then
  echo "static rows: REFUSED: SIGNED_DIR needs an absolute SUBJECT_PINS from the gate" >&2; return 76
fi
PSD=$CACHE/ps-${PS_COMMIT:0:12}
[[ -d $PSD ]] || { git -C "$PSR" worktree prune; git -C "$PSR" worktree add -q --detach "$PSD" "$PS_COMMIT"; } || return 72
[[ ! -L $PSD && "$(git -C "$PSD" rev-parse HEAD)" == "$PS_COMMIT" && -z "$(git -C "$PSD" status --porcelain 2>/dev/null)" ]] || { echo "static rows: $PSD is a link, not commit $PS_COMMIT, or not clean" >&2; return 73; }
[[ "$(git -C "$PSD" rev-parse HEAD:packages)" == "$PS_TREE" ]] || { echo "static rows: $PSD is not packages tree $PS_TREE" >&2; return 73; }
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/node-env.sh"
gate_node_env || return 72   # the caller is in the kit conformance folder: the target's dummy settings are the child's whole environment
# round 9: the script reads the kit cache and the PS checkout only (it runs git as a child, so child processes are on: the code it
# runs is the kit cache's, checked against its commit above, and the PS checkout's blobs it reads as text)
if ! HOLD_OUT=$(cd / && gate_node_perm "$KD" "$PSD" && env -i "${NODE_ENV[@]}" node "${NODE_PERM[@]}" --allow-child-process "$KD/conformance/scripts/repin-static-rows.mjs" --repo "$PSD" --tree "$PS_TREE" --module "$KD/conformance/src/vana-ps-inapplicable.ts" --holding); then
  gate_node_done; echo "static rows: REFUSED: repin-static-rows.mjs exited non-zero" >&2; return 74
fi
gate_node_done
STATIC_HOLD=$(printf '%s\n' "$HOLD_OUT" | sed -n 's/^HOLDING //p' | tail -n 1)
if [[ ${STATIC_HOLD%% *} != "$PS_TREE" ]]; then
  echo "static rows: REFUSED: repin-static-rows.mjs printed no HOLDING line for $PS_TREE" >&2; return 75
fi
echo "static rows on packages tree ${PS_TREE:0:12}: ${STATIC_HOLD#* }" >&2
export PDPP_VANA_TARGET_PACKAGES_TREE=$PS_TREE
if [[ -n ${STATIC_HOLD#* } ]]; then export PDPP_VANA_STATIC_ROWS_HOLD=$STATIC_HOLD; fi
if [[ -n ${SIGNED_DIR:-} ]]; then
  export PDPP_VANA_SUBJECT_PINS=$SUBJECT_PINS PDPP_VANA_SUBJECT=$SIGNED_DIR/subject.json
  echo "static rows: signed declarations from $SIGNED_DIR (accepted by gate.py)" >&2
fi
