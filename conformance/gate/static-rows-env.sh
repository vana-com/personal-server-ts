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
SR_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SR_DIR/node-env.sh"
[[ ${GATE_GIT:-} == /* && -x $GATE_GIT && ${GATE_PY:-} == /* ]] || { echo "static rows: REFUSED: GATE_GIT and GATE_PY (the binaries gate.py resolved) are required" >&2; return 77; }
PSD=$CACHE/ps-${PS_COMMIT:0:12}
[[ -d $PSD ]] || { gate_git -C "$PSR" worktree prune; gate_git -C "$PSR" worktree add -q --detach "$PSD" "$PS_COMMIT"; } || return 72
# round 10 (P2-2): the checkout is on the read list, so it holds nothing git does not track: no untracked and no IGNORED file at any depth
[[ ! -L $PSD && "$(gate_git -C "$PSD" rev-parse HEAD)" == "$PS_COMMIT" && -z "$(gate_git -C "$PSD" status --porcelain --ignored --untracked-files=all 2>/dev/null)" ]] || { echo "static rows: $PSD is a link, not commit $PS_COMMIT, or not clean (an untracked or ignored file counts)" >&2; return 73; }
[[ "$(gate_git -C "$PSD" rev-parse HEAD:packages)" == "$PS_TREE" ]] || { echo "static rows: $PSD is not packages tree $PS_TREE" >&2; return 73; }
GATE_TARGET_JSON=$KD/conformance/vana-personal-server.target.json
gate_node_env || return 72   # the target's dummy settings are the child's whole environment
# round 10: the script reads the kit cache and the PS checkout only, and no node process of the gate starts a child. The script asks
# git through child_process.execFileSync; git-replay.mjs answers those questions from a book. Round 11: the book is in GATE_ANS, which
# node can only read, and it is built from scratch by git_replay.py from the questions node wrote to GATE_ASK (a folder that holds
# nothing else); the book names the commit it was answered at, and the script runs again until the book covers exactly the questions
# the last pass asked (that pass saw only real answers).
BOOK=$GATE_ANS/git-replay.json ASKED=$GATE_ASK/git-asked.json
NODE_ENV+=("GIT_REPLAY=$BOOK" "GIT_REPLAY_ASKED=$ASKED" "GIT_REPLAY_REPO=$PSD" "GIT_REPLAY_COMMIT=$PS_COMMIT")
# the preload is granted as the one file it is (not its folder); the kit cache and the PS checkout are whole-folder grants (GUARANTEE.md)
gate_node_perm "$KD" "$PSD" "$SR_DIR/git-replay.mjs" || { gate_node_done; return 72; }
"$GATE_PY" -I "$SR_DIR/git_replay.py" "$PSD" "$BOOK" "$ASKED" "$GATE_GIT" "$PS_COMMIT"   # the first book answers nothing (the questions file is not there yet)
[[ $? -eq 0 ]] || { gate_node_done; echo "static rows: REFUSED: the git answer book could not be started" >&2; return 74; }
HOLD_OUT= HOLD_RC=1 HOLD_FINAL=
for _round in 1 2 3 4 5 6 7 8 9 10 11 12; do
  rm -f -- "$ASKED"
  HOLD_OUT=$(gate_node_launch 120 --import "file://$SR_DIR/git-replay.mjs" "$KD/conformance/scripts/repin-static-rows.mjs" --repo "$PSD" --tree "$PS_TREE" --module "$KD/conformance/src/vana-ps-inapplicable.ts" --holding); HOLD_RC=$?
  "$GATE_PY" -I "$SR_DIR/git_replay.py" "$PSD" "$BOOK" "$ASKED" "$GATE_GIT" "$PS_COMMIT"
  case $? in
    10) HOLD_FINAL=1; break ;;   # the book covers exactly the questions this pass asked: it saw only real answers
    0) HOLD_RC=1 ;;
    *) HOLD_RC=1; break ;;
  esac
done
if [[ -z $HOLD_FINAL || $HOLD_RC -ne 0 ]]; then
  gate_node_done; echo "static rows: REFUSED: repin-static-rows.mjs exited non-zero (or kept asking git new questions)" >&2; return 74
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
