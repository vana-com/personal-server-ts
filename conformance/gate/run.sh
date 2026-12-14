#!/bin/bash
# usage: run.sh REPORT_JSON SHARD_RESULTS KIT_CACHE SUITE_CACHE   (all four required, absolute; no defaults)
# n-controls2 12-12 (gate method 06:01Z): the statements dir, the shard list and the subject variables come only from
# admit-gate.sh, which takes them from gate.py for an official shard; a refusal stops here with its code.
R=$1 SR=$2 KD=$3 SD=$4
if [[ $# -ne 4 || $R != /* || $SR != /* || $KD != /* || $SD != /* ]]; then
  echo "run.sh: REFUSED: four absolute paths are required" >&2; exit 2
fi
# 12-13: tsx came from a scratch worktree whose node_modules was cleaned (empty readlink -> file:///dist/esm/index.mjs).
# Use the main checkout's install (stable); refuse loudly if none resolves.
TSX=""
for c in /home/tnunamak/code/pdpp/node_modules/tsx /home/tnunamak/code/pdpp/.worktrees/conf-suite-fanint-1209/node_modules/tsx; do
  [[ -f $c/dist/esm/index.mjs ]] && { TSX=$(readlink -f "$c"); break; }
done
[[ -n $TSX ]] || { echo "run.sh: REFUSED: no tsx install found" >&2; exit 9; }
cd "$KD/conformance" || exit 9
for v in $(grep -o '\${[A-Z][A-Z0-9_]*}' vana-personal-server.target.json | tr -d '${}' | sort -u); do
  d=1; [[ $v == *URL* || $v == *TUNNEL* ]] && d=http://127.0.0.1:1
  [[ -n "${!v:-}" ]] || export "$v=$d"
done
source /home/tnunamak/.tmp/endgame/admit/admit-gate.sh || exit $?
PDPP_VANA_CONFIG=$KD/conformance/vana-personal-server.target.json timeout 300 node --import "file://$TSX/dist/esm/index.mjs" /home/tnunamak/.tmp/endgame/admit/admit.mts "$SD/packages/conformance-suite/src" "$KD/conformance/src/vana-personal-server.ts" "$SR" "$R"
