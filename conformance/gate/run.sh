#!/bin/bash
# usage: run.sh REPORT_JSON SHARD_RESULTS KIT_CACHE SUITE_CACHE   (all four required, absolute; no defaults)
# env: PDPP_GATE_V, PDPP_GATE_CACHE (official folders), PDPP_GATE_TSX (tsx install)
# n-controls2 12-12 (gate method 06:01Z): the statements dir, the shard list and the subject variables come only from
# admit-gate.sh, which takes them from gate.py for an official shard; a refusal stops here with its code.
R=$1 SR=$2 KD=$3 SD=$4
if [[ $# -ne 4 || $R != /* || $SR != /* || $KD != /* || $SD != /* ]]; then
  echo "run.sh: REFUSED: four absolute paths are required" >&2; exit 2
fi
# tsx is a parameter: PDPP_GATE_TSX is the folder of an installed tsx (node_modules/tsx of a suite checkout); no default.
GATE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
TSX=""
[[ -n ${PDPP_GATE_TSX:-} && -f $PDPP_GATE_TSX/dist/esm/index.mjs ]] && TSX=$(readlink -f -- "$PDPP_GATE_TSX")
[[ -n $TSX ]] || { echo "run.sh: REFUSED: PDPP_GATE_TSX does not name an installed tsx" >&2; exit 9; }
cd "$KD/conformance" || exit 9
for v in $(grep -o '\${[A-Z][A-Z0-9_]*}' vana-personal-server.target.json | tr -d '${}' | sort -u); do
  d=1; [[ $v == *URL* || $v == *TUNNEL* ]] && d=http://127.0.0.1:1
  [[ -n "${!v:-}" ]] || export "$v=$d"
done
source "$GATE_DIR/admit-gate.sh" || exit $?
PDPP_VANA_CONFIG=$KD/conformance/vana-personal-server.target.json timeout 300 node --import "file://$TSX/dist/esm/index.mjs" "$GATE_DIR/admit.mts" "$SD/packages/conformance-suite/src" "$KD/conformance/src/vana-personal-server.ts" "$SR" "$R"
