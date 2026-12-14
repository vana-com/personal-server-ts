#!/bin/bash
# usage: run.sh REPORT_JSON SHARD_RESULTS KIT_CACHE SUITE_CACHE   (all four required, absolute; no defaults)
# env: PDPP_GATE_V, PDPP_GATE_PLAN, PDPP_GATE_CACHE (official folders); the loader and everything else come from gate.py
# n-controls2 12-12 (gate method 06:01Z): the statements dir, the shard list and the subject variables come only from
# admit-gate.sh, which takes them from gate.py for an official shard; a refusal stops here with its code.
R=$1 SR=$2 KD=$3 SD=$4
if [[ $# -ne 4 || $R != /* || $SR != /* || $KD != /* || $SD != /* ]]; then
  echo "run.sh: REFUSED: four absolute paths are required" >&2; exit 2
fi
GATE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$KD/conformance" || exit 9
source "$GATE_DIR/admit-gate.sh" || exit $?
TSX=$GATE_TSX   # the gate's own loader (a verified deps tree), never the caller's
source "$GATE_DIR/node-env.sh"
# the node child gets only what the gate and static rows decided (node-env.sh): never NODE_OPTIONS, PDPP_GATE_*, or the caller's values
EXTRA=("PDPP_VANA_CONFIG=$KD/conformance/vana-personal-server.target.json")
for v in ADMIT_STATEMENTS_DIR ADMIT_SHARDS ADMIT_BEGAN ADMIT_SUITE_HEAD ADMIT_KIT_HEAD ADMIT_CARRY_WINDOW ADMIT_GATE ADMIT_SUMMARY ADMIT_MISSIDS ADMIT_DEBUG; do [[ -z ${!v:-} ]] || EXTRA+=("$v=${!v}"); done
gate_node_env "${EXTRA[@]}"
timeout 300 env -i "${NODE_ENV[@]}" node --import "file://$TSX/dist/esm/index.mjs" "$GATE_DIR/admit.mts" "$SD/packages/conformance-suite/src" "$KD/conformance/src/vana-personal-server.ts" "$SR" "$R"
