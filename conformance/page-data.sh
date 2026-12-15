#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# From measured result folders to the data the public report page reads (assessment.json, provenance.json, suite.env).
# A pure function of the folders' own files; it signs nothing and starts no server. Options and checks: scripts/page-facts.py.
#
#   conformance/page-data.sh --run NAME --page FILE --headline FILE --shards-glob PREFIX --out DIR [--signed DIR]
#                            [--admit-out FILE] [--second FILE] [--account-repo DIR] [--repeat-headlines GLOB] [--kit-repo DIR]
set -euo pipefail
run= page= headline= out= rest=()
while (( $# )); do
  case "$1" in
    --run) run=${2:?}; shift 2 ;;
    --page) page=${2:?}; shift 2 ;;
    --headline) headline=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    *) rest+=("$1"); shift ;;
  esac
done
[[ -n "$run" && -f "$page" && -f "$headline" && -n "$out" ]] || { sed -n '9,11p' "$0" >&2; exit 64; }
python3 -I "$(dirname "$0")/scripts/page-facts.py" "$run" "$page" "$headline" "$out" ${rest[@]+"${rest[@]}"}
printf '\nNext, in a vana-website checkout: pnpm pdpp:refresh --report-dir %s --version "<release tag>" --product-commit %s\n' \
  "$out" "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["personalServer"]["commit"])' "$out/provenance.json")"
