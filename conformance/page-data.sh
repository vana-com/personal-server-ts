#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# From a measured run to the data the public report page reads: the folder `pnpm pdpp:refresh --report-dir` takes
# (assessment.json, provenance.json, suite.env). One command, a pure function of the run's own files; it signs nothing
# and starts no server. Where this fits in the whole path is in MAINTAINING.md.
#
#   conformance/page-data.sh --run NAME --page FILE --headline FILE --shards-glob PREFIX --out DIR
#                            [--signed DIR] [--admit-out FILE] [--second FILE] [--account-repo DIR]
#                            [--repeat-headlines GLOB] [--kit-repo DIR]
#
#   --run NAME          the run's name, as in its shard directories PREFIX-s0 ... PREFIX-sN
#   --page FILE         the run's joined page view (the suite's own join of the shard packs, public form)
#   --headline FILE     the count for that page (headline.json): required rules, proven, not proven, with the cause of each
#   --shards-glob PREFIX  the shard directories without their -sN suffix (each holds run/subject-pins.json and measure.json)
#   --out DIR           where to write the three files (created; an existing assessment.json there is replaced)
#   --signed DIR        the signed folder for a signed run (statements.json, declarations.json, ...)
#   --admit-out FILE    the admissions script's output for the counted run
#   --second FILE       results measured in a second configuration (default: conformance/second-configurations.json)
#   --account-repo DIR  an unity-surfaces clone that holds the measured Account commit (needed only when the run's kit wrote
#                       the old constant Account commit into its evidence lines)
#   --repeat-headlines GLOB  headline.json files of other signed runs; those measured at the same commits are listed
#   --kit-repo DIR      a clone that holds the run's kit commit (default: this repository)
#
# It stops, and writes nothing the page can read, when the run does not hold together: shards that measured different
# commits, a measured tree that was dirty, no owner decision made on Account's page, or a count that differs from the records.
# Exit codes: 0 written, 1 the run does not hold together, 64 usage.
set -euo pipefail
# Runs under macOS's Bash 3.2 too: no empty arrays under set -u, no mapfile.

conformance=$(cd "$(dirname "$0")" && pwd)
usage() {
  printf 'Usage: %s --run NAME --page FILE --headline FILE --shards-glob PREFIX --out DIR [--signed DIR] [--admit-out FILE]\n' "$0" >&2
  printf '       [--second FILE] [--account-repo DIR] [--repeat-headlines GLOB] [--kit-repo DIR]\n' >&2
  exit 64
}

run=
page=
headline=
shards=
out=
extra=()
need_file() { [[ -f "$2" ]] || { printf 'No such file: %s (%s)\n' "$2" "$1" >&2; exit 64; }; }
while (( $# )); do
  case "$1" in
    --run) run=${2:?}; shift 2 ;;
    --page) page=${2:?}; shift 2 ;;
    --headline) headline=${2:?}; shift 2 ;;
    --shards-glob) shards=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    --signed) [[ -d "${2:?}" ]] || { printf 'No such directory: %s (--signed)\n' "$2" >&2; exit 64; }; extra+=(--signed "$2"); shift 2 ;;
    --admit-out) need_file --admit-out "${2:?}"; extra+=(--admit-out "$2"); shift 2 ;;
    --second) need_file --second "${2:?}"; extra+=(--second "$2"); shift 2 ;;
    --account-repo) extra+=(--account-repo "${2:?}"); shift 2 ;;
    --repeat-headlines) extra+=(--repeat-headlines "${2:?}"); shift 2 ;;
    --kit-repo) extra+=(--kit-repo "${2:?}"); shift 2 ;;
    *) printf 'Unsupported option: %s\n' "$1" >&2; usage ;;
  esac
done
[[ -n "$run" && -n "$page" && -n "$headline" && -n "$shards" && -n "$out" ]] || usage
need_file --page "$page"
need_file --headline "$headline"
command -v python3 > /dev/null || { printf 'python3 is required.\n' >&2; exit 70; }

python3 -I "$conformance/scripts/page-facts.py" "$run" "$page" "$headline" "$out" --shards-glob "$shards" ${extra[@]+"${extra[@]}"}

# The page refresh is the website's step (vana-website: scripts/pdpp-refresh.mjs). Print the command that reads this folder.
ps=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["personalServer"]["commit"])' "$out/provenance.json")
printf '\nNext, in a vana-website checkout (see conformance/MAINTAINING.md):\n'
printf '  pnpm pdpp:refresh --report-dir %s --version "<release tag, or: unreleased build: ...>" --product-commit %s\n' "$out" "$ps"
