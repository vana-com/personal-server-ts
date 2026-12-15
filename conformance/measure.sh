#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# The offload machines start a measurement as `conformance/measure.sh ... --suite-ref SHA` and name the suite's repository and
# installed dependencies in PDPP_SUITE_REPO_DIR and PDPP_SUITE_DEPS. This file turns that into v3/measure.sh's `--suite DIR`:
# a checkout of the suite at SHA with those dependencies linked in. Every other argument goes to v3/measure.sh unchanged.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
args=() suite_ref=
while (( $# )); do
  case "$1" in
    --suite-ref) suite_ref=${2:?}; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
if [[ -z "$suite_ref" ]]; then exec bash "$here/v3/measure.sh" "${args[@]}"; fi
: "${PDPP_SUITE_REPO_DIR:?--suite-ref needs PDPP_SUITE_REPO_DIR}" "${PDPP_SUITE_DEPS:?--suite-ref needs PDPP_SUITE_DEPS}"
sw=${PDPP_MEASURE_PDPP_WORKTREES:-$PDPP_SUITE_REPO_DIR/.worktrees}/measure-$$
git -C "$PDPP_SUITE_REPO_DIR" worktree add -q --detach "$sw" "$suite_ref"
cleanup() { git -C "$PDPP_SUITE_REPO_DIR" worktree remove --force "$sw" > /dev/null 2>&1 || true; }
trap cleanup EXIT
ln -s "$PDPP_SUITE_DEPS/node_modules" "$sw/node_modules"
for d in "$PDPP_SUITE_DEPS"/packages/*/node_modules; do
  pk=$(basename "$(dirname "$d")")
  [[ -d "$sw/packages/$pk" && ! -e "$sw/packages/$pk/node_modules" ]] && ln -s "$d" "$sw/packages/$pk/node_modules"
done
rc=0
bash "$here/v3/measure.sh" "${args[@]}" --suite "$sw" || rc=$?
exit "$rc"
