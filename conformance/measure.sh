#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# The cloud runner's entry (offload rrun.sh): the suite's `run` on a scratch copy of this kit at --kit-ref, so the product pin
# names the commit measured. Everything else is the suite's own `run`.
#   conformance/measure.sh --out DIR (--group FILE | --full) [--instances K] [--before DIR] --kit-ref SHA --suite-ref SHA
# Needs PDPP_SUITE_REPO_DIR (a pdpp clone) and PDPP_SUITE_DEPS (an installed checkout whose node_modules the suite copy links),
# and PDPP_SUITE_CACHE (holds unity-surfaces-<ACCOUNT_COMMIT>, the Account the launcher runs; its sibling doctunnel/host.json names the document host).
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
args=() out= kit=
while (( $# )); do
  case "$1" in
    --out) out=${2:?}; shift 2 ;;
    --kit-ref) kit=$(git -C "$repo" rev-parse --verify "${2:?}^{commit}"); shift 2 ;;
    --suite-ref) sref=${2:?}; shift 2 ;;
    --full) shift ;;
    --group|--instances|--before) args+=("$1" "${2:?}"); shift 2 ;;
    *) echo "Unsupported option: $1" >&2; exit 64 ;;
  esac
done
: "${out:?--out}" "${kit:?--kit-ref}" "${sref:?--suite-ref}" "${PDPP_SUITE_REPO_DIR:?}" "${PDPP_SUITE_DEPS:?}" "${PDPP_SUITE_CACHE:?}"
mkdir -p "$out"; out=$(cd "$out" && pwd)
kw=${PDPP_MEASURE_KIT_WORKTREES:-$repo/.worktrees}/measure-$$ sw=${PDPP_MEASURE_PDPP_WORKTREES:-$PDPP_SUITE_REPO_DIR/.worktrees}/measure-$$
trap 'git -C "$repo" worktree remove --force "$kw" >/dev/null 2>&1; git -C "$PDPP_SUITE_REPO_DIR" worktree remove --force "$sw" >/dev/null 2>&1; true' EXIT
git -C "$repo" worktree add -q --detach "$kw" "$kit"
git -C "$PDPP_SUITE_REPO_DIR" worktree add -q --detach "$sw" "$sref"
ln -s "$PDPP_SUITE_DEPS/node_modules" "$sw/node_modules"
for d in "$PDPP_SUITE_DEPS"/packages/*/node_modules; do
  p=$sw/packages/$(basename "$(dirname "$d")"); [[ -d "$p" && ! -e "$p/node_modules" ]] && ln -s "$d" "$p/node_modules"
done
# The suite's test hook must not be in the product's source (a product that holds the header name could read it).
! git -C "$kw" grep -q -i -I -F -e 'x-pdpp-conformance''-control' || { echo 'VOID: the source holds the suite control header name.' >&2; exit 66; }
. "$kw/conformance/suite.env"
sed -i "s/\"product\": \"[0-9a-f]*\"/\"product\": \"$kit\"/" "$kw/conformance/v3/parameters.base.json"
export VANA_ACCOUNT_CHECKOUT=$PDPP_SUITE_CACHE/unity-surfaces-$ACCOUNT_COMMIT VANA_PS_COMMIT=$kit
# The machine's document host (it publishes the client's metadata document), named by the cloud runner's doctunnel state file.
doc=$(dirname "$PDPP_SUITE_CACHE")/doctunnel/host.json
[[ ! -f "$doc" ]] || export PDPP_RUN_DOCUMENT_HOST=$doc
cd "$sw/packages/conformance-suite"
rc=0
node --import tsx src/cli.ts run --product "$kw/conformance/v3" --out "$out/run" --executor suite --pass-env VANA_ACCOUNT_CHECKOUT --pass-env VANA_PS_COMMIT \
  ${args[@]+"${args[@]}"} --suite-arg=--private-diagnostics --suite-arg="$out/private-diagnostics-$$.json" || rc=$?
exit "$rc"
