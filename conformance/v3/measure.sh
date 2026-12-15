#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Measure one group of conformance tests (or every test) against a scratch copy of this checkout: the suite's `run`
# command starts the product from conformance/v3, runs the tests in K product instances at once, stops it and writes one
# result folder. This script only adds what a run cannot know: a lock (one measurement at a time on this machine), a
# scratch copy of the product at --kit-ref, the guard against the suite's test hook in the source, and the suite checkout.
#
#   conformance/v3/measure.sh --out DIR (--group FILE | --full) [--instances K] [--before DIR] [--kit-ref REF]
#                             [--suite DIR] [-- extra args for `run`]
#
#   --group FILE   test ids, one run's worth (`legacy:<caseId>` / `family:<caseId>`, commas or lines)
#   --full         every test
#   --instances K  K product instances at once, 2 to 8 (the suite's `run --instances`)
#   --before DIR   an earlier result folder: measure.json shows what moved, and --instances keeps one record's tests together
#   --kit-ref REF  product commit to measure (default: this checkout's HEAD), built in a scratch worktree removed at the end
#   --suite DIR    a PDPP checkout with its dependencies installed (default: suite.env's pin, fetched once into the cache)
#
# Exit: the run's (0 complete pass, 1 a failure, 2 incomplete; a group with failures is still a measurement), 64 usage,
# 65 void (the folder measured another product commit than --kit-ref), 66 the suite's control header name is in the source,
# 70 setup failure, 75 cleanup not confirmed or another measurement holds the lock.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$here/../.." && pwd)
out= group= full=false instances= before= kit_ref= suite_root=
while (( $# )); do
  case "$1" in
    --out) out=${2:?}; shift 2 ;;
    --group) group=${2:?}; shift 2 ;;
    --full) full=true; shift ;;
    --instances) instances=${2:?}; shift 2 ;;
    --before) before=${2:?}; shift 2 ;;
    --kit-ref) kit_ref=${2:?}; shift 2 ;;
    --suite) suite_root=${2:?}; shift 2 ;;
    --) shift; break ;;
    *) printf 'Unsupported option: %s\n' "$1" >&2; exit 64 ;;
  esac
done
usage() { printf 'Usage: %s --out DIR (--group FILE | --full) [--instances K] [--before DIR] [--kit-ref REF] [--suite DIR]\n' "$0" >&2; exit 64; }
[[ -n "$out" ]] || usage
if [[ "$full" == true && -n "$group" ]] || [[ "$full" != true && -z "$group" ]]; then usage; fi
[[ -z "$group" ]] || group=$(cd "$(dirname "$group")" && pwd)/$(basename "$group")
mkdir -p "$out"; out=$(cd "$out" && pwd)

# One measurement at a time; the lock holds the running pid. Children close the descriptor (9>&-).
lock=${PDPP_MEASURE_LOCK:-$HOME/.local/state/pdpp-conformance/measure.lock}
mkdir -p "$(dirname "$lock")"
exec 9>> "$lock"
flock -n 9 || { printf 'Another measurement holds %s.\n' "$lock" >&2; exit 75; }
printf 'pid=%s\nstarted=%s\n' "$$" "$(date -u +%FT%TZ)" > "$lock"

kit_wt=
cleanup() {
  trap - EXIT INT TERM HUP
  [[ -z "$kit_wt" || ! -d "$kit_wt" ]] || { git -C "$repo_root" worktree remove --force "$kit_wt" 2> /dev/null || true; git -C "$repo_root" worktree prune; }
  : > "$lock" 2> /dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

kit_head=$(git -C "$repo_root" rev-parse --verify --quiet "${kit_ref:-HEAD}^{commit}") || { printf 'Kit ref %s is not in this clone.\n' "${kit_ref:-HEAD}" >&2; exit 70; }
kit_wt=${PDPP_MEASURE_KIT_WORKTREES:-$repo_root/.worktrees}/measure-$$
git -C "$repo_root" worktree add -q --detach "$kit_wt" "$kit_head" || { printf 'Could not create the scratch worktree.\n' >&2; exit 70; }

# Test-hook guard: a product that contains the header name the suite marks its own requests with could read it. The name is
# built from two parts, so this file never holds it.
hook='x-pdpp-conformance''-control'
if hits=$(git -C "$kit_wt" grep -n -i -I -F -e "$hook"); then
  printf 'VOID: the source at %s contains the suite'"'"'s control header name.\n%s\n' "$kit_head" "$hits" >&2
  exit 66
fi

# The suite: the pinned commit, fetched once into the cache and installed there, unless --suite names a checkout.
# shellcheck source=../suite.env
. "$kit_wt/conformance/suite.env"
if [[ -z "$suite_root" ]]; then
  suite_root=${PDPP_SUITE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/pdpp-conformance}/$PDPP_SUITE_COMMIT
  if [[ ! -e "$suite_root.ready" ]]; then
    mkdir -p "$(dirname "$suite_root")"; rm -rf "$suite_root"
    git init -q "$suite_root"
    git -C "$suite_root" fetch -q --depth 1 "$PDPP_SUITE_REPO" "$PDPP_SUITE_COMMIT"
    git -C "$suite_root" -c advice.detachedHead=false checkout -q FETCH_HEAD
    (cd "$suite_root" && corepack pnpm install --frozen-lockfile --filter @pdpp/conformance-suite...)
    : > "$suite_root.ready"
  fi
fi

# The launcher cannot see PDPP_ names, so the two values it cannot find itself go by --pass-env (as ../run.sh does): the Account
# checkout when it is not in the default cache, and the Personal Server commit, which here is this kit's own commit.
cache_root=${PDPP_SUITE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/pdpp-conformance}
pass=()
if [[ "$cache_root/unity-surfaces-$ACCOUNT_COMMIT" != "$HOME/.cache/pdpp-conformance/unity-surfaces-$ACCOUNT_COMMIT" ]]; then
  export VANA_ACCOUNT_CHECKOUT=$cache_root/unity-surfaces-$ACCOUNT_COMMIT
  pass+=(--pass-env VANA_ACCOUNT_CHECKOUT)
fi
if [[ "$kit_head" != "$PERSONAL_SERVER_COMMIT" ]]; then
  export VANA_PS_COMMIT=$kit_head
  pass+=(--pass-env VANA_PS_COMMIT)
fi
# This run measures the product at the kit's own commit (the kit sits inside the product's repository), so the scratch copy declares
# that commit as the product pin; the committed pin is whatever commit the file was last written at and cannot name itself.
python3 -I - "$kit_wt/conformance/v3/parameters.json" "$kit_head" << 'PY'
import json, sys
path, head = sys.argv[1:3]
document = json.load(open(path))
document["subject"]["pins"]["product"] = head
json.dump(document, open(path, "w"), indent=2)
PY
args=(run --product "$kit_wt/conformance/v3" --out "$out/run" --executor suite ${pass[@]+"${pass[@]}"})
[[ -z "$group" ]] || args+=(--group "$group")
[[ -z "$instances" ]] || args+=(--instances "$instances")
[[ -z "$before" ]] || args+=(--before "$before")
# When the suite cannot start its target it prints only a class; the cause goes to this private file, kept beside the result folder.
args+=(--suite-arg=--private-diagnostics --suite-arg="$out/private-diagnostics-$$.json")
rc=0
(cd "$suite_root/packages/conformance-suite" && node --import tsx src/run/main.ts "${args[@]}" "$@" 9>&-) || rc=$?

# Void when the folder measured another product commit than the one asked for.
measured=$(python3 -I -c 'import json,sys; print(((json.load(open(sys.argv[1])).get("subject") or {}).get("pins") or {}).get("product",""))' "$out/run/run.json" 2> /dev/null || true)
if [[ -n "$measured" && "$measured" != "$kit_head" && "$measured" != *redacted* ]]; then
  printf 'VOID: measured %s, asked for %s\n' "$measured" "$kit_head" >&2
  exit 65
fi
[[ -f "$out/run/run.json" ]] || { printf 'The run left no result folder (exit %s).\n' "$rc" >&2; exit 70; }
exit "$rc"
