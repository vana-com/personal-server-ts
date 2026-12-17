#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Measure one group of conformance cases (or the full suite) against a scratch copy of this checkout, and say which
# outcomes moved. Nothing in the checkout or in the PDPP checkout is touched: the suite and the kit run in scratch
# worktrees that this script removes.
#
#   conformance/measure.sh --out DIR (--group FILE | --full) [--suite-ref REF] [--suite-patch FILE]
#                          [--kit-ref REF] [--kit-patch FILE] [--before DIR]
#
#   --out DIR          new or empty directory; the run goes to DIR/run, the summary to DIR/measure.json
#   --group FILE       case ids to run, one run's worth: `legacy:<caseId>` / `family:<caseId>`, separated by commas
#                      or newlines (the suite's `--cases @FILE`)
#   --full             run every case instead
#   --suite-ref REF    PDPP commit to run the suite at (default: suite.env's PDPP_SUITE_COMMIT)
#   --suite-patch FILE a patch for the suite (`git apply --3way`; a mailbox patch goes through `git am`)
#   --kit-ref REF      Personal Server commit to build (default: this checkout's HEAD)
#   --kit-patch FILE   a patch for the kit, committed in the scratch worktree so the build includes it
#   --before DIR       an earlier run (its results.json, or its out/run directory) to compare the outcomes with
#
# PDPP_STATEMENTS_DIR=DIR (optional): a signed-statements directory (statements.json, trust-root.json, subject.json); it is
# passed to run.sh as --statements-dir when it exists. Unset: the run is made without statements.
# The server is built from the scratch kit's HEAD (PDPP_VANA_REF=self), not from suite.env's pin. After the run, the
# commit the provenance names is compared with that HEAD; a difference voids the measurement.
#
# One measurement at a time: a lock at ${PDPP_MEASURE_LOCK:-~/.local/state/pdpp-conformance/measure.lock} holds the
# running pid, group and start time.
# ${PDPP_SUITE_REPO_DIR:-~/code/pdpp} is the PDPP clone the suite worktree comes from; ${PDPP_SUITE_DEPS:-
# ~/code/pdpp/.worktrees/suite-int-1209e} is an installed PDPP checkout whose node_modules are linked in when its
# pnpm-lock.yaml and the suite's package.json match the scratch suite's. Scratch worktrees live under
# ${PDPP_MEASURE_PDPP_WORKTREES:-~/code/pdpp/.worktrees} and ${PDPP_MEASURE_KIT_WORKTREES:-
# ~/code/personal-server-ts/.worktrees}, never in /tmp.
#
# Test-hook guard: before anything runs, every tracked file of the scratch kit (conformance/ included) is searched,
# case-insensitively, for the name of the header the suite uses to mark its own requests. A product that contains it
# could read it, so a hit stops the run with exit 66 and lists the files. The name is assembled below from two parts,
# so this script and its docs never contain it themselves.
#
# Exit codes: 0 measured, 64 usage, 65 void (built another commit than expected), 66 the suite's control header name
# is in the source, 70 setup failure or no results, 75 another measurement holds the lock. The suite's own exit code (1 a failure, 2 incomplete) is recorded in
# measure.json, not returned: a group with failures is still a measurement.
set -euo pipefail
# Runs under macOS's Bash 3.2 too: no empty arrays under set -u, no mapfile.

here=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$here/.." && pwd)

out=
group=
full=false
suite_ref=
suite_patch=
kit_ref=
kit_patch=
before=
usage() {
  printf 'Usage: %s --out DIR (--group FILE | --full) [--suite-ref REF] [--suite-patch FILE] [--kit-ref REF] [--kit-patch FILE] [--before DIR]\n' "$0" >&2
  exit 64
}
abs_file() { # abs_file <what> <path>: the path as an absolute path to an existing file
  [[ -f "$2" ]] || { printf 'No %s at %s.\n' "$1" "$2" >&2; exit 64; }
  printf '%s/%s\n' "$(cd "$(dirname "$2")" && pwd)" "$(basename "$2")"
}
while (( $# )); do
  case "$1" in
    --out) out=${2:?}; shift 2 ;;
    --group) group=${2:?}; shift 2 ;;
    --full) full=true; shift ;;
    --suite-ref) suite_ref=${2:?}; shift 2 ;;
    --suite-patch) suite_patch=${2:?}; shift 2 ;;
    --kit-ref) kit_ref=${2:?}; shift 2 ;;
    --kit-patch) kit_patch=${2:?}; shift 2 ;;
    --before) before=${2:?}; shift 2 ;;
    -h | --help) usage ;;
    *) printf 'Unsupported option: %s\n' "$1" >&2; usage ;;
  esac
done
[[ -n "$out" ]] || usage
if [[ "$full" == true && -n "$group" ]] || [[ "$full" != true && -z "$group" ]]; then
  printf 'Pass exactly one of --group FILE and --full.\n' >&2
  usage
fi
[[ -z "$group" ]] || group=$(abs_file 'group file' "$group")
[[ -z "$suite_patch" ]] || suite_patch=$(abs_file 'suite patch' "$suite_patch")
[[ -z "$kit_patch" ]] || kit_patch=$(abs_file 'kit patch' "$kit_patch")
before_results=
if [[ -n "$before" ]]; then
  for candidate in "$before" "$before/results.json" "$before/evidence/private/results.json" \
    "$before/run/evidence/private/results.json"; do
    if [[ -f "$candidate" ]]; then before_results=$candidate; break; fi
  done
  [[ -n "$before_results" ]] || { printf 'No results.json under --before %s.\n' "$before" >&2; exit 64; }
fi
mkdir -p "$out"
out=$(cd "$out" && pwd)
[[ -z "$(ls -A "$out")" ]] || { printf 'The out directory %s is not empty.\n' "$out" >&2; exit 64; }

sha256_of() { # sha256_of <file>
  if command -v sha256sum > /dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# One measurement at a time. The lock file holds the holder's pid, group and start time while it is held. Children
# started below close this descriptor (9>&-), so a stray server cannot keep the lock after we exit.
lock=${PDPP_MEASURE_LOCK:-$HOME/.local/state/pdpp-conformance/measure.lock}
mkdir -p "$(dirname "$lock")"
exec 9>> "$lock"
if ! flock -n 9; then
  printf 'Another measurement holds %s:\n' "$lock" >&2
  sed 's/^/  /' "$lock" >&2 || true
  exit 75
fi
started=$(now_utc)
printf 'pid=%s\ngroup=%s\nstarted=%s\n' "$$" "$( [[ "$full" == true ]] && echo full || echo "$group" )" "$started" > "$lock"

suite_wt=
kit_wt=
suite_clone=${PDPP_SUITE_REPO_DIR:-$HOME/code/pdpp}
child=
cleanup() {
  trap - EXIT INT TERM HUP
  if [[ -n "$child" ]] && kill -0 "$child" 2> /dev/null; then
    kill -TERM "$child" 2> /dev/null || true
    wait "$child" 2> /dev/null || true
  fi
  if [[ -n "$kit_wt" && -d "$kit_wt" ]]; then
    # Remove the links first so no removal can reach the checkouts they point to.
    [[ ! -d "$kit_wt/conformance/node_modules" ]] ||
      find "$kit_wt/conformance/node_modules" -maxdepth 2 -type l -exec rm -f {} + 2> /dev/null || true
    git -C "$repo_root" worktree remove --force "$kit_wt" 2> /dev/null || rm -rf "$kit_wt"
    git -C "$repo_root" worktree prune 2> /dev/null || true
  fi
  if [[ -n "$suite_wt" && -d "$suite_wt" ]]; then
    local d
    for d in "$suite_wt/node_modules" "$suite_wt"/packages/*/node_modules; do
      [[ ! -L "$d" ]] || rm -f "$d"
    done
    git -C "$suite_clone" worktree remove --force "$suite_wt" 2> /dev/null || rm -rf "$suite_wt"
    git -C "$suite_clone" worktree prune 2> /dev/null || true
  fi
  : > "$lock" 2> /dev/null || true
  exec 9>&-
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

die_setup() { printf '%s\n' "$1" >&2; exit 70; }

# apply_patch <worktree> <patch>: a mailbox patch (From ...) goes through git am, anything else through git apply.
apply_patch() {
  if head -c 5 "$2" | grep -q '^From '; then
    git -C "$1" -c user.name=measure -c user.email=measure@localhost am --3way -q "$2"
  else
    git -C "$1" apply --3way "$2"
  fi
}

# The kit: a detached worktree of this clone at --kit-ref (default this checkout's HEAD).
kit_base=$(git -C "$repo_root" rev-parse --verify --quiet "${kit_ref:-HEAD}^{commit}") ||
  die_setup "Kit ref ${kit_ref:-HEAD} is not in this clone."
kit_wt=${PDPP_MEASURE_KIT_WORKTREES:-$HOME/code/personal-server-ts/.worktrees}/measure-$$
mkdir -p "$(dirname "$kit_wt")"
git -C "$repo_root" worktree add -q --detach "$kit_wt" "$kit_base" || die_setup 'Could not create the kit worktree.'
if [[ -n "$kit_patch" ]]; then
  head_before=$(git -C "$kit_wt" rev-parse HEAD)
  apply_patch "$kit_wt" "$kit_patch" || die_setup "The kit patch does not apply to $kit_base."
  if [[ "$(git -C "$kit_wt" rev-parse HEAD)" == "$head_before" ]]; then # git apply: commit what it changed
    git -C "$kit_wt" add -A
    git -C "$kit_wt" -c user.name=measure -c user.email=measure@localhost commit -q --allow-empty -m 'measure: kit patch'
  fi
fi
kit_head=$(git -C "$kit_wt" rev-parse HEAD)
[[ -z "$(git -C "$kit_wt" status --porcelain)" ]] || die_setup 'The scratch kit is not clean after the patch.'

# Test-hook guard (exit 66): the suite's control header name must not appear in any tracked file at the measured commit.
control_header='x-pdpp-conformance''-control'
hook_rc=0
hook_hits=$(git -C "$kit_wt" grep -n -i -I -F -e "$control_header" 2> /dev/null) || hook_rc=$?
if [[ "$hook_rc" == 0 ]]; then
  printf 'VOID: the source at %s contains the suite'"'"'s control header name (%s). A real product must not read it.\n' \
    "$kit_head" "$control_header" >&2
  printf '%s\n' "$hook_hits" | sed 's/^/  /' >&2
  exit 66
elif [[ "$hook_rc" != 1 ]]; then
  die_setup "The test-hook guard could not search the kit at $kit_head (git grep exit $hook_rc)."
fi

# The suite: a detached worktree of the PDPP clone at --suite-ref (default suite.env's pin).
# shellcheck source=/dev/null
. "$kit_wt/conformance/suite.env"
suite_ref=${suite_ref:-$PDPP_SUITE_COMMIT}
suite_base=$(git -C "$suite_clone" rev-parse --verify --quiet "$suite_ref^{commit}") ||
  die_setup "Suite ref $suite_ref is not in $suite_clone. Fetch it first."
suite_wt=${PDPP_MEASURE_PDPP_WORKTREES:-$HOME/code/pdpp/.worktrees}/measure-$$
mkdir -p "$(dirname "$suite_wt")"
git -C "$suite_clone" worktree add -q --detach "$suite_wt" "$suite_base" || die_setup 'Could not create the suite worktree.'
if [[ -n "$suite_patch" ]]; then
  apply_patch "$suite_wt" "$suite_patch" || die_setup "The suite patch does not apply to $suite_base."
fi

# Dependencies. Suite: link an installed checkout's node_modules when the lockfile and the suite's package.json are
# identical; otherwise run.sh installs as scripts/suite.sh does. Kit: link each entry of this checkout's
# conformance/node_modules but @pdpp (run.sh links its own suite there), when package.json and lockfile match.
suite_deps=${PDPP_SUITE_DEPS:-$HOME/code/pdpp/.worktrees/suite-int-1209e}
same_file() { # same_file <a> <b>: both missing, or both present and identical
  if [[ ! -e "$1" && ! -e "$2" ]]; then return 0; fi
  [[ -f "$1" && -f "$2" ]] && cmp -s "$1" "$2"
}
suite_deps_linked=no
if [[ -d "$suite_deps/node_modules" ]] && same_file "$suite_deps/pnpm-lock.yaml" "$suite_wt/pnpm-lock.yaml" &&
  same_file "$suite_deps/packages/conformance-suite/package.json" "$suite_wt/packages/conformance-suite/package.json"; then
  ln -s "$suite_deps/node_modules" "$suite_wt/node_modules"
  for d in "$suite_deps"/packages/*/node_modules; do
    pkg=$(basename "$(dirname "$d")")
    [[ -d "$d" && -d "$suite_wt/packages/$pkg" && ! -e "$suite_wt/packages/$pkg/node_modules" ]] || continue
    ln -s "$d" "$suite_wt/packages/$pkg/node_modules"
  done
  suite_deps_linked=yes
fi
printf 'Suite %s (dependencies %s); kit %s.\n' "$suite_base" \
  "$( [[ "$suite_deps_linked" == yes ]] && echo "linked from $suite_deps" || echo 'to be installed' )" "$kit_head" >&2

kit_nm=$here/node_modules
if [[ -d "$kit_nm" ]] && same_file "$here/package.json" "$kit_wt/conformance/package.json"; then
  mkdir -p "$kit_wt/conformance/node_modules"
  for e in "$kit_nm"/* "$kit_nm"/.[!.]*; do
    [[ -e "$e" || -L "$e" ]] || continue
    [[ "$(basename "$e")" != @pdpp ]] || continue
    ln -s "$(cd "$kit_nm" && pwd -P)/$(basename "$e")" "$kit_wt/conformance/node_modules/$(basename "$e")"
  done
fi

# The run. PDPP_VANA_REF=self builds the scratch kit's HEAD. run.sh stops the server and Account it started when it
# ends or is signalled; it runs in the background so a signal here reaches the trap at once.
cases_args=
[[ "$full" == true ]] || cases_args=$group
# Signed statements: when PDPP_STATEMENTS_DIR names a directory, run.sh screens them (--statements-dir), so a signed
# slot reads "attested" instead of "made without --statements-dir". Unset or missing: the run is as before.
statements_args=()
[[ -z "${PDPP_STATEMENTS_DIR:-}" || ! -d "$PDPP_STATEMENTS_DIR" ]] || statements_args=(--statements-dir "$PDPP_STATEMENTS_DIR")
start_epoch=$(date +%s)
rc=0
if [[ "$full" == true ]]; then
  PDPP_VANA_REF=self bash "$kit_wt/conformance/run.sh" --suite "$suite_wt" --allow-unpinned --out "$out/run" \
    ${statements_args[@]+"${statements_args[@]}"} 9>&- &
else
  PDPP_VANA_REF=self bash "$kit_wt/conformance/run.sh" --suite "$suite_wt" --allow-unpinned --out "$out/run" \
    --cases "$cases_args" ${statements_args[@]+"${statements_args[@]}"} 9>&- &
fi
child=$!
wait "$child" || rc=$?
child=
finished=$(now_utc)
wall=$(( $(date +%s) - start_epoch ))

# Which commit was built.
server_commit=
if [[ -f "$out/run/provenance.json" ]]; then
  server_commit=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("personalServer",{}).get("commit",""))' \
    "$out/run/provenance.json" 2> /dev/null || true)
fi
printf 'Personal Server built: %s (scratch kit HEAD %s)\n' "${server_commit:-unknown}" "$kit_head"
void=false
if [[ "$server_commit" != "$kit_head" ]]; then
  void=true
  printf 'VOID: built %s, expected %s\n' "${server_commit:-nothing}" "$kit_head"
fi

after_results=$out/run/evidence/private/results.json
suite_patch_sha=; [[ -z "$suite_patch" ]] || suite_patch_sha=$(sha256_of "$suite_patch")
kit_patch_sha=; [[ -z "$kit_patch" ]] || kit_patch_sha=$(sha256_of "$kit_patch")

python3 -I - "$out/measure.json" "$after_results" "$before_results" "$group" "$void" "$rc" "$started" "$finished" \
  "$wall" "$suite_base" "$suite_patch_sha" "$kit_base" "$kit_head" "$kit_patch_sha" "$server_commit" <<'PY' || true
import json, os, re, sys

(out_path, after_path, before_path, group_path, void, rc, started, finished, wall, suite_base, suite_patch_sha,
 kit_base, kit_head, kit_patch_sha, server_commit) = sys.argv[1:]

UNFINISHED = {"not-run", "inconclusive", "error"}
FINISHED = {"pass", "fail", "warning", "not-applicable"}


def load(path):
    if not path or not os.path.isfile(path):
        return None
    with open(path) as f:
        return json.load(f)


def outcomes(results):
    return {r["caseId"]: str(r.get("outcome", "")).lower() for r in (results or {}).get("receipts", []) if "caseId" in r}


def reasons(results):
    found = {}
    for entry in (results or {}).get("legacy", []):
        code = (entry.get("reason") or {}).get("code")
        if code:
            found["legacy:" + entry.get("caseId", "")] = code
    for entry in (results or {}).get("family", []):
        for item in entry.get("results", []):
            code = (item.get("reason") or {}).get("code")
            if code:
                found["family:" + entry.get("caseId", "")] = code
                break
    return found


after = load(after_path)
before = load(before_path) if before_path else None
after_o, before_o = outcomes(after), outcomes(before)
after_r = reasons(after)

if group_path:
    with open(group_path) as f:
        ids = [t for t in re.split(r"[,\s]+", f.read()) if t and not t.startswith("#")]
else:
    ids = sorted(after_o)

tests = []
for case_id in ids:
    b = before_o.get(case_id) if before is not None else None
    a = after_o.get(case_id)
    tests.append({"id": case_id, "before": b, "after": a, "reason": after_r.get(case_id)})

to_finished = to_unfinished = 0
for t in tests:
    print("%s  %s -> %s  %s" % (t["id"], t["before"] or "-", t["after"] or "missing", t["reason"] or "-"))
    if t["before"] in UNFINISHED and t["after"] in FINISHED:
        to_finished += 1
    if t["before"] in FINISHED and t["after"] in UNFINISHED:
        to_unfinished += 1
if after is None:
    print("No results.json at %s." % after_path)
if before is not None:
    print("unfinished (not-run, inconclusive, error) -> finished (pass, fail, warning, not-applicable): %d" % to_finished)
    print("finished -> unfinished: %d" % to_unfinished)
else:
    print("no --before: %d tests, %d finished, %d unfinished" % (
        len(tests),
        sum(1 for t in tests if t["after"] in FINISHED),
        sum(1 for t in tests if t["after"] in UNFINISHED),
    ))

with open(out_path, "w") as f:
    json.dump({
        "suite": {"ref": suite_base, "patchSha256": suite_patch_sha or None},
        "kit": {"baseRef": kit_base, "head": kit_head, "patchSha256": kit_patch_sha or None},
        "personalServerCommit": server_commit or None,
        "void": void == "true",
        "group": ids if group_path else "full",
        "startedAt": started,
        "finishedAt": finished,
        "wallSeconds": int(wall),
        "exitCode": int(rc),
        "movedToFinished": to_finished if before is not None else None,
        "movedToUnfinished": to_unfinished if before is not None else None,
        "tests": tests,
    }, f, indent=2)
    f.write("\n")
PY

[[ "$void" != true ]] || exit 65
[[ -f "$after_results" ]] || { printf 'The run left no results.json (run.sh exit %s).\n' "$rc" >&2; exit 70; }
exit 0
