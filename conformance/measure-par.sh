#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Measure one group of conformance cases (or the full suite) in K measurements at once, each with its own server,
# Account, database and ports, and join them into one summary. Each part is a plain conformance/measure.sh run.
#
#   conformance/measure-par.sh --out DIR (--group FILE | --full) --slots K [--suite-ref REF] [--kit-ref REF]
#                              [--before DIR] [--dry-run]
#
#   --out DIR       new or empty directory; slot i (0 to K-1) runs in DIR/slot-i, the joined summary is DIR/measure.json,
#                   each slot's output is DIR/logs/slot-i.log, its group file DIR/groups/slot-i.txt
#   --group FILE    case ids to run (`legacy:<caseId>` / `family:<caseId>`, separated by commas or newlines)
#   --full          run every case: the case ids are every receipt of the --before run (so --before is required)
#   --slots K       1 to 4 parts
#   --suite-ref REF, --kit-ref REF   passed to every part (measure.sh)
#   --before DIR    an earlier run (as in measure.sh); it also gives each legacy case's durationMs for the split
#   --dry-run       print the split and each slot's ports, start nothing
#
# The split: expected time per case is its legacy durationMs in --before's results (`legacy:` + caseId), 1000 ms for any
# other case (a family case), 2000 ms when unknown; cases go longest first to the part with the least time so far.
#
# Slot i uses PDPP_VANA_PORT=8420+10i, PDPP_VANA_ACCOUNT_PORT=3184+10i, PDPP_VANA_ACCOUNT_GATEWAY_PORT=3185+10i,
# PDPP_VANA_ACCOUNT_DB_PORT=55439+i (so the database container pdpp-vana-account-db-<port> differs too), its own
# PDPP_MEASURE_LOCK (DIR/state/slot-i.lock), its own Account state directory
# (~/.cache/pdpp-vana-account-slot-i, PDPP_VANA_ACCOUNT_STATE_DIR) and PDPP_VANA_ACCOUNT_SLOT=i, which gives `next dev`
# its own .next (scripts/vana-account.sh). The Personal Server's state directory is keyed by its port already, and each
# part's kit and suite worktrees by its own pid.
#
# Needs the Account checkout in the cache (a measure.sh run fetches it once): parts must not fetch it at the same time.
#
# Every part runs measure.sh, so each part runs its test-hook guard (control header name in the source: exit 66, shown
# in that part's log and counted as a failed part here).
#
# Exit codes: 0 all parts measured, 64 usage, 65 a part is void, 70 a part failed or a port is taken. A part with
# failures in the suite is still a measurement (see measure.sh).
set -euo pipefail
# Runs under macOS's Bash 3.2 too: no empty arrays under set -u, no mapfile.

here=$(cd "$(dirname "$0")" && pwd)

out=
group=
full=false
slots=
suite_ref=
kit_ref=
before=
dry_run=false
usage() {
  printf 'Usage: %s --out DIR (--group FILE | --full) --slots K [--suite-ref REF] [--kit-ref REF] [--before DIR] [--dry-run]\n' "$0" >&2
  exit 64
}
while (( $# )); do
  case "$1" in
    --out) out=${2:?}; shift 2 ;;
    --group) group=${2:?}; shift 2 ;;
    --full) full=true; shift ;;
    --slots) slots=${2:?}; shift 2 ;;
    --suite-ref) suite_ref=${2:?}; shift 2 ;;
    --kit-ref) kit_ref=${2:?}; shift 2 ;;
    --before) before=${2:?}; shift 2 ;;
    --dry-run) dry_run=true; shift ;;
    -h | --help) usage ;;
    *) printf 'Unsupported option: %s\n' "$1" >&2; usage ;;
  esac
done
[[ -n "$out" ]] || usage
if [[ "$full" == true && -n "$group" ]] || [[ "$full" != true && -z "$group" ]]; then
  printf 'Pass exactly one of --group FILE and --full.\n' >&2
  usage
fi
case "$slots" in
  1 | 2 | 3 | 4) ;;
  *) printf -- '--slots must be 1, 2, 3 or 4.\n' >&2; usage ;;
esac
if [[ "$full" == true && -z "$before" ]]; then
  printf -- '--full needs --before: the case ids come from its run.\n' >&2
  usage
fi
if [[ -n "$group" ]]; then
  [[ -f "$group" ]] || { printf 'No group file at %s.\n' "$group" >&2; exit 64; }
  group=$(cd "$(dirname "$group")" && pwd)/$(basename "$group")
fi
before_results=
if [[ -n "$before" ]]; then
  for candidate in "$before" "$before/results.json" "$before/evidence/private/results.json" \
    "$before/run/evidence/private/results.json"; do
    if [[ -f "$candidate" ]]; then before_results=$candidate; break; fi
  done
  [[ -n "$before_results" ]] || { printf 'No results.json under --before %s.\n' "$before" >&2; exit 64; }
  before=$(cd "$(dirname "$before_results")" && pwd)/$(basename "$before_results")
  # measure.sh takes the directory or the file; the file is one of the forms it accepts.
fi
mkdir -p "$out"
out=$(cd "$out" && pwd)
[[ -z "$(ls -A "$out")" ]] || { printf 'The out directory %s is not empty.\n' "$out" >&2; exit 64; }
mkdir -p "$out/groups" "$out/logs" "$out/state"

# The split: DIR/groups/slot-i.txt, one case id per line, and a plan on stdout.
python3 -I - "$out" "$slots" "$group" "$before_results" <<'PY' || exit 64
import json, os, re, sys

out, k, group_path, before_path = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
before = None
if before_path:
    with open(before_path) as f:
        before = json.load(f)

if group_path:
    with open(group_path) as f:
        text = "\n".join(line.split("#", 1)[0] for line in f.read().splitlines())
    ids = [t for t in re.split(r"[,\s]+", text) if t]
else:
    ids = [r["caseId"] for r in (before or {}).get("receipts", []) if "caseId" in r]
seen, unique = set(), []
for i in ids:
    if i not in seen:
        seen.add(i)
        unique.append(i)
ids = unique
if not ids:
    sys.exit("No case ids to run.")

durations = {}
for entry in (before or {}).get("legacy", []):
    ms = entry.get("durationMs")
    if isinstance(ms, (int, float)) and "caseId" in entry:
        durations["legacy:" + entry["caseId"]] = ms


def expected(case_id):
    if case_id in durations:
        return durations[case_id]
    if case_id.startswith("legacy:"):
        return 2000
    if case_id.startswith("family:"):
        return 1000
    return 2000


parts = [[] for _ in range(k)]
load = [0] * k
for case_id in sorted(ids, key=lambda c: (-expected(c), c)):
    j = min(range(k), key=lambda n: (load[n], n))
    parts[j].append(case_id)
    load[j] += expected(case_id)

os.makedirs(os.path.join(out, "groups"), exist_ok=True)
for j, part in enumerate(parts):
    with open(os.path.join(out, "groups", "slot-%d.txt" % j), "w") as f:
        f.write("\n".join(part) + "\n")
    print("slot-%d: %d cases, expected %.0f s" % (j, len(part), load[j] / 1000.0))
PY

port_of() { # port_of <slot>: the five numbers a slot uses, as "ps account gateway db"
  local i=$1
  printf '%s %s %s %s\n' $((8420 + 10 * i)) $((3184 + 10 * i)) $((3185 + 10 * i)) $((55439 + i))
}
i=0
while (( i < slots )); do
  printf 'slot-%s ports: %s (server account gateway database)\n' "$i" "$(port_of "$i")"
  i=$((i + 1))
done
if [[ "$dry_run" == true ]]; then
  printf 'Dry run: nothing started; split in %s/groups.\n' "$out"
  exit 0
fi

port_taken() { (exec 3<> "/dev/tcp/127.0.0.1/$1") 2> /dev/null; }
i=0
while (( i < slots )); do
  for p in $(port_of "$i"); do
    if port_taken "$p"; then
      printf 'Port %s (slot-%s) is already in use.\n' "$p" "$i" >&2
      exit 70
    fi
  done
  i=$((i + 1))
done

pids=
# shellcheck disable=SC2329 # runs from the traps below
cleanup() {
  trap - EXIT INT TERM HUP
  local p
  for p in $pids; do
    if kill -0 "$p" 2> /dev/null; then kill -TERM "$p" 2> /dev/null || true; fi
  done
  for p in $pids; do wait "$p" 2> /dev/null || true; done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

start_epoch=$(date +%s)
i=0
while (( i < slots )); do
  read -r ps_port account_port gateway_port db_port <<< "$(port_of "$i")"
  # The optional refs are added without an empty array, which Bash 3.2 rejects under set -u.
  (
    export PDPP_VANA_PORT=$ps_port PDPP_VANA_ACCOUNT_PORT=$account_port PDPP_VANA_ACCOUNT_GATEWAY_PORT=$gateway_port
    export PDPP_VANA_ACCOUNT_DB_PORT=$db_port PDPP_VANA_ACCOUNT_SLOT=$i
    export PDPP_MEASURE_LOCK=$out/state/slot-$i.lock
    export PDPP_VANA_ACCOUNT_STATE_DIR=$HOME/.cache/pdpp-vana-account-slot-$i
    set -- --out "$out/slot-$i" --group "$out/groups/slot-$i.txt"
    [[ -z "$suite_ref" ]] || set -- "$@" --suite-ref "$suite_ref"
    [[ -z "$kit_ref" ]] || set -- "$@" --kit-ref "$kit_ref"
    [[ -z "$before" ]] || set -- "$@" --before "$before"
    exec bash "$here/measure.sh" "$@" > "$out/logs/slot-$i.log" 2>&1
  ) &
  pids="$pids $!"
  printf 'slot-%s started (pid %s), log %s/logs/slot-%s.log\n' "$i" "$!" "$out" "$i"
  i=$((i + 1))
  # Spread the starts: the slots add worktrees to the same two clones.
  (( i >= slots )) || sleep 3
done

# Wait for every slot. A slot that fails is recorded, not hidden.
rcs=
for p in $pids; do
  rc=0
  wait "$p" || rc=$?
  rcs="$rcs $rc"
done
pids=
wall=$(( $(date +%s) - start_epoch ))
i=0
for rc in $rcs; do
  printf 'slot-%s exit %s%s\n' "$i" "$rc" "$( [[ "$rc" == 0 ]] || printf ' (see %s/logs/slot-%s.log)' "$out" "$i" )"
  i=$((i + 1))
done

join_rc=0
python3 -I - "$out" "$slots" "$wall" "$rcs" "$( [[ -n "$before_results" ]] && echo yes || echo no )" <<'PY' || join_rc=$?
import json, os, sys

out, k, wall, rcs, has_before = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4].split(), sys.argv[5] == "yes"
UNFINISHED = {"not-run", "inconclusive", "error"}
FINISHED = {"pass", "fail", "warning", "not-applicable"}

tests, slot_info = [], []
void = failed = False
to_finished = to_unfinished = 0
for j in range(k):
    rc = int(rcs[j])
    path = os.path.join(out, "slot-%d" % j, "measure.json")
    with open(os.path.join(out, "groups", "slot-%d.txt" % j)) as f:
        planned = [line for line in f.read().split() if line]
    m = None
    if os.path.isfile(path):
        with open(path) as f:
            m = json.load(f)
    slot_void = rc == 65 or bool(m and m.get("void"))
    slot_failed = rc not in (0, 65) or m is None
    void = void or slot_void
    failed = failed or slot_failed
    if m is not None:
        tests.extend(m.get("tests", []))
        to_finished += m.get("movedToFinished") or 0
        to_unfinished += m.get("movedToUnfinished") or 0
    else:
        tests.extend({"id": c, "before": None, "after": None, "reason": "slot-%d failed (exit %d)" % (j, rc)} for c in planned)
    slot_info.append({
        "slot": j,
        "exitCode": rc,
        "void": slot_void,
        "failed": slot_failed,
        "cases": len(planned),
        "wallSeconds": (m or {}).get("wallSeconds"),
        "personalServerCommit": (m or {}).get("personalServerCommit"),
        "kitHead": ((m or {}).get("kit") or {}).get("head"),
        "suiteRef": ((m or {}).get("suite") or {}).get("ref"),
    })

for t in tests:
    print("%s  %s -> %s  %s" % (t["id"], t.get("before") or "-", t.get("after") or "missing", t.get("reason") or "-"))
if has_before:
    print("unfinished (not-run, inconclusive, error) -> finished (pass, fail, warning, not-applicable): %d" % to_finished)
    print("finished -> unfinished: %d" % to_unfinished)
else:
    print("no --before: %d tests, %d finished, %d unfinished" % (
        len(tests),
        sum(1 for t in tests if t.get("after") in FINISHED),
        sum(1 for t in tests if t.get("after") in UNFINISHED),
    ))
for s in slot_info:
    print("slot-%d: exit %d, %s s, server %s%s%s" % (
        s["slot"], s["exitCode"], s["wallSeconds"] if s["wallSeconds"] is not None else "-",
        s["personalServerCommit"] or "-", " VOID" if s["void"] else "", " FAILED" if s["failed"] else ""))
print("wall %d s with %d slots%s" % (wall, k, "; VOID" if void else ""))

with open(os.path.join(out, "measure.json"), "w") as f:
    json.dump({
        "void": void,
        "failed": failed,
        "slots": slot_info,
        "wallSeconds": wall,
        "movedToFinished": to_finished if has_before else None,
        "movedToUnfinished": to_unfinished if has_before else None,
        "tests": tests,
    }, f, indent=2)
    f.write("\n")
sys.exit(65 if void else 70 if failed else 0)
PY
exit "$join_rc"
