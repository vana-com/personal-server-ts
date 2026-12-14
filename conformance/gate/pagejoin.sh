#!/bin/bash
# usage: pagejoin.sh <run-name>
# Joins the finished shard packs of one full run ($V/<run>-sN, not -void*) into the suite's page view, with the suite's own
# code at the suite and kit commits the run recorded (measure.json). Writes $V/<run>.page.json (public assessment),
# <run>.page.json.private.json, <run>.page.json.unrun-family.json and one line to <run>.page.txt:
#   <run> page: pass N, warning N, fail N, inconclusive N, not run N, error N of N records; unrun family cases N; packs N
# On the official path the shards and the signed statements dir are the ones gate.py (gate.py in this folder) names, and a
# gate refusal stops the join. With a signed dir the suite's own screening is applied to the joined assessment, as
# `--statements --trust-root --subject` does in a run; no outcome changes. The page records suite.revision (the commit the
# shards ran) and suite.dirty (true when any shard ran a suite patch).
# It starts no server and runs no case. Checkouts are exported with git archive into $CACHE (no worktree registered).
set -uo pipefail
n=${1:?usage: pagejoin.sh <run-name>}
# n-controls2 12-12 (driver gate method 06:01Z): the page join takes no statements dir. On the official path (V and the
# output dir both the official V) gate.py is the one entry point: it names the counted shards and the signed dir, and any
# refusal stops the join (exit 75) before anything is read. A scratch join (V or OUTD elsewhere) reads no signed dir.
[[ $# -eq 1 ]] || { echo "pagejoin: REFUSED: the page join takes no statements dir; gate.py names it" >&2; exit 74; }
# The folders are parameters. PDPP_GATE_V (the official run folder) and PDPP_GATE_CACHE have no default; unset refuses.
# The join program is this folder's join-group-packs.mts (not a setting). PDPP_GATE_PDPP (suite repo) defaults to ~/code/pdpp,
# PAGEJOIN_DEPS (node_modules of the suite) to the operator's durable clone under ~/.local/state.
# Every page this script writes says what it is: an official join carries the digest of the gate's answer
# (gateAnswer.digest); a scratch join carries gateAnswer.scratch = true. No official consumer counts any other page.
GATE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
GATE=$GATE_DIR/gate.py
[[ -n ${PDPP_GATE_V:-} && $PDPP_GATE_V == /* && -n ${PDPP_GATE_CACHE:-} && $PDPP_GATE_CACHE == /* ]] || { echo "pagejoin: REFUSED: PDPP_GATE_V and PDPP_GATE_CACHE (absolute) are required" >&2; exit 74; }
OFFICIAL_V=$(realpath -m -- "$PDPP_GATE_V")
OFFICIAL_CACHE=$PDPP_GATE_CACHE
V=${V:-$OFFICIAL_V}
PSR=${PDPP_GATE_PSR:-$(cd -- "$GATE_DIR/../.." && pwd)}
PDPP=${PDPP_GATE_PDPP:-$HOME/code/pdpp}
CACHE=${PAGEJOIN_CACHE:-$OFFICIAL_CACHE}
JOIN=$GATE_DIR/join-group-packs.mts
DEPS=${PAGEJOIN_DEPS:-$HOME/.local/state/pdpp-conformance/pagejoin-deps}   # node_modules of the suite (pnpm store): a durable hardlink clone, not a prunable worktree
TSX=$(readlink -f "$DEPS/node_modules/tsx")
OD=${OUTD:-$V}; OUT=$OD/$n.page.json
STATEMENTS_DIR=
if [[ $(realpath -m "$V") == "$OFFICIAL_V" || $(realpath -m "$OD") == "$OFFICIAL_V" ]]; then
  # the official V is read only through the gate, and only into the official V
  [[ $(realpath -m "$V") == "$OFFICIAL_V" && $(realpath -m "$OD") == "$OFFICIAL_V" && $CACHE == "$OFFICIAL_CACHE" ]] || { echo "pagejoin: REFUSED: the official V is joined only into itself with the official cache" >&2; exit 74; }
  OFFICIAL=1
  # the gate's exit status is read from the command itself, never through a process substitution (whose status is lost)
  HEADS=$(python3 "$GATE" "$n" --heads) || { echo "pagejoin: REFUSED by gate.py (heads)" >&2; exit 75; }
  read -r SUITE_SHA KIT_SHA <<< "$HEADS"
  GATE_MARK=
  [[ -n ${KIT_SHA:-} ]] || { echo "pagejoin: REFUSED by gate.py (heads): no heads printed" >&2; exit 75; }
else
  OFFICIAL=
  dirs=()
  for d in "$V/$n"-s*; do
    [[ -d $d && $d =~ -s[0-9]+$ ]] && dirs+=("$(realpath "$d")")
  done
  [[ ${#dirs[@]} -gt 0 ]] || { echo "pagejoin: no shard dirs for $n" >&2; exit 64; }
  for d in "${dirs[@]}"; do
    [[ -f $d/run/evidence/private/results.json && -f $d/measure.json ]] || { echo "pagejoin: REFUSED: $d has no results.json/measure.json (a missing shard voids the run)" >&2; exit 65; }
  done
  read -r SUITE_SHA KIT_SHA < <(python3 - "${dirs[@]}" <<'PY'
import json, os, sys
s = set(); k = set()
carried = set(os.environ.get('PAGEJOIN_CARRIED', '').split())
for d in sys.argv[1:]:
    if d in carried:
        continue
    m = json.load(open(d + '/measure.json'))
    s.add(m['suite']['ref']); k.add(m['kit']['head'])
if len(s) != 1 or len(k) != 1:
    sys.exit('pagejoin: shards of one run differ in suite or kit commit: %s %s' % (sorted(s), sorted(k)))
print(s.pop(), k.pop())
PY
  ) || exit 66
  [[ -n ${KIT_SHA:-} ]] || { echo "pagejoin: no suite/kit heads" >&2; exit 66; }
fi
mkdir -p "$CACHE"
SD=$CACHE/suite-${SUITE_SHA:0:12}; KD=$CACHE/kit-${KIT_SHA:0:12}
# a cache is derived from a commit: it is used only when its git tree matches that commit (official), else rebuilt; never on a marker alone
cache_ok() { [[ -e $2/.ok ]] && { [[ -z $OFFICIAL ]] || python3 "$GATE" --verify-cache "$1" "$3" 2>/dev/null; }; }
if ! cache_ok suite "$SD" "$SUITE_SHA"; then
  rm -rf "$SD.tmp"; mkdir -p "$SD.tmp"
  git -C $PDPP archive "$SUITE_SHA" packages/conformance-suite packages/reference-contract packages/list-envelope package.json pnpm-lock.yaml | tar -x -C "$SD.tmp" || exit 67
  ln -s "$(readlink -f $DEPS/packages/conformance-suite/node_modules)" "$SD.tmp/packages/conformance-suite/node_modules"
  ln -s "$(readlink -f $DEPS/node_modules)" "$SD.tmp/node_modules"
  touch "$SD.tmp/.ok"; rm -rf "$SD"; mv "$SD.tmp" "$SD"
fi
if ! cache_ok kit "$KD" "$KIT_SHA"; then
  rm -rf "$KD.tmp"; mkdir -p "$KD.tmp"
  git -C $PSR archive "$KIT_SHA" conformance | tar -x -C "$KD.tmp" || exit 68
  mkdir -p "$KD.tmp/conformance/node_modules/@pdpp"
  ln -s "$SD/packages/conformance-suite" "$KD.tmp/conformance/node_modules/@pdpp/conformance-suite"
  ln -s "$(readlink -f $DEPS/node_modules)/.pnpm/node_modules/@types" "$KD.tmp/conformance/node_modules/@types" 2>/dev/null || true
  touch "$KD.tmp/.ok"; rm -rf "$KD"; mv "$KD.tmp" "$KD"
fi
if [[ -n $OFFICIAL ]]; then
  python3 "$GATE" --verify-cache suite "$SUITE_SHA" && python3 "$GATE" --verify-cache kit "$KIT_SHA" || { echo "pagejoin: REFUSED: a cache does not match its commit" >&2; exit 67; }
fi
# the kit's @pdpp/conformance-suite link must be this run's suite (the kit cache may predate a suite checkout)
[[ "$(readlink $KD/conformance/node_modules/@pdpp/conformance-suite)" == "$SD/packages/conformance-suite" ]] || { rm -f "$KD/conformance/node_modules/@pdpp/conformance-suite"; ln -s "$SD/packages/conformance-suite" "$KD/conformance/node_modules/@pdpp/conformance-suite"; }
cd "$KD/conformance" || exit 69
if [[ -n $OFFICIAL ]]; then
  GATE_ENV=$(python3 "$GATE" "$n" --env) || { echo "pagejoin: REFUSED by gate.py; nothing joined" >&2; exit 75; }
  eval "$GATE_ENV"
  [[ -z $GATE_TEST ]] || { echo "pagejoin: REFUSED: the gate answered a test run (PDPP_GATE_TEST_MODE); nothing is counted" >&2; exit 75; }
  [[ $GATE_SUITE == "$SUITE_SHA" && $GATE_KIT == "$KIT_SHA" && $GATE_KIT_CONFORMANCE == "$KD/conformance" ]] || { echo "pagejoin: REFUSED: the gate's heads changed between calls" >&2; exit 75; }
  mapfile -t dirs < <(python3 -I -c 'import json,sys; print("\n".join(json.loads(sys.argv[1])))' "$GATE_SHARDS_JSON")
  [[ ${#dirs[@]} -gt 0 ]] || { echo "pagejoin: REFUSED: the gate named no shards" >&2; exit 75; }
  PAGEJOIN_CARRIED=''; for d in "${dirs[@]}"; do [[ $d == *-s99 ]] && PAGEJOIN_CARRIED=$d; done
  export PAGEJOIN_CARRIED
  GATE_MARK=$(python3 -I -c 'import json,sys; print(json.dumps({"scratch": False, "run": sys.argv[1], "digest": sys.argv[2], "mode": sys.argv[3]}))' "$n" "$GATE_DIGEST" "$GATE_MODE")
  STATEMENTS_DIR=$GATE_SIGNED_DIR
  PS_COMMIT=$GATE_PS_COMMIT PS_TREE=$GATE_PS_TREE SIGNED_DIR=$GATE_SIGNED_DIR SUBJECT_PINS=$GATE_SUBJECT_PINS source "$GATE_DIR/static-rows-env.sh" || exit $?
else
  read -r PS_COMMIT PS_TREE < <(python3 - "${dirs[@]}" <<'PY'
import re, sys
seen = set()
for d in sys.argv[1:]:
    m = re.search(r' ([0-9a-f]{40}) \(packages tree ([0-9a-f]{40})\)', open(d + '/product.txt').read())
    if not m:
        sys.exit('pagejoin: %s/product.txt names no built packages tree' % d)
    seen.add(m.groups())
if len(seen) != 1:
    sys.exit('pagejoin: shards of one run name %d built packages trees' % len(seen))
print(*seen.pop())
PY
) || exit 71
  PS_COMMIT=$PS_COMMIT PS_TREE=$PS_TREE SIGNED_DIR= SUBJECT_PINS= source "$GATE_DIR/static-rows-env.sh" || exit $?
  GATE_MARK='{"scratch": true}'
fi
source "$GATE_DIR/node-env.sh"
gate_node_env "JOIN_SUITE_REVISION=$SUITE_SHA" "JOIN_STATEMENTS_DIR=$STATEMENTS_DIR" "PDPP_VANA_CONFIG=$KD/conformance/vana-personal-server.target.json"
[[ -z $OFFICIAL ]] || python3 "$GATE" "$n" --verify "$GATE_DIGEST" || { echo "pagejoin: REFUSED: the gate answer changed before the join read" >&2; exit 75; }
SUITE_DIRTY=$(python3 - "${dirs[@]}" <<'PY'
import json, sys
print('true' if any(json.load(open(d + '/measure.json'))['suite'].get('patchSha256') is not None for d in sys.argv[1:]) else 'false')
PY
) || exit 66
env -i "${NODE_ENV[@]}" "JOIN_SUITE_DIRTY=$SUITE_DIRTY" node --import "file://$TSX/dist/esm/index.mjs" "$JOIN" "$SD/packages/conformance-suite/src" "$KD/conformance/src/vana-personal-server.ts" "$OUT" "${dirs[@]}" 2> "$OD/$n.page.err" || { echo "pagejoin: join failed, see $OD/$n.page.err" >&2; exit 70; }
# the gate answer must still hold after the read (a swap during the join is a refusal; nothing stays written)
if [[ -n $OFFICIAL ]] && ! python3 "$GATE" "$n" --verify "$GATE_DIGEST"; then
  rm -f -- "$OUT" "$OUT.private.json" "$OUT.unrun-family.json" "$OD/$n.page.txt"
  echo "pagejoin: REFUSED: the gate answer changed while the join read; page removed" >&2; exit 75
fi
# n-fullrun 12-12 (lead 03:00Z): each shard report carries answeringBuild (which build answered, suite b6d04d331); the
# joined page keeps it: the shards' comparison when every shard says "equal" with the same declared and answered build,
# else kind "differs" with each shard's own comparison. A carried one-hour-slot pack (PAGEJOIN_CARRIED) is listed apart.
GATE_MARK="$GATE_MARK" PAGEJOIN_CARRIED="${PAGEJOIN_CARRIED:-}" python3 - "$OUT" "${dirs[@]}" <<'PY' || { echo "pagejoin: answeringBuild merge failed" >&2; exit 71; }
import json, os, re, sys
out, dirs = sys.argv[1], sys.argv[2:]
carried = set(os.environ.get('PAGEJOIN_CARRIED', '').split())
def shard(d): m = re.search(r'-(s\d+)$', d); return m.group(1) if m else d
by, apart = {}, {}
for d in dirs:
    try: b = json.load(open(d + '/run/report.json')).get('answeringBuild')
    except (OSError, ValueError): b = None
    (apart if d in carried else by)[shard(d)] = b if b is not None else {'kind': 'absent', 'why': 'the shard report has no answeringBuild'}
keys = {json.dumps(b, sort_keys=True) for b in by.values()}
if by and len(keys) == 1 and next(iter(by.values())).get('kind') == 'equal':
    merged = dict(next(iter(by.values())), shards=len(by))
else:
    first = {}
    for k, b in by.items(): first.setdefault(json.dumps(b, sort_keys=True), []).append(k)
    common = max(first.items(), key=lambda x: len(x[1])) if first else (None, [])
    merged = {'kind': 'differs', 'shards': len(by), 'mostShards': {'comparison': json.loads(common[0]) if common[0] else None, 'shards': sorted(common[1], key=lambda x: int(x[1:]) if x[1:].isdigit() else 0)},
              'differingShards': {k: b for k, b in sorted(by.items()) if k not in common[1]}}
if apart: merged['carriedPacks'] = apart
for f in (out, out + '.private.json'):
    if os.path.exists(f):
        a = json.load(open(f)); a['answeringBuild'] = merged; a['gateAnswer'] = json.loads(os.environ['GATE_MARK'])
        json.dump(a, open(f + '.tmp', 'w'), indent=2); os.replace(f + '.tmp', f)
print('answeringBuild: %s over %d shards' % (merged['kind'], len(by)), file=sys.stderr)
PY
GATE_MARK="$GATE_MARK" python3 - "$OUT" "$n" "${#dirs[@]}" "$STATEMENTS_DIR" > "$OD/$n.page.txt" <<'PY'
import json, os, sys, collections
out, n, packs, statements = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
a = json.load(open(out + '.private.json'))
c = a['counts']['selected']
recs = a['records']
unrun = len(json.load(open(out + '.unrun-family.json')))
want = ['pass', 'warning', 'fail', 'inconclusive', 'not run', 'error']
vals = [c[k.replace(' ', '-')] for k in want]
line = '%s page: %s of %d records; unrun family cases %d; packs %s' % (n, ', '.join('%s %d' % (k, v) for k, v in zip(want, vals)), len(recs), unrun, packs)
if statements:
    slots = {x['requirementId'] for x in a.get('slots', [])}
    attested = sum(1 for r in recs if r['state'] == 'selected' and r['verdict'] in ('not-run', 'inconclusive', 'error') and r['record']['id'] in slots)
    line += '; signed statements: accepted %d, refused %d, rules attested %d' % (len(a.get('signedStatements', [])), len(a.get('refused', [])), attested)
print(line + ('; SCRATCH JOIN, not countable' if os.environ.get('GATE_MARK', '').find('true') >= 0 else ''))
PY
cat "$OD/$n.page.txt"
