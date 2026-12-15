#!/bin/bash
# usage: pagejoin.sh <run-name>
# Joins the finished shard packs of one full run (the official V's <run>-sN) into the suite's page view, with the suite's own
# code at the suite and kit commits the run recorded (measure.json). Writes <run>.page.json (public assessment),
# <run>.page.json.private.json, <run>.page.json.unrun-family.json and one line to <run>.page.txt in the official V:
#   <run> page: pass N, warning N, fail N, inconclusive N, not run N, error N of N records; unrun family cases N; packs N
# gate.py is the one entry point: it names the shards, the signed dir, the repos, the deps tree and the loader, and any
# refusal stops the join. Nothing is read from the environment but the gate's own settings (PDPP_GATE_V, _PLAN, _CACHE). There
# is no scratch mode: this joins the official run into the official V, or it stops. A test run (PDPP_GATE_TEST_MODE) is never joined.
# The page records suite.revision (the commit the shards ran) and suite.dirty (true when any shard ran a suite patch), and
# carries the gate answer's digest (gateAnswer) and, in the public page, the hash of the private page.
# It starts no server and runs no case. Checkouts are exported with git archive into the cache (no worktree registered).
set -uo pipefail
n=${1:?usage: pagejoin.sh <run-name>}
[[ $# -eq 1 ]] || { echo "pagejoin: REFUSED: the page join takes no statements dir; gate.py names it" >&2; exit 74; }
GATE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
GATE=$GATE_DIR/gate.py
JOIN=$GATE_DIR/join-group-packs.mts
source "$GATE_DIR/node-env.sh"
PRESET_NODE=${GATE_NODE:-} PRESET_GIT=${GATE_GIT:-}   # round 11: gate.py decides which node and git; a preset that differs from the answer's refuses (75)
unset GATE_PY GATE_NODE GATE_GIT
gate_py_once || exit 66   # python3 is resolved once, here; every later launch of it is "$GATE_PY" -I
# the shard checks first: the heads to build caches for, and the repos, cache and deps folders to build them from
HEADS=$("$GATE_PY" -I "$GATE" "$n" --heads) || { echo "pagejoin: REFUSED by gate.py (heads)" >&2; exit 75; }
read -r SUITE_SHA KIT_SHA PDPP PSR CACHE DEPS TEST_FLAG GIT <<< "$HEADS"
[[ -n ${GIT:-} ]] || { echo "pagejoin: REFUSED by gate.py (heads): no heads printed" >&2; exit 75; }
GATE_GIT=$GIT   # the git gate.py resolved (it is checked against the answer's below); gate_git runs it with its own environment
[[ $TEST_FLAG == 0 ]] || { echo "pagejoin: REFUSED: a test run (PDPP_GATE_TEST_MODE); nothing is joined" >&2; exit 75; }
mkdir -p "${CACHE:?}"
SD=$CACHE/suite-${SUITE_SHA:0:12}; KD=$CACHE/kit-${KIT_SHA:0:12}
# a cache is derived from a commit: it is used only when its git tree matches that commit (and its links are the expected ones), else rebuilt
cache_ok() { [[ -e $2/.ok ]] && "$GATE_PY" -I "$GATE" --verify-cache "$@" 2>/dev/null; }
if ! cache_ok suite "$SUITE_SHA"; then
  rm -rf "${SD:?}.tmp"; mkdir -p "$SD.tmp"
  gate_git -C "$PDPP" archive "$SUITE_SHA" packages/conformance-suite packages/reference-contract packages/list-envelope package.json pnpm-lock.yaml | tar -x -C "$SD.tmp" || exit 67
  ln -s "$(readlink -f "$DEPS/packages/conformance-suite/node_modules")" "$SD.tmp/packages/conformance-suite/node_modules"
  ln -s "$(readlink -f "$DEPS/node_modules")" "$SD.tmp/node_modules"
  touch "$SD.tmp/.ok"; rm -rf "${SD:?}"; mv "$SD.tmp" "$SD"
fi
if ! cache_ok kit "$KIT_SHA" "$SUITE_SHA"; then
  rm -rf "${KD:?}.tmp"; mkdir -p "$KD.tmp"
  gate_git -C "$PSR" archive "$KIT_SHA" conformance | tar -x -C "$KD.tmp" || exit 68
  mkdir -p "$KD.tmp/conformance/node_modules/@pdpp"
  ln -s "$SD/packages/conformance-suite" "$KD.tmp/conformance/node_modules/@pdpp/conformance-suite"
  ln -s "$(readlink -f "$DEPS/node_modules")/.pnpm/node_modules/@types" "$KD.tmp/conformance/node_modules/@types" 2>/dev/null || true
  touch "$KD.tmp/.ok"; rm -rf "${KD:?}"; mv "$KD.tmp" "$KD"
fi
"$GATE_PY" -I "$GATE" --verify-cache suite "$SUITE_SHA" && "$GATE_PY" -I "$GATE" --verify-cache kit "$KIT_SHA" "$SUITE_SHA" || { echo "pagejoin: REFUSED: a cache does not match its commit" >&2; exit 67; }
GATE_ENV=$("$GATE_PY" -I "$GATE" "$n" --env) || { echo "pagejoin: REFUSED by gate.py; nothing joined" >&2; exit 75; }
eval "$GATE_ENV"
[[ -z $GATE_TEST ]] || { echo "pagejoin: REFUSED: the gate answered a test run (PDPP_GATE_TEST_MODE); nothing is counted" >&2; exit 75; }
[[ -z $PRESET_NODE || $PRESET_NODE == "$GATE_NODE" ]] || { echo "pagejoin: REFUSED: GATE_NODE was preset to $PRESET_NODE, the gate recorded $GATE_NODE" >&2; exit 75; }
[[ -z $PRESET_GIT || $PRESET_GIT == "$GATE_GIT" ]] || { echo "pagejoin: REFUSED: GATE_GIT was preset to $PRESET_GIT, the gate recorded $GATE_GIT" >&2; exit 75; }
[[ $GATE_GIT == "$GIT" ]] || { echo "pagejoin: REFUSED: the gate answered with git $GATE_GIT, the caches were made with $GIT" >&2; exit 75; }
[[ $GATE_PYTHON == "$GATE_PY" ]] || { echo "pagejoin: REFUSED: the gate ran under $GATE_PYTHON, this script resolved $GATE_PY" >&2; exit 75; }
[[ $GATE_SUITE == "$SUITE_SHA" && $GATE_KIT == "$KIT_SHA" && $GATE_KIT_CONFORMANCE == "$KD/conformance" && $GATE_CACHE == "$CACHE" ]] || { echo "pagejoin: REFUSED: the gate's heads changed between calls" >&2; exit 75; }
mapfile -t dirs < <("$GATE_PY" -I -c 'import json,sys; print("\n".join(json.loads(sys.argv[1])))' "$GATE_SHARDS_JSON")
[[ ${#dirs[@]} -gt 0 ]] || { echo "pagejoin: REFUSED: the gate named no shards" >&2; exit 75; }
CARRIED=''; for d in "${dirs[@]}"; do [[ $d == *-s99 ]] && CARRIED=$d; done
OD=${GATE_V:?}; OUT=$OD/${n:?}.page.json
GATE_TARGET_JSON=$KD/conformance/vana-personal-server.target.json
PS_COMMIT=$GATE_PS_COMMIT PS_TREE=$GATE_PS_TREE SIGNED_DIR=$GATE_SIGNED_DIR SUBJECT_PINS=$GATE_SUBJECT_PINS CACHE=$GATE_CACHE PSR=$GATE_PSR KD=$KD source "$GATE_DIR/static-rows-env.sh" || exit $?
gate_node_env "JOIN_SUITE_REVISION=$SUITE_SHA" "JOIN_STATEMENTS_DIR=$GATE_SIGNED_DIR" "PDPP_VANA_CONFIG=$GATE_TARGET_JSON" || exit 66
# round 9, deny by default: the join can read the deps tree, the gate folder, the two caches, the shards, the signed folder and the pins
# the gate named, and its own empty temp folder, and write the three page files: nothing else (node-env.sh gate_node_perm)
gate_node_perm "$DEPS" "$GATE_DIR/join-group-packs.mts" "$GATE_DIR/page-observations.mts" "$GATE_DIR/package.json" "$SD" "$KD" "${dirs[@]}" "$GATE_SIGNED_DIR" "$GATE_SUBJECT_PINS" -- "$OUT" "$OUT.private.json" "$OUT.unrun-family.json" || exit 66
# nothing a failed join wrote stays: the page files go unless the join ran to its end and the answer still held
DONE=
cleanup() { gate_node_done; [[ -n $DONE ]] || rm -f -- "${OUT:?}" "${OUT:?}.private.json" "${OUT:?}.unrun-family.json" "${OD:?}/${n:?}.page.txt"; }
trap cleanup EXIT
rm -f -- "${OUT:?}" "${OUT:?}.private.json" "${OUT:?}.unrun-family.json" "${OD:?}/${n:?}.page.txt"
"$GATE_PY" -I "$GATE" "$n" --verify "$GATE_DIGEST" || { echo "pagejoin: REFUSED: the gate answer changed before the join read" >&2; exit 75; }
SUITE_DIRTY=$("$GATE_PY" -I - "${dirs[@]}" <<'PY'
import json, sys
print('true' if any(json.load(open(d + '/measure.json'))['suite'].get('patchSha256') is not None for d in sys.argv[1:]) else 'false')
PY
) || exit 66
NODE_ENV+=("JOIN_SUITE_DIRTY=$SUITE_DIRTY")
gate_node_launch 900 --import "file://$GATE_TSX/dist/esm/index.mjs" "$JOIN" "$SD/packages/conformance-suite/src" "$KD/conformance/src/vana-personal-server.ts" "$OUT" "${dirs[@]}" 2> "$OD/$n.page.err" || { echo "pagejoin: join failed, see $OD/$n.page.err" >&2; exit 70; }
# n-fullrun 12-12 (lead 03:00Z): each shard report carries answeringBuild (which build answered, suite b6d04d331); the
# joined page keeps it: the shards' comparison when every shard says "equal" with the same declared and answered build,
# else kind "differs" with each shard's own comparison. A carried one-hour-slot pack ($CARRIED) is listed apart. The gate's
# answer covers each report.json, so what is merged here is what the digest names. Then the pages get their mark.
GATE_MARK=$("$GATE_PY" -I -c 'import json,sys; print(json.dumps({"scratch": False, "run": sys.argv[1], "digest": sys.argv[2], "mode": sys.argv[3]}))' "$n" "$GATE_DIGEST" "$GATE_MODE")
GATE_MARK="$GATE_MARK" PAGEJOIN_CARRIED="$CARRIED" "$GATE_PY" -I - "$OUT" "${dirs[@]}" <<'PY' || { echo "pagejoin: answeringBuild merge failed" >&2; exit 71; }
import hashlib, json, os, re, sys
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
mark = json.loads(os.environ['GATE_MARK'])
def write(f, a):
    json.dump(a, open(f + '.tmp', 'w'), indent=2); os.replace(f + '.tmp', f)
priv, pub = out + '.private.json', out
a = json.load(open(priv)); a['answeringBuild'] = merged; a['gateAnswer'] = mark
write(priv, a)
b = json.load(open(pub)); b['answeringBuild'] = merged
b['gateAnswer'] = dict(mark, privateSha256=hashlib.sha256(open(priv, 'rb').read()).hexdigest())
write(pub, b)
print('answeringBuild: %s over %d shards' % (merged['kind'], len(by)), file=sys.stderr)
PY
"$GATE_PY" -I - "$OUT" "$n" "${#dirs[@]}" "$GATE_SIGNED_DIR" > "$OD/$n.page.txt" <<'PY'
import json, sys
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
print(line)
PY
# the gate answer must still hold after the read and the merge (a swap during the join is a refusal; nothing stays written)
"$GATE_PY" -I "$GATE" "$n" --verify "$GATE_DIGEST" || { echo "pagejoin: REFUSED: the gate answer changed while the join read; page removed" >&2; exit 75; }
DONE=1
cat "$OD/$n.page.txt"
