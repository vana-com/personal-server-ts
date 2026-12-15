# node-env.sh: sourced by every script of the gate that starts node or python3.
#
# gate_py_once: resolves python3 ONCE, to its real path (GATE_PY), at the start of a script; every later python3 launch of the gate
# is "$GATE_PY" -I. A caller that already holds a gate answer (admit_write.py) passes the python it runs under in GATE_PY.
# gate.py records the path, version and sha256 of node, python3 and git in every answer, and refuses another node major.minor than
# the one the permission model was tested on (gate.py NODE_PIN); GATE_NODE and GATE_GIT come from gate.py --env, never from PATH.
#
# gate_node_env builds NODE_ENV, the whole environment a node child of the gate gets (use gate_node_launch). Nothing else is
# inherited (no NODE_OPTIONS, no PDPP_GATE_*, no ADMIT_*, no PATH, no caller's values for the target's ${VAR} settings): the target's
# live values are always the dummies, and the four PDPP_VANA_* variables are only what static-rows-env.sh exported. Extra
# NAME=value args are added. It needs GATE_TARGET_JSON (the kit's vana-personal-server.target.json, absolute).
# The child's HOME and TMPDIR are a fresh, empty folder made for that one process (GATE_RUN_TMP: the operator's HOME, its npm and
# node settings and its ~/.node_modules are not there, and the transform cache starts empty), and its working folder is the empty
# folder GATE_RUN_TMP/cwd (round 10: nothing of the kit checkout is the working folder). gate_node_done removes it all.
#
# gate_node_perm builds NODE_PERM, the flags that make the child unable to read anything but the folders the gate hashed (see
# GUARANTEE.md, "Deny by default"). gate_node_launch runs node with them: it is the only place the gate starts node.
gate_py_once() {
  if [[ -z ${GATE_PY:-} ]]; then
    GATE_PY=$(command -v python3) && GATE_PY=$(realpath -- "$GATE_PY") || { echo "node-env: REFUSED: no python3 on PATH" >&2; return 1; }
  fi
  [[ $GATE_PY == /* && -f $GATE_PY && -x $GATE_PY && $GATE_PY != *[[:space:]]* ]] || { echo "node-env: REFUSED: GATE_PY is not an absolute executable file: $GATE_PY" >&2; return 1; }
}

# the spelling tsx tests the file system's case sensitivity with: the working folder's path with the case of every letter inverted
gate_invert_case() {
  local s=$1 out= c i
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    if [[ $c == [a-z] ]]; then out+=${c^^}; elif [[ $c == [A-Z] ]]; then out+=${c,,}; else out+=$c; fi
  done
  printf '%s' "$out"
}

# gate_case_clear PATH: stop (non-zero, with the reason) when the inverted-case spelling of PATH exists: it is on the read list
# (tsx looks it up), so it must name nothing. PATH is a fresh folder of this process, so on any file system it does not.
gate_case_clear() {
  local inv
  inv=$(gate_invert_case "$1")
  if [[ -e $inv || -L $inv ]]; then
    echo "node-env: REFUSED: $inv exists: it is the spelling of $1 tsx looks up, and it is on the read list" >&2
    return 1
  fi
  GATE_CASE=$inv
}

gate_node_env() {
  [[ ${GATE_NODE:-} == /* && -f $GATE_NODE && -x $GATE_NODE ]] || { echo "node-env: REFUSED: GATE_NODE (the node gate.py resolved) is not an absolute executable file" >&2; return 1; }
  [[ ${GATE_TARGET_JSON:-} == /* ]] || { echo "node-env: REFUSED: GATE_TARGET_JSON is not set" >&2; return 1; }
  GATE_REAL_HOME=$HOME
  GATE_RUN_TMP=$(mktemp -d "${TMPDIR:-/tmp}/gate-node.XXXXXX") || return 1
  if ! [[ $GATE_RUN_TMP =~ ^/[A-Za-z0-9/._+-]+$ ]]; then
    echo "node-env: REFUSED: the temp folder path $GATE_RUN_TMP has characters other than letters, digits and /._+-" >&2; gate_node_done; return 1
  fi
  mkdir "$GATE_RUN_TMP/home" "$GATE_RUN_TMP/tmp" "$GATE_RUN_TMP/cwd" || { gate_node_done; return 1; }
  gate_case_clear "$GATE_RUN_TMP/cwd" || { gate_node_done; return 1; }
  NODE_ENV=("PATH=/usr/bin:/bin" "HOME=$GATE_RUN_TMP/home" "LANG=C" "TMPDIR=$GATE_RUN_TMP/tmp")
  # tsx reads the tsconfig of its working folder, which is now the empty one: it is told the kit's own (the same file it found when the
  # working folder was the kit's conformance folder)
  [[ ! -f ${GATE_TARGET_JSON%/*}/tsconfig.json ]] || NODE_ENV+=("TSX_TSCONFIG_PATH=${GATE_TARGET_JSON%/*}/tsconfig.json")
  local v d
  for v in $(grep -o '\${[A-Z][A-Z0-9_]*}' "$GATE_TARGET_JSON" 2>/dev/null | tr -d '${}' | sort -u); do
    d=1; [[ $v == *URL* || $v == *TUNNEL* ]] && d=http://127.0.0.1:1
    NODE_ENV+=("$v=$d")
  done
  for v in PDPP_VANA_TARGET_PACKAGES_TREE PDPP_VANA_STATIC_ROWS_HOLD PDPP_VANA_SUBJECT PDPP_VANA_SUBJECT_PINS; do
    [[ -z ${!v:-} ]] || NODE_ENV+=("$v=${!v}")
  done
  NODE_ENV+=("$@")
}

gate_node_done() { [[ -z ${GATE_RUN_TMP:-} ]] || rm -rf -- "${GATE_RUN_TMP:?}"; GATE_RUN_TMP=; }

# gate_node_perm [READ...] [-- WRITE...]: NODE_PERM = node's permission model with an fs-read allow-list of this process's own
# temp folder and the named READ paths (an empty one is skipped), and an fs-write allow-list of the temp folder and the named
# WRITE paths (files). The caller names the deps tree, the gate folder and the other hashed folders it needs. Worker threads are
# on because tsx's transform runs in one (a worker inherits these limits; a probe in the table shows it). Child processes,
# addons and WASI are never on: no gate launch passes the flags that allow them. Node splits a path at a comma and reads a
# trailing * as a wildcard, and "/" would allow everything, so such a path is refused. tsx tests whether the working folder's file
# system is case-sensitive by looking for the inverted-case spelling of the working folder: that one spelling (of the empty
# folder GATE_RUN_TMP/cwd, made fresh for this launch; gate_case_clear refuses when it exists) is allowed too, and nothing else.
gate_node_perm() {
  local p
  [[ -n ${GATE_CASE:-} && -n ${GATE_RUN_TMP:-} ]] || { echo "node-env: REFUSED: gate_node_perm before gate_node_env" >&2; return 1; }
  NODE_PERM=(--permission --allow-worker --disable-warning=PERM0002 --disable-warning=PERM0006 "--allow-fs-read=$GATE_RUN_TMP" "--allow-fs-write=$GATE_RUN_TMP" "--allow-fs-read=$GATE_CASE")
  for p in "$GATE_RUN_TMP" "$@"; do
    [[ -z $p || $p == -- ]] && continue
    [[ $p == /* && $p != *,* && $p != *\** && $p != / ]] || { echo "node-env: REFUSED: not an allow-list entry: $p" >&2; return 1; }
  done
  while [[ $# -gt 0 && $1 != -- ]]; do [[ -z $1 ]] || NODE_PERM+=("--allow-fs-read=$1"); shift; done
  [[ ${1:-} != -- ]] || shift
  while [[ $# -gt 0 ]]; do NODE_PERM+=("--allow-fs-write=$1"); shift; done
}

# gate_node_launch TIMEOUT NODE_ARGS...: the one node launch of the gate: from the empty working folder, with the environment and
# the permission flags built above and the node gate.py resolved (an absolute path).
gate_node_launch() {
  local t=$1; shift
  ( cd "$GATE_RUN_TMP/cwd" && exec timeout "$t" env -i "${NODE_ENV[@]}" "$GATE_NODE" "${NODE_PERM[@]}" "$@" )
}
