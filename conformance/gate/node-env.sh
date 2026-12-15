# node-env.sh: sourced from the kit conformance folder (cwd holds vana-personal-server.target.json). gate_node_env sets the array
# NODE_ENV: the whole environment a node child of the gate gets (use `env -i "${NODE_ENV[@]}" node ...`). Nothing else is inherited
# (no NODE_OPTIONS, no PDPP_GATE_*, no ADMIT_*, no caller's values for the target's ${VAR} settings): the target's live values are
# always the dummies, and the four PDPP_VANA_* variables are only what static-rows-env.sh exported. Extra NAME=value args are added.
# round 9: the child's HOME and TMPDIR are a fresh, empty folder made for that one process (GATE_RUN_TMP; the operator's HOME,
# its npm and node settings and its ~/.node_modules are not there, and the transform cache starts empty). gate_node_done removes it.
# gate_node_perm builds NODE_PERM, the flags that make the child unable to read anything but the folders the gate hashed (see
# GUARANTEE.md, "Deny by default"): `node "${NODE_PERM[@]}" --import ...`.
gate_node_env() {
  GATE_REAL_HOME=$HOME
  GATE_RUN_TMP=$(mktemp -d "${TMPDIR:-/tmp}/gate-node.XXXXXX") || return 1
  mkdir "$GATE_RUN_TMP/home" "$GATE_RUN_TMP/tmp" || return 1
  NODE_ENV=("PATH=$PATH" "HOME=$GATE_RUN_TMP/home" "LANG=C" "TMPDIR=$GATE_RUN_TMP/tmp")
  local v d
  for v in $(grep -o '\${[A-Z][A-Z0-9_]*}' vana-personal-server.target.json 2>/dev/null | tr -d '${}' | sort -u); do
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
# addons and WASI stay off unless the caller adds --allow-child-process itself. Node splits a path at a comma and reads a
# trailing * as a wildcard, and "/" would allow everything, so such a path is refused. tsx tests whether the current folder's
# file system is case-sensitive by looking for the upper-cased spelling of the current folder: that spelling is allowed too (it
# names nothing on a case-sensitive file system); not when the current folder is /.
gate_node_perm() {
  local p
  NODE_PERM=(--permission --allow-worker --disable-warning=PERM0002 --disable-warning=PERM0006 "--allow-fs-read=$GATE_RUN_TMP" "--allow-fs-write=$GATE_RUN_TMP")
  if [[ $PWD != / ]]; then NODE_PERM+=("--allow-fs-read=${PWD^^}"); p=$PWD; else p=; fi
  for p in "$p" "$GATE_RUN_TMP" "$@"; do
    [[ -z $p || $p == -- ]] && continue
    [[ $p == /* && $p != *,* && $p != *\** && $p != / ]] || { echo "node-env: REFUSED: not an allow-list entry: $p" >&2; return 1; }
  done
  while [[ $# -gt 0 && $1 != -- ]]; do [[ -z $1 ]] || NODE_PERM+=("--allow-fs-read=$1"); shift; done
  [[ ${1:-} != -- ]] || shift
  while [[ $# -gt 0 ]]; do NODE_PERM+=("--allow-fs-write=$1"); shift; done
}
