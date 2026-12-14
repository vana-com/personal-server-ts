# node-env.sh: sourced from the kit conformance folder (cwd holds vana-personal-server.target.json). gate_node_env sets the array
# NODE_ENV: the whole environment a node child of the gate gets (use `env -i "${NODE_ENV[@]}" node ...`). Nothing else is inherited
# (no NODE_OPTIONS, no PDPP_GATE_*, no ADMIT_*, no caller's values for the target's ${VAR} settings): the target's live values are
# always the dummies, and the four PDPP_VANA_* variables are only what static-rows-env.sh exported. Extra NAME=value args are added.
gate_node_env() {
  NODE_ENV=("PATH=$PATH" "HOME=$HOME" "LANG=C")
  [[ -z ${TMPDIR:-} ]] || NODE_ENV+=("TMPDIR=$TMPDIR")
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
