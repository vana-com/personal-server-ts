#!/bin/bash
# usage: build-deps-tree.sh SUITE_COMMIT DEST
# Builds the gate's deps tree (what gate.py names DEPS) from the lockfile of one suite commit: a pnpm isolated install
# (frozen lockfile, from the pnpm store, no network, no install scripts) of the conformance suite and the workspace packages it
# depends on. Nothing is copied by hand and nothing is pruned: if the install leaves a link that does not resolve, or the
# result is not what the strict gate (gate.py deps_digest) accepts for that suite commit, this stops with a non-zero exit and
# the tree stays where it is for you to read (remove it yourself). DEST must not exist.
#
# What pnpm does with `--filter @pdpp/conformance-suite...`: it installs the suite, @pdpp/list-envelope and @pdpp/reference-contract
# AND the workspace root project (the root's devDependencies are what put tsx in DEST/node_modules), and links each workspace
# package the root names (here @pdpp/brand) whether or not its folder exists. A workspace folder a selected project links to is
# therefore taken from the suite commit too (git archive, the folder only, not installed): the list comes from the lockfile's
# `link:` entries, not from this script.
# Writes DEST/built-from.json (suite commit, lockfile git blob and sha256, pnpm version, and since round 10 the real path and sha256 of the pnpm that ran): gate.py puts it in its answer and checks
# every field against the run's suite commit (one tree per suite commit), and the tree's package.json, pnpm-lock.yaml and
# pnpm-workspace.yaml against that commit's blobs. Prints the deps digest the gate gives the tree (the whole tree, every file).
# round 9: the install runs with an allow-listed environment (PATH only) and an empty private HOME, so the operator's own npm and
# pnpm settings (~/.npmrc, ~/.config/pnpm/rc, npm_config_* variables) shape nothing; the one setting taken from the operator is the
# store folder (`pnpm store path`: where pnpm keeps downloaded packages, checked by the lockfile's integrity hashes, so it changes no
# byte of the result). The suite commit's own .npmrc, if it has one, is extracted into DEST and used; built-from.json records its
# git blob (npmrcBlob, null when the commit has none) and gate.py compares it with the commit's. A rebuilt tree has another digest
# than the tree it replaces (pnpm writes install.log and two state files with timestamps): the new digest is committed with the
# new path as DEPS_DIGEST in gate.py, and the gate refuses a tree whose digest is not that one.
set -euo pipefail
suite=${1:?usage: build-deps-tree.sh SUITE_COMMIT DEST}; dest=${2:?usage: build-deps-tree.sh SUITE_COMMIT DEST}
[[ $suite =~ ^[0-9a-f]{40}$ ]] || { echo "build-deps-tree: SUITE_COMMIT must be 40 hex" >&2; exit 64; }
[[ $dest == /* && ! -e $dest && ! -L $dest ]] || { echo "build-deps-tree: DEST must be an absolute path that does not exist" >&2; exit 64; }
GATE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$GATE_DIR/node-env.sh"
unset GATE_PY; gate_py_once || exit 66   # python3 and git are resolved once, to real paths, and used by those paths below
GIT=$(command -v git) && GIT=$(realpath -- "$GIT") && [[ -x $GIT ]] || { echo "build-deps-tree: no git on PATH" >&2; exit 66; }
# the suite checkout is the gate's own fixed anchor (gate.py _FIXED['PDPP']), read from it: there is no setting that points the build at
# another checkout (a wrong one would give a tree the gate then refuses, but the refusal would only come at the end)
PDPP=$("$GATE_PY" -I - "$GATE_DIR/gate.py" <<'PY'
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('gate', sys.argv[1]); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
print(g._FIXED['PDPP'][1])
PY
)
[[ $PDPP == /* && -d $PDPP ]] || { echo "build-deps-tree: the gate's suite checkout '$PDPP' is not a folder" >&2; exit 65; }
"$GIT" -C "$PDPP" cat-file -e "$suite^{commit}" || { echo "build-deps-tree: $suite is not a commit of $PDPP" >&2; exit 65; }
want_pnpm=$("$GIT" -C "$PDPP" show "$suite:package.json" | "$GATE_PY" -I -c 'import json,sys; print(json.load(sys.stdin).get("packageManager","").removeprefix("pnpm@").split("+")[0])')
# the workspace folders the lockfile links from the root and from the suite, and from what those link
# (a command substitution, not mapfile < <(...): a failure of git or of the parser must stop the script, and set -e sees this one)
folder_list=$("$GIT" -C "$PDPP" show "$suite:pnpm-lock.yaml" | "$GATE_PY" -I -c '
import os, re, sys
links, cur, inside = {}, None, False
for line in sys.stdin.read().splitlines():
    if re.fullmatch(r"importers:", line): inside = True; continue
    if inside and re.fullmatch(r"\S.*", line): inside = False
    m = re.fullmatch(r"  (\S.*):", line)
    if inside and m: cur = m.group(1).strip("\x27\""); links.setdefault(cur, set()); continue
    m = re.fullmatch(r"\s+version: link:(\S+)", line)
    if inside and m and cur is not None: links[cur].add(os.path.normpath(os.path.join(cur, m.group(1))))
want, todo = set(), [".", "packages/conformance-suite"]
while todo:
    i = todo.pop()
    if i in want: continue
    want.add(i); todo += sorted(links.get(i, ()))
print("\n".join(sorted(want - {"."})))')
mapfile -t folders <<< "$folder_list"
[[ -n $folder_list && ${#folders[@]} -gt 0 ]] || { echo "build-deps-tree: no workspace folders found in the lockfile" >&2; exit 67; }
# the suite commit's npm settings file, if it has one (a blob of the commit, never the operator's)
npmrc_blob=$("$GIT" -C "$PDPP" rev-parse --verify -q "$suite:.npmrc" || true)
store=$(env -i PATH="$PATH" HOME="$HOME" pnpm store path) && [[ $store == /* ]] || { echo "build-deps-tree: pnpm store path gave '$store'" >&2; exit 66; }
cache_home=${XDG_CACHE_HOME:-$HOME/.cache}   # where pnpm keeps package metadata (--offline reads it from there); like the store, a folder of downloaded data
[[ -d $cache_home/pnpm ]] || { echo "build-deps-tree: no pnpm cache folder $cache_home/pnpm (an offline install needs the package metadata it holds)" >&2; exit 66; }
build_home=$(mktemp -d "${TMPDIR:-/tmp}/build-deps-home.XXXXXX")
trap 'rm -rf -- "${build_home:?}"' EXIT
mkdir -p "$dest"
extract=(package.json pnpm-lock.yaml pnpm-workspace.yaml "${folders[@]}")
[[ -z $npmrc_blob ]] || extract+=(.npmrc)
"$GIT" -C "$PDPP" archive "$suite" "${extract[@]}" | tar -x -C "$dest"
cd "$dest"
# pnpm switches to the version the commit's package.json names when it runs inside the project: that must be the one that ran
# round 10 (P2-5): the pnpm that builds the tree is recorded with the tree (its real path and the sha256 of that file; for a shim, the
# shim's file): a pnpm that reports the wanted version but installs differently is named in built-from.json, not hidden by the version
pnpm_path=$(command -v pnpm) && pnpm_path=$(realpath -- "$pnpm_path") && [[ -f $pnpm_path ]] || { echo "build-deps-tree: no pnpm on PATH" >&2; exit 66; }
pnpm_sha=$(sha256sum -- "$pnpm_path" | cut -d' ' -f1)
have_pnpm=$(env -i PATH="$PATH" HOME="$build_home" pnpm --version)
[[ -n $want_pnpm && $want_pnpm == "$have_pnpm" ]] || { echo "build-deps-tree: the suite commit names pnpm '$want_pnpm', pnpm here runs '$have_pnpm' (left at $dest)" >&2; exit 66; }
env -i PATH="$PATH" HOME="$build_home" XDG_CACHE_HOME="$cache_home" pnpm install --frozen-lockfile --offline --ignore-scripts --store-dir "$store" --filter '@pdpp/conformance-suite...' > install.log 2>&1 \
  || { echo "build-deps-tree: pnpm install failed; its output is $dest/install.log:" >&2; tail -20 install.log >&2; exit 68; }
lock_blob=$("$GIT" -C "$PDPP" rev-parse "$suite:pnpm-lock.yaml")
"$GATE_PY" -I - "$suite" "$have_pnpm" "$lock_blob" "$npmrc_blob" "$pnpm_path" "$pnpm_sha" <<'PY'
import hashlib, json, sys
suite, pnpm, blob, npmrc, pnpm_path, pnpm_sha = sys.argv[1:]
with open('pnpm-lock.yaml', 'rb') as f:
    sha = hashlib.sha256(f.read()).hexdigest()
with open('built-from.json', 'w') as f:
    json.dump({'suite': suite, 'lockfileBlob': blob, 'lockfileSha256': sha, 'pnpm': pnpm, 'npmrcBlob': npmrc or None, 'pnpmPath': pnpm_path, 'pnpmSha256': pnpm_sha}, f, indent=2)
    f.write('\n')
PY
# the strict gate decides: every link of the tree leads to a path inside it, every workspace folder is the suite commit's own, and
# the tree was built from that commit's lockfile and pnpm
"$GATE_PY" -I - "$GATE_DIR/gate.py" "$dest" "$suite" "$PDPP" <<'PY' || { echo "build-deps-tree: the strict gate refuses this tree (left at $dest)" >&2; exit 69; }
import importlib.util, sys
sys.dont_write_bytecode = True
path, dest, suite, pdpp = sys.argv[1:]
spec = importlib.util.spec_from_file_location('gate', path); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
try:
    digest, tsx, built = g.deps_digest({'DEPS': dest, 'PDPP': pdpp}, suite)
except g.Refused as e:
    print(f'REFUSED: {e}', file=sys.stderr); sys.exit(1)
print(f'deps digest {digest}\ntsx {tsx}\nbuilt from {built}\ncommit this digest with the path: gate.py DEPS_DIGEST (it refuses any other tree)')
PY
