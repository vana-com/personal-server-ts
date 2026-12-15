#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# One command: assess the Personal Server, with Vana Account in front of it as the owner's consent screen, with the
# pinned PDPP conformance suite. The suite's `run` command starts both through the version 3 kit (v3/launch), runs its
# own cases against them from v3/declaration.json and v3/parameters.json, stops them and writes one result folder.
#
#   conformance/run.sh --out DIR
#
# Options:
#   --out DIR         the result folder: an empty directory, best outside the checkout
#   --suite DIR       use an existing PDPP checkout (dependencies installed) instead of fetching one
#   --allow-unpinned  accept that --suite checkout at a commit other than suite.env's
#   --account DIR     use an installed unity-surfaces checkout at ACCOUNT_COMMIT instead of fetching one
#   --select IDS      run only these record or case ids (comma separated), the run command's --select
#   --cases FILE      the same, read from FILE (comma or line separated; # comments ignored)
#   --keep-state      leave the run's throwaway state folders for inspection
#
# suite.env pins the suite, the Personal Server commit and the Account commit. Without --suite, the suite is fetched
# once at PDPP_SUITE_COMMIT into ${PDPP_SUITE_CACHE:-~/.cache/pdpp-conformance}/<commit> and its dependencies are
# installed there. Without --account, unity-surfaces is fetched once at ACCOUNT_COMMIT into the same cache and
# installed. The launcher builds the Personal Server from this clone's objects at PERSONAL_SERVER_COMMIT in a private
# worktree that scripts/vana-target.sh owns and removes. PDPP_VANA_REF=<commit or self> assesses another commit.
#
# Needs: git, Node with pnpm (corepack), npm, Node 24 for Account (on PATH or in mise), docker (Account's disposable
# Postgres), openssl, flock, curl and python3. No Doppler and no secret: Account runs on its own with a disposable database.
#
# Exit codes: the run command's (0 complete pass, 1 a failure, 2 incomplete evidence, 64 refused, 70 the launcher or
# the product did not start, 75 cleanup not confirmed), 64 a usage error here, 70 a setup failure here.
set -euo pipefail
# Runs under macOS's Bash 3.2 too: no empty arrays under set -u, no mapfile.

conformance=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$conformance/.." && pwd)
# shellcheck source=suite.env
. "$conformance/suite.env"
: "${PDPP_SUITE_REPO:?}" "${PDPP_SUITE_COMMIT:?}" "${PERSONAL_SERVER_COMMIT:?}" "${ACCOUNT_REPO:?}" "${ACCOUNT_COMMIT:?}"

out=
suite_root=
allow_unpinned=false
account=
select=
keep_state=
while (( $# )); do
  case "$1" in
    --out) out=${2:?}; shift 2 ;;
    --suite) suite_root=${2:?}; shift 2 ;;
    --allow-unpinned) allow_unpinned=true; shift ;;
    --account) account=${2:?}; shift 2 ;;
    --select) select=${2:?}; shift 2 ;;
    --cases)
      [[ -f "${2:?}" ]] || { printf 'No cases file at %s.\n' "$2" >&2; exit 64; }
      select=$(sed 's/#.*//' "$2" | tr ',\n' '  ' | xargs | tr ' ' ',')
      shift 2 ;;
    --keep-state) keep_state=--keep-state; shift ;;
    *) printf 'Unsupported option: %s\n' "$1" >&2; exit 64 ;;
  esac
done
[[ -n "$out" ]] || { printf 'Usage: %s --out DIR [--suite DIR [--allow-unpinned]] [--account DIR] [--select IDS | --cases FILE] [--keep-state]\n' "$0" >&2; exit 64; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
[[ -z "$(ls -A "$out")" ]] || { printf 'The out directory %s is not empty.\n' "$out" >&2; exit 64; }

# shellcheck source=scripts/suite.sh
. "$conformance/scripts/suite.sh"
resolve_suite "$suite_root" yes
suite_head=$(git -C "$suite_root" rev-parse HEAD)
if [[ "$suite_head" != "$PDPP_SUITE_COMMIT" && "$allow_unpinned" != true ]]; then
  printf 'The suite at %s is at %s, not the pinned %s. Pass --allow-unpinned to run it anyway.\n' \
    "$suite_root" "$suite_head" "$PDPP_SUITE_COMMIT" >&2
  exit 64
fi

# PDPP_VANA_REF, when set, overrides the pin for one run. The provenance names the commit.
ref=${PDPP_VANA_REF:-$PERSONAL_SERVER_COMMIT}
[[ "$ref" != self ]] || ref=HEAD
server_commit=$(git -C "$repo_root" rev-parse --verify --quiet "$ref^{commit}") ||
  { printf 'Commit %s is not in this clone. Fetch it first.\n' "$ref" >&2; exit 64; }

cache_root=${PDPP_SUITE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/pdpp-conformance}
if [[ -n "$account" ]]; then
  [[ -f "$account/apps/account/package.json" ]] || { printf 'No unity-surfaces checkout at %s.\n' "$account" >&2; exit 64; }
  account=$(cd "$account" && pwd)
else
  account=$cache_root/unity-surfaces-$ACCOUNT_COMMIT
  if [[ ! -e "$account.ready" ]]; then
    mkdir -p "$cache_root"
    rm -rf "$account"
    printf 'Fetching Vana Account (unity-surfaces) at %s...\n' "$ACCOUNT_COMMIT" >&2
    git init -q "$account"
    git -C "$account" fetch -q --depth 1 "$ACCOUNT_REPO" "$ACCOUNT_COMMIT"
    git -C "$account" -c advice.detachedHead=false checkout -q FETCH_HEAD
    [[ "$(git -C "$account" rev-parse HEAD)" == "$ACCOUNT_COMMIT" ]] || { printf 'Fetched the wrong commit.\n' >&2; exit 70; }
    # Account and the workspace packages it builds on; not the other apps. unity-surfaces wants Node 24.
    account_node=$(bash "$conformance/scripts/vana-account.sh" node-dir) || exit 70
    (cd "$account" && PATH="$account_node:$PATH" pnpm_cmd install --frozen-lockfile --prefer-offline --filter '@opendatalabs/account...')
    : > "$account.ready"
  fi
fi
account_head=$(git -C "$account" rev-parse HEAD)

# The run command gives the launcher only a short list of this environment and never a PDPP_ name, so the two values
# the launcher cannot find itself go by --pass-env (v3/launch). The suite hides a passed value in the result folder,
# so each is passed only when it differs from the launcher's default.
pass=()
if [[ "$account" != "$HOME/.cache/pdpp-conformance/unity-surfaces-$ACCOUNT_COMMIT" ]]; then
  export VANA_ACCOUNT_CHECKOUT=$account
  pass+=(--pass-env VANA_ACCOUNT_CHECKOUT)
fi
if [[ "$server_commit" != "$PERSONAL_SERVER_COMMIT" ]]; then
  export VANA_PS_COMMIT=$server_commit
  pass+=(--pass-env VANA_PS_COMMIT)
fi

# parameters.json is the base with every package's part merged in.
node "$conformance/v3/assemble.mjs"

rc=0
(
  cd "$suite"
  exec node --import tsx src/run/main.ts run --product "$conformance/v3" --executor suite --out "$out" \
    ${select:+--select "$select"} ${keep_state:+"$keep_state"} ${pass[@]+"${pass[@]}"}
) || rc=$?

# What was assessed, with what. No credential is recorded.
node -e '
  const [suiteRepo, suiteCommit, ps, accountRepo, account, node, rc] = process.argv.slice(1);
  process.stdout.write(`${JSON.stringify({
    suite: { repository: suiteRepo, commit: suiteCommit, path: "packages/conformance-suite" },
    personalServer: { repository: "https://github.com/vana-com/personal-server-ts", commit: ps },
    account: { repository: accountRepo, commit: account, path: "apps/account" },
    node,
    exitCode: Number(rc),
  }, null, 2)}\n`);
' "$PDPP_SUITE_REPO" "$suite_head" "$server_commit" "$ACCOUNT_REPO" "$account_head" "$(node --version)" "$rc" \
  > "$out/provenance.json"
printf 'Suite %s; Personal Server %s; Account %s; reports in %s (exit %s)\n' \
  "$suite_head" "$server_commit" "$account_head" "$out" "$rc" >&2
exit "$rc"
