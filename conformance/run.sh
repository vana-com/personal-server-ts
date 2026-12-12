#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# One command: assess the Personal Server, with Vana Account in front of it as the owner's consent screen, with the
# pinned PDPP conformance suite.
#
#   conformance/run.sh --out DIR
#
# Options:
#   --out DIR         write the reports here: an empty directory, best outside the checkout
#   --suite DIR       use an existing PDPP checkout (dependencies installed) instead of fetching one
#   --allow-unpinned  accept that --suite checkout at a commit other than suite.env's
#   --account DIR     use an installed unity-surfaces checkout at ACCOUNT_COMMIT instead of fetching one
#   --cases FILE      run only the cases listed in FILE (`legacy:<caseId>` / `family:<caseId>`, comma or line separated), the
#                     suite's `--cases @FILE`
#   --statements-dir DIR  screen the signed statements in DIR (statements.json, trust-root.json, subject.json, written by
#                     sign-statements.sh) with the suite: a verified statement is listed as attested, never as a pass
#   --rerun-failed PACK  run again only what is still open in the evidence pack PACK (an earlier run's evidence/
#                     directory) and write the merged run to this run's evidence/ (the suite's fix loop)
#
# suite.env pins the suite, the Personal Server commit and the Account commit. Without --suite, the suite is fetched
# once at PDPP_SUITE_COMMIT into ${PDPP_SUITE_CACHE:-~/.cache/pdpp-conformance}/<commit> and its dependencies are
# installed there. Without --account, unity-surfaces is fetched once at ACCOUNT_COMMIT into the same cache and
# installed. The Personal Server is built from this clone's objects at PERSONAL_SERVER_COMMIT (`self`: this
# checkout's HEAD) in a private worktree that scripts/vana-target.sh owns and removes.
#
# Needs: git, Node with pnpm (corepack), npm, Node 24 for Account (on PATH or in mise), docker (Account's disposable
# Postgres), openssl, flock, curl and python3. No Doppler and no secret: Account runs on its own with a disposable database.
# The owner steps run in headless Chromium, driven by the Playwright in Account's install: an installed headless Chromium
# is used, else the target installs Playwright's (chromium-headless-shell) on first use. No window is ever shown.
#
# Exit codes: the suite's (0 complete pass, 1 a failure, 2 incomplete evidence), 64 a usage error, 70 a setup
# failure.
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
rerun=
cases=
statements=
while (( $# )); do
  case "$1" in
    --out) out=${2:?}; shift 2 ;;
    --suite) suite_root=${2:?}; shift 2 ;;
    --allow-unpinned) allow_unpinned=true; shift ;;
    --account) account=${2:?}; shift 2 ;;
    --rerun-failed) rerun=${2:?}; shift 2 ;;
    --cases) cases=${2:?}; shift 2 ;;
    --statements-dir) statements=${2:?}; shift 2 ;;
    *) printf 'Unsupported option: %s\n' "$1" >&2; exit 64 ;;
  esac
done
[[ -n "$out" ]] || { printf 'Usage: %s --out DIR [--suite DIR [--allow-unpinned]] [--account DIR]\n' "$0" >&2; exit 64; }
[[ -z "$cases" ]] || { [[ -f "$cases" ]] || { printf 'No cases file at %s.\n' "$cases" >&2; exit 64; }; cases=$(cd "$(dirname "$cases")" && pwd)/$(basename "$cases"); }
[[ -z "$statements" ]] || { for f in statements.json trust-root.json subject.json; do [[ -f "$statements/$f" ]] || { printf 'No %s in %s (run conformance/sign-statements.sh first).\n' "$f" "$statements" >&2; exit 64; }; done; statements=$(cd "$statements" && pwd); }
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

# PDPP_VANA_REF, when set, overrides the pin for one run (scripts/vana-target.sh). The provenance names the commit.
ref=${PDPP_VANA_REF:-$PERSONAL_SERVER_COMMIT}
[[ "$ref" != self ]] || ref=HEAD
PERSONAL_SERVER_COMMIT=$(git -C "$repo_root" rev-parse --verify --quiet "$ref^{commit}") ||
  { printf 'Commit %s is not in this clone. Fetch it first.\n' "$ref" >&2; exit 64; }

if [[ -n "$account" ]]; then
  [[ -f "$account/apps/account/package.json" ]] || { printf 'No unity-surfaces checkout at %s.\n' "$account" >&2; exit 64; }
  account=$(cd "$account" && pwd)
else
  cache_root=${PDPP_SUITE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/pdpp-conformance}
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

# Both launchers read these. The Personal Server and Account must agree on the server's port.
export PDPP_VANA_PS=$repo_root PDPP_VANA_REF=$PERSONAL_SERVER_COMMIT PDPP_SUITE_DIR=$suite
export PDPP_VANA_PORT=${PDPP_VANA_PORT:-8420} PDPP_VANA_ACCOUNT_CHECKOUT=$account
target=$conformance/scripts/vana-target.sh
account_launcher=$conformance/scripts/vana-account.sh

# Each launcher stops only what it started: the Personal Server by its recorded PID, Account by its process
# group and the database container by its name.
stop_all() {
  bash "$account_launcher" stop || true
  bash "$target" stop || true
}
trap stop_all EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

bash "$target" up
# Account writes the owner's wallet row for the wallet the server booted with.
eval "$(bash "$target" env)"
bash "$account_launcher" up

rc=0
(
  set +x
  eval "$(bash "$target" env)"
  eval "$(bash "$account_launcher" env)"
  # The owner's reviews are read from and decided on Account's consent page in headless Chromium. The target keeps each
  # review's rendered HTML and screenshot, and pages/index.json (which path each review used), in this directory.
  # PDPP_VANA_PAGE=off keeps the owner steps on the JSON route.
  export PDPP_VANA_PAGE_DIR=$out/pages
  # The suite reads capability answers from PICS, not the adapter's fixture flags.
  node --input-type=module -e '
    import { pathToFileURL } from "node:url";
    const { writeVanaPics } = await import(pathToFileURL(process.argv[1]).href);
    writeVanaPics(process.argv[2], process.argv[3]);
  ' "$conformance/scripts/vana-pics.mjs" "$conformance/vana-personal-server.target.json" "$out/pics.yaml"
  # What this run executes, pinned by SHA-256 (the Personal Server build, the Account build, the configuration), computed from
  # the trees and files themselves. sign-statements.sh reads this file and signs for exactly these pins. The suite checks a
  # statement against the --subject file it is given and cannot see the build, so a statement signed for another build is
  # dropped here, before the suite sees it, and the run says so.
  use_statements=$statements
  unset PDPP_VANA_SUBJECT
  if node "$conformance/scripts/subject-pins.mjs" --personal-server "$(dirname "$PDPP_VANA_ROLE_MANIFEST")" \
    --account "$account" --kit "$conformance" --pics "$out/pics.yaml" --out "$out/subject-pins.json" >&2; then
    # The suite compares the Personal Server build pinned here to the build the answering server reports.
    export PDPP_VANA_SUBJECT_PINS=$out/subject-pins.json
    if [[ -n "$use_statements" ]] && ! node "$conformance/scripts/subject-pins.mjs" --same-subject "$out/subject-pins.json" "$statements/subject.json"; then
      printf 'WARNING: the statements in %s were signed for another build or configuration; this run does not screen them. Run sign-statements.sh again.\n' "$statements" | tee "$out/statements-void.txt" >&2
      use_statements=
    fi
    # The suite records the digest of the subject the adapter states and screens statements only against it, so the
    # adapter states the signed subject, now checked equal to this run's pins (src/vana-ps-subject.ts).
    [[ -z "$use_statements" ]] || export PDPP_VANA_SUBJECT=$statements/subject.json
  else
    printf 'WARNING: no subject-pins.json for this run: statements cannot be signed for it, and none is screened.\n' >&2
    use_statements=
  fi
  cd "$suite"
  PDPP_VANA_CONFIG=$conformance/vana-personal-server.target.json exec node --import tsx src/cli.ts \
    --target "$conformance/src/vana-personal-server.ts" \
    --pics "$out/pics.yaml" \
    --json "$out/report.json" --markdown "$out/report.md" \
    --assessment-json "$out/assessment.json" --assessment-markdown "$out/assessment.md" \
    --evidence-pack "$out/evidence" ${rerun:+--rerun-failed "$rerun"} ${cases:+--cases "@$cases"} \
    ${use_statements:+--statements "$use_statements/statements.json" --trust-root "$use_statements/trust-root.json" --subject "$use_statements/subject.json"} \
    > "$out/suite.stdout" 2> "$out/suite.stderr"
) || rc=$?

# The gateway stand-in's log (scripts/vana-target.sh boot file): every request a server of this run sent to its
# gateway, which is a loopback listener that answers 404. An empty count means no call left for a gateway.
gateway_log=${PDPP_VANA_GATEWAY_LOG:-}
if [[ -n "$gateway_log" && -f "$gateway_log" && ! -L "$gateway_log" ]]; then
  cp -- "$gateway_log" "$out/gateway-standin.jsonl"
else
  : > "$out/gateway-standin.jsonl"
fi
node -e '
  const lines = require("node:fs").readFileSync(process.argv[1], "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const calls = {};
  for (const l of lines) calls[`${l.method} ${l.path}`] = (calls[`${l.method} ${l.path}`] ?? 0) + 1;
  process.stdout.write(`${JSON.stringify({ label: "gateway replaced by a stand-in", requests: lines.length, calls }, null, 2)}\n`);
' "$out/gateway-standin.jsonl" > "$out/gateway-standin.json" || true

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
' "$PDPP_SUITE_REPO" "$suite_head" "$PERSONAL_SERVER_COMMIT" "$ACCOUNT_REPO" "$account_head" "$(node --version)" "$rc" \
  > "$out/provenance.json"
printf 'Suite %s; Personal Server %s; Account %s; reports in %s (exit %s)\n' \
  "$suite_head" "$PERSONAL_SERVER_COMMIT" "$account_head" "$out" "$rc" >&2
exit "$rc"
