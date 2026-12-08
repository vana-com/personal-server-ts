#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# One command: assess this Personal Server checkout, with Vana Account in front of it, with the pinned PDPP
# conformance suite.
#
#   conformance/run.sh --out DIR
#
# Options: --suite DIR uses an existing PDPP checkout (dependencies installed) instead of fetching one;
# --allow-unpinned accepts that checkout at a commit other than suite.env's.
#
# Without --suite, the suite is fetched once at PDPP_SUITE_COMMIT (suite.env) from PDPP_SUITE_REPO into
# ${PDPP_SUITE_CACHE:-~/.cache/pdpp-conformance}/<commit> and its dependencies are installed there.
#
# SCAFFOLD: the suite step works. The boot steps below are TODOs for the move step, so the run stops there (exit 69).
set -euo pipefail
# Runs under macOS's Bash 3.2 too: no empty arrays under set -u, no mapfile.

conformance=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=suite.env
. "$conformance/suite.env"
: "${PDPP_SUITE_REPO:?}" "${PDPP_SUITE_COMMIT:?}"

out=
suite_root=
allow=
while (( $# )); do
  case "$1" in
    --out) out=${2:?}; shift 2 ;;
    --suite) suite_root=${2:?}; shift 2 ;;
    --allow-unpinned) allow=--allow-unpinned; shift ;;
    *) printf 'Unsupported option: %s\n' "$1" >&2; exit 64 ;;
  esac
done
[[ -n "$out" ]] || { printf 'Usage: %s --out DIR [--suite DIR [--allow-unpinned]]\n' "$0" >&2; exit 64; }
# shellcheck source=scripts/suite.sh
. "$conformance/scripts/suite.sh"

resolve_suite "$suite_root" yes

# TODO(move step): boot the Personal Server. Source: pdpp's packages/conformance-suite/scripts/vana-target.sh,
#   cmd_up and what it calls: cmd_build, write_boot_file, launch_server, wait_until_ready, write_target_env,
#   cmd_seed / seed_blobs / ingest_stream. Teardown: cmd_stop and stop_owned_process. This checkout is the tree
#   under test, so the "compose a ref into a private worktree" step (cmd_compose) is replaced by this checkout's HEAD.
# TODO(move step): boot Account (the owner's consent screen) from vana-com/unity-surfaces. Source: pdpp's
#   packages/conformance-suite/scripts/vana-account.sh, cmd_up, cmd_env and cmd_stop (disposable Postgres,
#   Account's migrations, `next dev`, one owner session row). It exports PDPP_VANA_ACCOUNT_URL and
#   PDPP_VANA_ACCOUNT_SESSION. Pin the unity-surfaces commit in suite.env or a sibling pin file.
# TODO(move step): run the suite CLI with --target conformance/src/<vana-ps-target>.ts, write the reports
#   (vana-personal-server.report.json, .report.md) and a provenance file with the Personal Server and suite commits
#   into "$out", then tear both servers down.
printf 'Suite %s is ready at %s. The Personal Server and Account boot steps arrive in the move step.\n' \
  "$PDPP_SUITE_COMMIT" "$suite_root" >&2
exit 69
