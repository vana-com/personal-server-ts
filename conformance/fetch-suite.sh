#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Fetch the PDPP conformance suite at suite.env's PDPP_SUITE_COMMIT once, install its dependencies, and print its folder.
# The run, compare and assemble commands then come from that folder: `node --import tsx src/cli.ts run ...` (README).
#   conformance/fetch-suite.sh
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/suite.env"
root=${PDPP_SUITE_CACHE:-$HOME/.cache/pdpp-conformance}/$PDPP_SUITE_COMMIT
if [[ ! -e "$root.ready" ]]; then
  mkdir -p "$(dirname "$root")"
  rm -rf "$root"
  git init -q "$root"
  git -C "$root" fetch -q --depth 1 "$PDPP_SUITE_REPO" "$PDPP_SUITE_COMMIT"
  git -C "$root" -c advice.detachedHead=false checkout -q FETCH_HEAD
  [[ "$(git -C "$root" rev-parse HEAD)" == "$PDPP_SUITE_COMMIT" ]] || { echo 'Fetched the wrong commit.' >&2; exit 70; }
  (cd "$root" && corepack pnpm install --frozen-lockfile --filter @pdpp/conformance-suite... >&2)
  : > "$root.ready"
fi
printf '%s\n' "$root/packages/conformance-suite"
