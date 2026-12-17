#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Move the PDPP suite pin: set PDPP_SUITE_COMMIT in suite.env to a full commit hash and change nothing else.
#
#   conformance/scripts/move-pin.sh <40-hex commit> [path/to/suite.env]
#
# Then run the assessment (conformance/run.sh --out DIR) and commit the report difference with this change.
set -euo pipefail

commit=${1:?usage: move-pin.sh <40-hex suite commit> [suite.env]}
env_file=${2:-$(cd "$(dirname "$0")/.." && pwd)/suite.env}
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { printf 'Not a full 40-character lowercase commit hash: %s\n' "$commit" >&2; exit 64; }
grep -q '^PDPP_SUITE_COMMIT=' "$env_file" || { printf 'No PDPP_SUITE_COMMIT line in %s\n' "$env_file" >&2; exit 64; }

tmp=$(mktemp "$env_file.XXXXXX")
trap 'rm -f "$tmp"' EXIT
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" == PDPP_SUITE_COMMIT=* ]]; then printf 'PDPP_SUITE_COMMIT=%s\n' "$commit"; else printf '%s\n' "$line"; fi
done < "$env_file" > "$tmp"
chmod --reference="$env_file" "$tmp" 2> /dev/null || chmod 644 "$tmp"
mv "$tmp" "$env_file"
trap - EXIT
printf 'PDPP_SUITE_COMMIT=%s in %s\n' "$commit" "$env_file"
