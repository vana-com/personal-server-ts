#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Run this target's own tests on the pinned PDPP suite's runtime, or typecheck src/ and test/ against its entry point.
#
#   conformance/test.sh [--suite DIR] [test/file.test.ts ...]
#   conformance/test.sh [--suite DIR] --tsc
set -euo pipefail

conformance=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=suite.env
. "$conformance/suite.env"
suite_root=
if [[ "${1:-}" == --suite ]]; then suite_root=${2:?}; shift 2; fi
# shellcheck source=scripts/suite.sh
. "$conformance/scripts/suite.sh"
resolve_suite "$suite_root" yes
if [[ "${1:-}" == --tsc ]]; then
  # TODO(move step): add conformance/tsconfig.json (copy the shape of uu-api's conformance/tsconfig.json).
  [[ -f "$conformance/tsconfig.json" ]] || { printf 'No conformance/tsconfig.json yet (arrives in the move step).\n' >&2; exit 64; }
  # The suite's TypeScript and Node types; the links are Git-ignored like the suite's own.
  types=$(cd "$suite" && node -p 'require("node:path").dirname(require.resolve("@types/node/package.json"))')
  mkdir -p "$conformance/node_modules/@types"
  ln -sfn "$types" "$conformance/node_modules/@types/node"
  exec "$suite/node_modules/.bin/tsc" -p "$conformance/tsconfig.json"
fi
files=()
for file in "$@"; do files+=("$(cd "$(dirname "$file")" && pwd)/$(basename "$file")"); done
if (( ${#files[@]} == 0 )); then
  for file in "$conformance"/test/*.test.ts; do [[ -e "$file" ]] && files+=("$file"); done
fi
if (( ${#files[@]} == 0 )); then
  printf 'No tests in conformance/test yet (they arrive in the move step).\n' >&2
  exit 0
fi
# tsx resolves from the suite, which carries it; the tests import the suite through the link resolve_suite made.
cd "$suite"
exec node --import tsx --test --test-concurrency=2 "${files[@]}"
