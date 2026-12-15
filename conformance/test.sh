#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# This kit's own tests, or a type check, on an installed suite checkout (the folder fetch-suite.sh prints). The tests
# import the suite as `@pdpp/conformance-suite`; this links it in (Git-ignored).
#   conformance/test.sh SUITE_DIR [test/file.test.ts ...]     conformance/test.sh SUITE_DIR --tsc
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
suite=$(cd "${1:?usage: test.sh SUITE_DIR [--tsc | test files]}" && pwd); shift
mkdir -p "$here/node_modules/@pdpp" "$here/node_modules/@types"
ln -sfn "$suite" "$here/node_modules/@pdpp/conformance-suite"
if [[ "${1:-}" == --tsc ]]; then
  ln -sfn "$(cd "$suite" && node -p 'require("node:path").dirname(require.resolve("@types/node/package.json"))')" "$here/node_modules/@types/node"
  exec "$suite/node_modules/.bin/tsc" -p "$here/tsconfig.json"
fi
files=()
for file in "$@"; do files+=("$(cd "$(dirname "$file")" && pwd)/$(basename "$file")"); done
(( ${#files[@]} )) || files=("$here"/test/*.test.ts)
cd "$suite" && exec node --import tsx --test --test-concurrency=2 "${files[@]}"
