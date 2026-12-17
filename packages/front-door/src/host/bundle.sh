#!/bin/bash
# bundle.sh OUT_DIR: launcher.mjs and rounds.mjs, one file each. A host needs
# Node 22 and these, no packages. Run `npm ci` in the repository first.
set -euo pipefail
out=$(mkdir -p "$1" && cd "$1" && pwd)
cd "$(dirname "$0")"
npx esbuild launcher="$PWD/main.ts" rounds="$PWD/rounds-cli.ts" --bundle --platform=node \
  --format=esm --target=node22 --out-extension:.js=.mjs --outdir="$out" \
  --log-level=warning
