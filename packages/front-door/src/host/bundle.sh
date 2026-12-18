#!/bin/bash
# bundle.sh OUT_DIR: launcher.mjs, rounds.mjs and certificates.cjs. A host needs
# Node 22 and these, no packages. Run `npm ci` in the repository first.
set -euo pipefail
out=$(mkdir -p "$1" && cd "$1" && pwd)
cd "$(dirname "$0")"
npx esbuild launcher="$PWD/main.ts" rounds="$PWD/rounds-cli.ts" --bundle --platform=node \
  --format=esm --target=node22 --out-extension:.js=.mjs --outdir="$out" \
  --log-level=warning
# The Node AWS SDK uses CommonJS requires for its built-ins.
npx esbuild "$PWD/certificates-cli.ts" --bundle --platform=node --format=cjs \
  --target=node22 --outfile="$out/certificates.cjs" --log-level=warning
