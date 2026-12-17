#!/bin/bash
# Stage the same two programs and settings in the image and Linux check.
set -euo pipefail
dest=$1 inputs=$2
cd "$(dirname "$0")/.."
mkdir -p "$dest"/{app,etc}
cp dist/front.mjs dist/person-bundle/person.mjs "$dest/app/"
port=$(sed -n 's/^export const CONTROL_PORT = \([0-9]*\);$/\1/p' src/host/network.ts)
jq --argjson port "$port" '.hostPort = $port' "$inputs/keeper.json" >"$dest/etc/keeper.json"
if [ "$inputs" = image/test ]; then
  jq --rawfile root "$inputs/root.pem" '.testRoot=$root' "$inputs/settings.json" >"$dest/app/settings.json"
else
  cp "$inputs/settings.json" "$dest/app/settings.json"
fi
jq -e --slurpfile k "$dest/etc/keeper.json" '.gateway.chainId == $k[0].chainId' "$dest/app/settings.json" >/dev/null
