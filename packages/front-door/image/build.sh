#!/bin/bash
# Builds the front-door image. Needs docker and the network, nothing else.
#
#   packages/front-door/image/build.sh OUT_DIR [experimental|maker|review|release]
#
# OUT_DIR gets an EIF, pcr.json, and manifest.txt and packages.txt,
# which list every file and package in the image. If two builds ever differ,
# compare their manifests first.
set -euo pipefail
mode=${2:-experimental}
case "$mode" in experimental|maker|review|release) ;; *) exit 2 ;; esac
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "$0")"
. ./inputs.env
if [ "$mode" = release ]; then
  for file in "$KEEPER_SETTINGS" release/settings.json release.files; do
    if [ ! -s "$file" ] || [ -L "$file" ]; then
      echo "release requires reviewed $file" >&2
      exit 1
    fi
  done
  python3 release.py "$KEEPER" "$APP" "$KEEPER_SETTINGS"
fi
# The sources are mounted at the same path everywhere, because compilers write
# paths into what they build.
docker run --rm -e MODE="$mode" --platform linux/amd64 \
  -v "$PWD/../../..:/repo:ro" -v "${PWD%/*}:/src:ro" -v "$out:/out" -e OWNER="$(id -u):$(id -g)" \
  "$CONTAINER" /bin/bash /src/image/build-in-container.sh
